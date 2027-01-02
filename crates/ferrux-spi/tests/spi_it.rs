// SPDX-License-Identifier: GPL-2.0-only

use ferrux_spi::{
    BitOrder, SPI_MAX_CS, SPI_MAX_TRANSFER_LEN, SPI_REG_COUNT, SPI_REG_WRITE_BIT, SpiConfig,
    SpiController, SpiDeviceKind, SpiMode, SpiTransfer,
};
use ferrux_types::Errno;

#[test]
fn mode_and_bit_order_helpers() {
    assert_eq!(SpiMode::from_cpol_cpha(false, false), SpiMode::Mode0);
    assert_eq!(SpiMode::from_cpol_cpha(false, true), SpiMode::Mode1);
    assert_eq!(SpiMode::from_cpol_cpha(true, false), SpiMode::Mode2);
    assert_eq!(SpiMode::from_cpol_cpha(true, true), SpiMode::Mode3);

    for raw in 0u8..=3 {
        let mode = SpiMode::from_u8(raw);
        assert!(mode.is_ok());
        if let Ok(m) = mode {
            assert_eq!(m.as_u8(), raw);
            assert_eq!(SpiMode::from_cpol_cpha(m.cpol(), m.cpha()), m);
        }
    }
    assert_eq!(SpiMode::from_u8(4), Err(Errno::Einval));

    assert_eq!(BitOrder::MsbFirst.transform_byte(0b1011_0001), 0b1011_0001);
    assert_eq!(BitOrder::LsbFirst.transform_byte(0b1011_0001), 0b1000_1101);
}

#[test]
fn full_duplex_loopback_and_register_device() {
    let mut ctrl = SpiController::new();

    // Unattached CS returns ENODEV; out-of-range CS returns EINVAL
    let mut xfer = SpiTransfer::new(b"ping", true).unwrap_or_else(|_| unreachable!());
    assert_eq!(ctrl.transfer(0, &mut xfer), Err(Errno::Enodev));
    assert_eq!(
        ctrl.transfer(u8::try_from(SPI_MAX_CS).unwrap_or(4), &mut xfer),
        Err(Errno::Einval)
    );
    assert!(SpiTransfer::new(&[0u8; SPI_MAX_TRANSFER_LEN + 1], true).is_err());

    // Attach loopback on CS0 (active-low, LSB-first)
    let lb_cfg = SpiConfig {
        mode: SpiMode::Mode3,
        bit_order: BitOrder::LsbFirst,
        cs_active_low: true,
        max_speed_hz: 4_000_000,
    };
    assert_eq!(
        ctrl.attach_device(0, lb_cfg, SpiDeviceKind::Loopback),
        Ok(())
    );
    assert_eq!(ctrl.transfer(0, &mut xfer), Ok(()));
    assert_eq!(xfer.rx(), b"ping");

    // Attach register file on CS1 (active-high)
    let reg_cfg = SpiConfig {
        mode: SpiMode::Mode0,
        bit_order: BitOrder::MsbFirst,
        cs_active_low: false,
        max_speed_hz: 2_000_000,
    };
    assert_eq!(
        ctrl.attach_device(
            1,
            reg_cfg,
            SpiDeviceKind::RegisterFile([0u8; SPI_REG_COUNT])
        ),
        Ok(())
    );

    // Write 0x42, 0x99 starting at register 0x05
    let mut wr = SpiTransfer::new(&[SPI_REG_WRITE_BIT | 0x05, 0x42, 0x99], true)
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(ctrl.transfer(1, &mut wr), Ok(()));

    // Read back registers 0x05, 0x06
    let mut rd = SpiTransfer::new(&[0x05, 0x00, 0x00], true).unwrap_or_else(|_| unreachable!());
    assert_eq!(ctrl.transfer(1, &mut rd), Ok(()));
    assert_eq!(rd.rx(), &[0x00, 0x42, 0x99]);
    assert_eq!(ctrl.stats(), (3, 10));
    assert!(ctrl.verify_invariants());
}

#[test]
fn cs_state_transitions_and_cs_change() {
    let mut ctrl = SpiController::new();
    let active_low_cfg = SpiConfig {
        cs_active_low: true,
        ..SpiConfig::default()
    };
    let active_high_cfg = SpiConfig {
        cs_active_low: false,
        ..SpiConfig::default()
    };

    assert_eq!(
        ctrl.attach_device(0, active_low_cfg, SpiDeviceKind::Loopback),
        Ok(())
    );
    assert_eq!(
        ctrl.attach_device(1, active_high_cfg, SpiDeviceKind::Loopback),
        Ok(())
    );

    // Idle levels: CS0 active-low -> HIGH (true), CS1 active-high -> LOW (false)
    assert_eq!(ctrl.cs_line_level(0), Ok(true));
    assert_eq!(ctrl.cs_line_level(1), Ok(false));
    assert_eq!(ctrl.active_cs(), None);

    // Transfer with cs_change = false keeps CS0 asserted (LOW)
    let mut t1 = SpiTransfer::new(b"a", false).unwrap_or_else(|_| unreachable!());
    assert_eq!(ctrl.transfer(0, &mut t1), Ok(()));
    assert_eq!(ctrl.active_cs(), Some(0));
    assert_eq!(ctrl.cs_line_level(0), Ok(false));

    // Switching to CS1 deasserts CS0 (back to HIGH) and asserts CS1 (HIGH)
    let mut t2 = SpiTransfer::new(b"b", false).unwrap_or_else(|_| unreachable!());
    assert_eq!(ctrl.transfer(1, &mut t2), Ok(()));
    assert_eq!(ctrl.active_cs(), Some(1));
    assert_eq!(ctrl.cs_line_level(0), Ok(true));
    assert_eq!(ctrl.cs_line_level(1), Ok(true));

    // Transfer with cs_change = true deasserts CS1 (back to LOW)
    let mut t3 = SpiTransfer::new(b"c", true).unwrap_or_else(|_| unreachable!());
    assert_eq!(ctrl.transfer(1, &mut t3), Ok(()));
    assert_eq!(ctrl.active_cs(), None);
    assert_eq!(ctrl.cs_line_level(1), Ok(false));
    assert!(ctrl.verify_invariants());
}

#[test]
fn hash_state_is_deterministic() {
    let run = || {
        let mut ctrl = SpiController::new();
        let _ = ctrl.attach_device(
            0,
            SpiConfig::default(),
            SpiDeviceKind::RegisterFile([0u8; SPI_REG_COUNT]),
        );
        let h0 = ctrl.hash_state();
        let mut wr = SpiTransfer::new(&[SPI_REG_WRITE_BIT | 0x01, 0xAB], false)
            .unwrap_or_else(|_| unreachable!());
        let _ = ctrl.transfer(0, &mut wr);
        let h1 = ctrl.hash_state();
        ctrl.deassert_cs();
        let h2 = ctrl.hash_state();
        (h0, h1, h2)
    };

    let (a0, a1, a2) = run();
    let (b0, b1, b2) = run();
    assert_eq!((a0, a1, a2), (b0, b1, b2));
    assert_ne!(a0, a1);
    assert_ne!(a1, a2);
}
