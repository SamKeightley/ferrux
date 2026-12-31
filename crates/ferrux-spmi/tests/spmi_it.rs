use ferrux_spmi::{
    SPMI_CMD_EXT_READ, SPMI_CMD_EXT_READL, SPMI_CMD_EXT_WRITE, SPMI_CMD_EXT_WRITEL, SPMI_CMD_READ,
    SPMI_CMD_WRITE, SPMI_CMD_ZERO_WRITE, SpmiBus, odd_parity, validate_cmd, validate_sid,
};
use ferrux_types::Errno;

#[test]
fn sid_address_length_and_opcode_validation() {
    assert_eq!(validate_sid(0), Ok(0));
    assert_eq!(validate_sid(15), Ok(15));
    assert_eq!(validate_sid(16), Err(Errno::Einval));

    // Extended read/write: 8-bit addr, 1..=16 len.
    assert_eq!(validate_cmd(SPMI_CMD_EXT_WRITE, 2, 0xFF, 16), Ok(()));
    assert_eq!(validate_cmd(SPMI_CMD_EXT_READ, 2, 0x00, 1), Ok(()));
    assert_eq!(
        validate_cmd(SPMI_CMD_EXT_WRITE, 2, 0x100, 1),
        Err(Errno::Einval)
    );
    assert_eq!(
        validate_cmd(SPMI_CMD_EXT_READ, 2, 0x00, 0),
        Err(Errno::Einval)
    );
    assert_eq!(
        validate_cmd(SPMI_CMD_EXT_READ, 2, 0x00, 17),
        Err(Errno::Einval)
    );

    // Extended long: 16-bit addr, 1..=16 len.
    assert_eq!(validate_cmd(SPMI_CMD_EXT_WRITEL, 15, 0xFFFF, 4), Ok(()));
    assert_eq!(validate_cmd(SPMI_CMD_EXT_READL, 0, 0x1234, 16), Ok(()));
    assert_eq!(
        validate_cmd(SPMI_CMD_EXT_READL, 16, 0x0000, 1),
        Err(Errno::Einval)
    );

    // Standard read/write: 5-bit addr, len == 1.
    assert_eq!(validate_cmd(SPMI_CMD_WRITE, 3, 0x1F, 1), Ok(()));
    assert_eq!(validate_cmd(SPMI_CMD_READ, 3, 0x00, 1), Ok(()));
    assert_eq!(
        validate_cmd(SPMI_CMD_WRITE, 3, 0x20, 1),
        Err(Errno::Einval)
    );
    assert_eq!(
        validate_cmd(SPMI_CMD_READ, 3, 0x00, 2),
        Err(Errno::Einval)
    );

    // Zero write: addr == 0, len == 1.
    assert_eq!(validate_cmd(SPMI_CMD_ZERO_WRITE, 1, 0, 1), Ok(()));
    assert_eq!(
        validate_cmd(SPMI_CMD_ZERO_WRITE, 1, 1, 1),
        Err(Errno::Einval)
    );

    // Unknown opcode rejected.
    assert_eq!(validate_cmd(0xFF, 0, 0, 1), Err(Errno::Einval));
}

#[test]
fn odd_parity_invariant() {
    for val in [0u32, 1, 2, 3, 0b1010_1010, 0xFFFF, 0x1234_5678] {
        let p = odd_parity(val);
        assert!(p == 0 || p == 1);
        assert_eq!((val.count_ones() + u32::from(p)) % 2, 1);
    }
}

#[test]
fn ext_read_write_roundtrip_and_missing_slave() -> Result<(), Errno> {
    let mut bus: SpmiBus<64> = SpmiBus::new();
    let mut buf = [0u8; 4];

    // Unregistered slave returns ENODEV.
    assert_eq!(bus.ext_read(5, 0, &mut buf), Err(Errno::Enodev));
    assert_eq!(bus.ext_write(5, 0, &[1, 2, 3, 4]), Err(Errno::Enodev));

    bus.register_slave(5)?;
    assert!(bus.has_slave(5));

    let payload = [0xDE, 0xAD, 0xBE, 0xEF];
    bus.ext_write(5, 10, &payload)?;
    bus.ext_read(5, 10, &mut buf)?;
    assert_eq!(buf, payload);

    // Out-of-bounds register window rejected with EINVAL.
    assert_eq!(bus.ext_write(5, 62, &[1, 2, 3]), Err(Errno::Einval));
    assert_eq!(bus.ext_read(5, 62, &mut buf), Err(Errno::Einval));

    // Unregistering returns ENODEV again.
    bus.unregister_slave(5)?;
    assert!(!bus.has_slave(5));
    assert_eq!(bus.ext_read(5, 10, &mut buf), Err(Errno::Enodev));
    Ok(())
}

#[test]
fn hash_state_is_deterministic() -> Result<(), Errno> {
    fn run() -> Result<u64, Errno> {
        let mut bus: SpmiBus<32> = SpmiBus::new();
        bus.register_slave(1)?;
        bus.ext_write(1, 4, &[0x11, 0x22, 0x33])?;
        Ok(bus.hash_state())
    }
    let h1 = run()?;
    let h2 = run()?;
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    Ok(())
}
