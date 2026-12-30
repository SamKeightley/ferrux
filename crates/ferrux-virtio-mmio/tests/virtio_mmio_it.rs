// SPDX-License-Identifier: GPL-2.0-only

use ferrux_types::Errno;
use ferrux_virtio_mmio::{
    ACKNOWLEDGE, DRIVER, DRIVER_OK, FEATURES_OK, INT_CONFIG_CHANGE, INT_USED_RING, MAGIC_VALUE,
    REG_CONFIG_GENERATION, REG_DEVICE_FEATURES, REG_DEVICE_FEATURES_SEL, REG_DEVICE_ID,
    REG_DRIVER_FEATURES, REG_DRIVER_FEATURES_SEL, REG_INTERRUPT_ACK, REG_INTERRUPT_STATUS,
    REG_MAGIC_VALUE, REG_QUEUE_NOTIFY, REG_QUEUE_NUM, REG_QUEUE_NUM_MAX, REG_QUEUE_READY,
    REG_QUEUE_SEL, REG_STATUS, REG_VENDOR_ID, REG_VERSION, VERSION, VirtioMmio,
};

const DEV_FEAT: u64 = 0x0000_0001_0000_0025; // bit 0, 2, 5, 32

fn new_dev() -> VirtioMmio {
    VirtioMmio::new(16, 0x554d_4551, DEV_FEAT, 2, 256).unwrap_or_else(|_| unreachable!())
}

#[test]
fn magic_version_and_id_reads() {
    let mut dev = new_dev();
    assert_eq!(dev.read_reg(REG_MAGIC_VALUE), Ok(MAGIC_VALUE));
    assert_eq!(dev.read_reg(REG_VERSION), Ok(VERSION));
    assert_eq!(dev.read_reg(REG_DEVICE_ID), Ok(16));
    assert_eq!(dev.read_reg(REG_VENDOR_ID), Ok(0x554d_4551));
    assert_eq!(dev.read_reg(REG_CONFIG_GENERATION), Ok(0));

    dev.bump_config_generation();
    assert_eq!(dev.read_reg(REG_CONFIG_GENERATION), Ok(1));

    // Read low and high feature words
    assert_eq!(dev.write_reg(REG_DEVICE_FEATURES_SEL, 0), Ok(()));
    assert_eq!(dev.read_reg(REG_DEVICE_FEATURES), Ok(0x0000_0025));
    assert_eq!(dev.write_reg(REG_DEVICE_FEATURES_SEL, 1), Ok(()));
    assert_eq!(dev.read_reg(REG_DEVICE_FEATURES), Ok(0x0000_0001));
    assert_eq!(dev.write_reg(REG_DEVICE_FEATURES_SEL, 2), Ok(()));
    assert_eq!(dev.read_reg(REG_DEVICE_FEATURES), Ok(0));
}

#[test]
fn feature_negotiation_state_machine() {
    let mut dev = new_dev();
    assert_eq!(dev.write_reg(REG_STATUS, ACKNOWLEDGE), Ok(()));
    assert_eq!(dev.write_reg(REG_STATUS, ACKNOWLEDGE | DRIVER), Ok(()));

    // Unsupported feature bit (bit 1) must be rejected and FEATURES_OK cleared
    assert_eq!(dev.write_reg(REG_DRIVER_FEATURES_SEL, 0), Ok(()));
    assert_eq!(dev.write_reg(REG_DRIVER_FEATURES, 0x0000_0002), Ok(()));
    assert_eq!(
        dev.write_reg(REG_STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK),
        Err(Errno::Einval)
    );
    assert_eq!(dev.read_reg(REG_STATUS), Ok(ACKNOWLEDGE | DRIVER));

    // Cannot set DRIVER_OK without FEATURES_OK
    assert_eq!(
        dev.write_reg(REG_STATUS, ACKNOWLEDGE | DRIVER | DRIVER_OK),
        Err(Errno::Eperm)
    );

    // Negotiate valid subset (bit 0 and bit 32)
    assert_eq!(dev.write_reg(REG_DRIVER_FEATURES_SEL, 0), Ok(()));
    assert_eq!(dev.write_reg(REG_DRIVER_FEATURES, 0x0000_0001), Ok(()));
    assert_eq!(dev.write_reg(REG_DRIVER_FEATURES_SEL, 1), Ok(()));
    assert_eq!(dev.write_reg(REG_DRIVER_FEATURES, 0x0000_0001), Ok(()));
    assert_eq!(
        dev.write_reg(REG_STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK),
        Ok(())
    );

    // Modifying features after FEATURES_OK is rejected
    assert_eq!(dev.write_reg(REG_DRIVER_FEATURES, 0), Err(Errno::Eperm));
    assert!(dev.verify_invariants());
}

#[test]
fn queue_setup_ready_and_notify_checks() {
    let mut dev = new_dev();
    assert_eq!(dev.write_reg(REG_STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK), Ok(()));

    // Out-of-range queue selection rejected
    assert_eq!(dev.write_reg(REG_QUEUE_SEL, 2), Err(Errno::Einval));
    assert_eq!(dev.write_reg(REG_QUEUE_SEL, 0), Ok(()));
    assert_eq!(dev.read_reg(REG_QUEUE_NUM_MAX), Ok(256));

    // Ready before num set rejected
    assert_eq!(dev.write_reg(REG_QUEUE_READY, 1), Err(Errno::Einval));
    // Invalid num rejected
    assert_eq!(dev.write_reg(REG_QUEUE_NUM, 0), Err(Errno::Einval));
    assert_eq!(dev.write_reg(REG_QUEUE_NUM, 512), Err(Errno::Einval));

    // Valid queue setup
    assert_eq!(dev.write_reg(REG_QUEUE_NUM, 64), Ok(()));
    assert_eq!(dev.write_reg(REG_QUEUE_READY, 1), Ok(()));
    assert_eq!(dev.read_reg(REG_QUEUE_READY), Ok(1));

    // Changing num while ready rejected
    assert_eq!(dev.write_reg(REG_QUEUE_NUM, 128), Err(Errno::Eperm));

    // Notify before DRIVER_OK rejected
    assert_eq!(dev.write_reg(REG_QUEUE_NOTIFY, 0), Err(Errno::Eperm));

    // Enable DRIVER_OK and notify ready queue 0
    assert_eq!(
        dev.write_reg(REG_STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK),
        Ok(())
    );
    // Queue 1 is not ready yet
    assert_eq!(dev.write_reg(REG_QUEUE_NOTIFY, 1), Err(Errno::Einval));
    assert_eq!(dev.write_reg(REG_QUEUE_NOTIFY, 0), Ok(()));
    assert_eq!(dev.last_notified_queue(), Some(0));
    assert_eq!(dev.notify_count(), 1);
    assert!(dev.verify_invariants());
}

#[test]
fn interrupt_ack_w1c_and_hash_state() {
    let run = || {
        let mut dev = new_dev();
        let h0 = dev.hash_state();
        dev.raise_interrupt(INT_USED_RING | INT_CONFIG_CHANGE);
        assert_eq!(
            dev.read_reg(REG_INTERRUPT_STATUS),
            Ok(INT_USED_RING | INT_CONFIG_CHANGE)
        );
        let h1 = dev.hash_state();
        // W1C clears only acknowledged bit
        assert_eq!(dev.write_reg(REG_INTERRUPT_ACK, INT_USED_RING), Ok(()));
        assert_eq!(dev.read_reg(REG_INTERRUPT_STATUS), Ok(INT_CONFIG_CHANGE));
        let h2 = dev.hash_state();
        (h0, h1, h2)
    };

    let (a0, a1, a2) = run();
    let (b0, b1, b2) = run();
    assert_eq!((a0, a1, a2), (b0, b1, b2));
    assert_ne!(a0, a1);
    assert_ne!(a1, a2);
}
