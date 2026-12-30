use ferrux_i2c::{
    I2C_M_IGNORE_NAK, I2cAddr, I2cBus, I2cDevice, I2cFlags, I2cMsg,
};
use ferrux_types::Errno;

#[test]
fn address_and_flag_validation() {
    // 7-bit reserved ranges rejected by default, allowed when configured.
    assert_eq!(I2cAddr::new_7bit(0x00, false), Err(Errno::Einval));
    assert_eq!(I2cAddr::new_7bit(0x07, false), Err(Errno::Einval));
    assert_eq!(I2cAddr::new_7bit(0x78, false), Err(Errno::Einval));
    assert_eq!(I2cAddr::new_7bit(0x7F, false), Err(Errno::Einval));
    assert_eq!(I2cAddr::new_7bit(0x00, true), Ok(I2cAddr::SevenBit(0x00)));
    assert_eq!(I2cAddr::new_7bit(0x50, false), Ok(I2cAddr::SevenBit(0x50)));
    assert_eq!(I2cAddr::new_7bit(0x80, true), Err(Errno::Einval));

    // 10-bit addresses accept 0x000..=0x3FF only.
    assert_eq!(I2cAddr::new_10bit(0x000), Ok(I2cAddr::TenBit(0x000)));
    assert_eq!(I2cAddr::new_10bit(0x3FF), Ok(I2cAddr::TenBit(0x3FF)));
    assert_eq!(I2cAddr::new_10bit(0x400), Err(Errno::Einval));

    // Unknown flag bit rejected.
    assert_eq!(I2cFlags::from_raw(0x0002), Err(Errno::Einval));
}

#[test]
fn combined_write_then_read_and_smbus_helpers() {
    let mut bus: I2cBus<4, 16> = I2cBus::new();
    let Ok(sensor) = I2cAddr::new_7bit(0x48, false) else {
        return;
    };
    let Ok(ten_dev) = I2cAddr::new_10bit(0x2A5) else {
        return;
    };

    assert_eq!(bus.register_device(sensor, I2cDevice::zeroed()), Ok(()));
    assert_eq!(bus.register_device(ten_dev, I2cDevice::zeroed()), Ok(()));
    assert_eq!(
        bus.register_device(sensor, I2cDevice::zeroed()),
        Err(Errno::Eexist)
    );

    // Combined write-then-read transaction.
    let mut write_buf = [0x02, 0xAA, 0xBB, 0xCC];
    let mut tx_only = [I2cMsg::write(sensor, 0, &mut write_buf)];
    assert_eq!(bus.transfer(&mut tx_only), Ok(1));

    let mut reg_sel = [0x02];
    let mut rx_buf = [0u8; 3];
    let mut combined = [
        I2cMsg::write(sensor, 0, &mut reg_sel),
        I2cMsg::read(sensor, 0, &mut rx_buf),
    ];
    assert_eq!(bus.transfer(&mut combined), Ok(2));
    assert_eq!(rx_buf, [0xAA, 0xBB, 0xCC]);

    // SMBus byte and word (little-endian) helpers.
    assert_eq!(bus.smbus_write_byte_data(sensor, 0x05, 0x5A), Ok(()));
    assert_eq!(bus.smbus_read_byte_data(sensor, 0x05), Ok(0x5A));
    assert_eq!(bus.smbus_write_word_data(ten_dev, 0x01, 0xBEEF), Ok(()));
    assert_eq!(bus.smbus_read_word_data(ten_dev, 0x01), Ok(0xBEEF));
    assert_eq!(bus.tx_count(), 6);
}

#[test]
fn missing_device_and_nack_return_enxio() {
    let mut bus: I2cBus<2, 8> = I2cBus::new();
    let Ok(present) = I2cAddr::new_7bit(0x50, false) else {
        return;
    };
    let Ok(missing) = I2cAddr::new_7bit(0x51, false) else {
        return;
    };

    let mut dev = I2cDevice::zeroed();
    dev.set_nack(true);
    assert_eq!(bus.register_device(present, dev), Ok(()));

    // Missing device returns ENXIO.
    assert_eq!(bus.smbus_read_byte_data(missing, 0x00), Err(Errno::Enxio));

    // NACKing device returns ENXIO unless I2C_M_IGNORE_NAK is set.
    let mut buf = [0x00, 0x42];
    let mut msg = [I2cMsg::write(present, 0, &mut buf)];
    assert_eq!(bus.transfer(&mut msg), Err(Errno::Enxio));

    let mut ignore_nak = [I2cMsg::write(present, I2C_M_IGNORE_NAK, &mut buf)];
    assert_eq!(bus.transfer(&mut ignore_nak), Ok(1));

    // Unregistering frees slot and subsequent reads return ENXIO.
    assert!(bus.unregister_device(present).is_ok());
    assert_eq!(bus.unregister_device(present), Err(Errno::Enxio));
    assert_eq!(bus.len(), 0);
}

#[test]
fn deterministic_hash_state_matches_identical_runs() {
    fn trace() -> u64 {
        let mut bus: I2cBus<4, 16> = I2cBus::new();
        let Ok(addr) = I2cAddr::new_7bit(0x3C, false) else {
            return 0;
        };
        let _ = bus.register_device(addr, I2cDevice::zeroed());
        let _ = bus.smbus_write_word_data(addr, 0x04, 0x1234);
        let _ = bus.smbus_read_byte_data(addr, 0x04);
        bus.hash_state()
    }

    let h1 = trace();
    let h2 = trace();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
}
