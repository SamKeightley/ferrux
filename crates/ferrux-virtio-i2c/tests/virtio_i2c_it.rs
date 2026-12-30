use ferrux_types::Errno;
use ferrux_virtio_i2c::{
    VIRTIO_I2C_FLAGS_FAIL_NEXT, VIRTIO_I2C_FLAGS_M_RD, VIRTIO_I2C_IN_HDR_LEN,
    VIRTIO_I2C_OUT_HDR_LEN, VirtioI2cInHdr, VirtioI2cOutHdr, hash_state,
};

#[test]
fn out_hdr_le_roundtrip_and_7bit_address() {
    let flags = VIRTIO_I2C_FLAGS_FAIL_NEXT | VIRTIO_I2C_FLAGS_M_RD;
    let Ok(hdr) = VirtioI2cOutHdr::from_7bit_addr(0x50, flags) else {
        panic!("expected valid 7-bit address header");
    };
    assert_eq!(hdr.addr, 0xa0);
    assert_eq!(hdr.addr_7bit(), Ok(0x50));
    assert!(hdr.fail_next());
    assert!(hdr.is_read());

    let encoded = hdr.encode();
    assert_eq!(encoded.len(), VIRTIO_I2C_OUT_HDR_LEN);
    assert_eq!(encoded, [0xa0, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00]);
    assert_eq!(VirtioI2cOutHdr::decode(&encoded), Ok(hdr));
}

#[test]
fn out_hdr_rejects_bad_addr_padding_flags_and_truncation() {
    // 7-bit address out of range.
    assert_eq!(VirtioI2cOutHdr::from_7bit_addr(0x80, 0), Err(Errno::Einval));
    // Odd wire address (bit 0 set).
    assert_eq!(VirtioI2cOutHdr::new(0x51, 0, 0), Err(Errno::Einval));
    // Wire address above 0x7f << 1.
    assert_eq!(VirtioI2cOutHdr::new(0x0100, 0, 0), Err(Errno::Einval));
    // Non-zero padding.
    assert_eq!(VirtioI2cOutHdr::new(0x50 << 1, 1, 0), Err(Errno::Einval));
    // Unknown flag bit.
    assert_eq!(VirtioI2cOutHdr::from_7bit_addr(0x50, 0x04), Err(Errno::Einval));
    // Truncated and oversized buffers.
    assert_eq!(VirtioI2cOutHdr::decode(&[]), Err(Errno::Einval));
    assert_eq!(VirtioI2cOutHdr::decode(&[0; 7]), Err(Errno::Einval));
    assert_eq!(VirtioI2cOutHdr::decode(&[0; 9]), Err(Errno::Einval));
}

#[test]
fn in_hdr_roundtrip_and_validation() {
    let ok_bytes = VirtioI2cInHdr::OK.encode();
    let err_bytes = VirtioI2cInHdr::ERR.encode();
    assert_eq!(ok_bytes.len(), VIRTIO_I2C_IN_HDR_LEN);
    assert_eq!(VirtioI2cInHdr::decode(&ok_bytes), Ok(VirtioI2cInHdr::OK));
    assert_eq!(VirtioI2cInHdr::decode(&err_bytes), Ok(VirtioI2cInHdr::ERR));

    assert_eq!(VirtioI2cInHdr::decode(&[2]), Err(Errno::Einval));
    assert_eq!(VirtioI2cInHdr::decode(&[]), Err(Errno::Einval));
    assert_eq!(VirtioI2cInHdr::decode(&[0, 0]), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let Ok(hdr1) = VirtioI2cOutHdr::from_7bit_addr(0x28, VIRTIO_I2C_FLAGS_M_RD) else {
        panic!("expected valid header");
    };
    let Ok(hdr2) = VirtioI2cOutHdr::from_7bit_addr(0x29, VIRTIO_I2C_FLAGS_M_RD) else {
        panic!("expected valid header");
    };

    let h_none = hash_state(&hdr1, None);
    let h_ok = hash_state(&hdr1, Some(&VirtioI2cInHdr::OK));
    let h_err = hash_state(&hdr1, Some(&VirtioI2cInHdr::ERR));
    let h_other = hash_state(&hdr2, Some(&VirtioI2cInHdr::OK));

    assert_eq!(h_ok, hash_state(&hdr1, Some(&VirtioI2cInHdr::OK)));
    assert_ne!(h_none, h_ok);
    assert_ne!(h_ok, h_err);
    assert_ne!(h_ok, h_other);
}
