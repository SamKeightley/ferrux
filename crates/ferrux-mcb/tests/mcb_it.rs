use ferrux_mcb::{
    MCB_DTYPE_GENERAL, MCB_GDD_SIZE, MCB_HDR_SIZE, MCB_MAX_DEV_ID, MCB_MAX_DTYPE, MCB_MAX_FIELD6,
    McbGeneralDevice, McbHeader,
};
use ferrux_types::Errno;

#[test]
fn header_bitfield_roundtrip_and_bounds() {
    let hdr = McbHeader::new(MCB_MAX_DTYPE, MCB_MAX_DEV_ID, MCB_MAX_FIELD6, 0x15, 0x2A).unwrap();
    let mut buf = [0u8; MCB_HDR_SIZE];
    assert_eq!(hdr.encode(&mut buf), Ok(MCB_HDR_SIZE));
    assert_eq!(McbHeader::decode(&buf), Ok(hdr));

    // Exact bitfield packing check.
    let raw = hdr.to_raw().unwrap();
    assert_eq!((raw >> 28) & 0x0F, u32::from(MCB_MAX_DTYPE));
    assert_eq!((raw >> 18) & 0x03FF, u32::from(MCB_MAX_DEV_ID));
    assert_eq!((raw >> 12) & 0x3F, u32::from(MCB_MAX_FIELD6));
    assert_eq!((raw >> 6) & 0x3F, 0x15);
    assert_eq!(raw & 0x3F, 0x2A);

    // Out-of-range fields rejected.
    assert_eq!(McbHeader::new(0x10, 0, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(McbHeader::new(0, 0x0400, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(McbHeader::new(0, 0, 0x40, 0, 0), Err(Errno::Einval));
    assert_eq!(McbHeader::new(0, 0, 0, 0x40, 0), Err(Errno::Einval));
    assert_eq!(McbHeader::new(0, 0, 0, 0, 0x40), Err(Errno::Einval));
}

#[test]
fn general_device_roundtrip_and_validation() {
    let dev = McbGeneralDevice::new(0x0045, 2, 1, 7, 0x1000, 0x0400).unwrap();
    assert_eq!(dev.hdr.dtype, MCB_DTYPE_GENERAL);
    assert_eq!(dev.end(), Ok(0x1400));

    let mut buf = [0u8; MCB_GDD_SIZE];
    assert_eq!(dev.encode(&mut buf), Ok(MCB_GDD_SIZE));
    assert_eq!(McbGeneralDevice::decode(&buf), Ok(dev));

    // Non-general dtype rejected on decode and encode.
    let mut bad_dtype = buf;
    bad_dtype[3] |= 0x10; // set dtype = 1 in MSB nibble
    assert_eq!(McbGeneralDevice::decode(&bad_dtype), Err(Errno::Einval));
    let mut bad_dev = dev;
    bad_dev.hdr.dtype = 1;
    assert_eq!(bad_dev.encode(&mut buf), Err(Errno::Einval));

    // Zero size rejected.
    assert_eq!(McbGeneralDevice::new(1, 0, 0, 0, 0x100, 0), Err(Errno::Einval));

    // Overflowing offset + size rejected.
    assert_eq!(
        McbGeneralDevice::new(1, 0, 0, 0, u32::MAX - 0x0F, 0x20),
        Err(Errno::Einval)
    );
}

#[test]
fn truncation_rejection() {
    assert_eq!(
        McbHeader::decode(&[0u8; MCB_HDR_SIZE - 1]),
        Err(Errno::Einval)
    );
    assert_eq!(
        McbGeneralDevice::decode(&[0u8; MCB_GDD_SIZE - 1]),
        Err(Errno::Einval)
    );

    let hdr = McbHeader::new(0, 1, 2, 3, 4).unwrap();
    let mut short3 = [0u8; MCB_HDR_SIZE - 1];
    assert_eq!(hdr.encode(&mut short3), Err(Errno::Einval));

    let dev = McbGeneralDevice::new(1, 2, 3, 4, 0x100, 0x200).unwrap();
    let mut short11 = [0u8; MCB_GDD_SIZE - 1];
    assert_eq!(dev.encode(&mut short11), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let d1 = McbGeneralDevice::new(10, 1, 2, 3, 0x1000, 0x100).unwrap();
    let d2 = McbGeneralDevice::new(10, 1, 2, 3, 0x1000, 0x100).unwrap();
    let d3 = McbGeneralDevice::new(10, 1, 2, 3, 0x1000, 0x200).unwrap();
    assert_eq!(d1.hash_state(), d2.hash_state());
    assert_ne!(d1.hash_state(), d3.hash_state());
    assert_eq!(d1.hdr.hash_state(), d2.hdr.hash_state());
}
