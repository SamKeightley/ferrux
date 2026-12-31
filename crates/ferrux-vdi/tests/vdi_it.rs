use ferrux_types::Errno;
use ferrux_vdi::{
    VDI_HEADER_SIZE, VDI_IMAGE_SIGNATURE, VDI_MIN_BLOCK_SIZE, VDI_MIN_HEADER_SIZE,
    VDI_PRE_HEADER_OFFSET, VDI_PRE_HEADER_SIZE, VDI_SECTOR_SIZE, VDI_VERSION_MAJOR,
    VDI_VERSION_MINOR, VdiHeader11, VdiPreHeader,
};

fn sample_pre_header() -> VdiPreHeader {
    VdiPreHeader {
        image_signature: VDI_IMAGE_SIGNATURE,
        version_major: VDI_VERSION_MAJOR,
        version_minor: VDI_VERSION_MINOR,
        header_size: VDI_MIN_HEADER_SIZE,
    }
}

fn sample_header() -> VdiHeader11 {
    VdiHeader11 {
        image_type: 1,
        image_flags: 0,
        offset_blocks: 0x0010_0000,
        offset_data: 0x0020_0000,
        sector_size: VDI_SECTOR_SIZE,
        disk_size: 1024 * 1024 * 1024,
        block_size: 1024 * 1024,
        blocks_in_hdd: 1024,
        blocks_allocated: 128,
        uuid_create: [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0,
            0xF0, 0x01,
        ],
    }
}

#[test]
fn pre_header_roundtrip_and_offset_decode() {
    let pre = sample_pre_header();
    let encoded_res = pre.encode();
    assert!(encoded_res.is_ok());
    let Ok(encoded) = encoded_res else {
        return;
    };
    assert_eq!(encoded.len(), VDI_PRE_HEADER_SIZE);
    assert_eq!(VdiPreHeader::decode(&encoded), Ok(pre));

    let mut image = [0u8; VDI_PRE_HEADER_OFFSET + VDI_PRE_HEADER_SIZE];
    if let Some(slot) = image.get_mut(VDI_PRE_HEADER_OFFSET..) {
        slot.copy_from_slice(&encoded);
    }
    assert_eq!(VdiPreHeader::decode_at_offset(&image), Ok(pre));

    // Invalid signature, version, header_size
    let mut bad_sig = pre;
    bad_sig.image_signature = 0xDEAD_BEEF;
    assert_eq!(bad_sig.encode(), Err(Errno::Einval));

    let mut bad_ver = pre;
    bad_ver.version_minor = 2;
    assert_eq!(bad_ver.validate(), Err(Errno::Einval));

    let mut small_hdr = pre;
    small_hdr.header_size = VDI_MIN_HEADER_SIZE.saturating_sub(1);
    assert_eq!(small_hdr.validate(), Err(Errno::Einval));
}

#[test]
fn header_roundtrip_and_validation() {
    let hdr = sample_header();
    let encoded_res = hdr.encode();
    assert!(encoded_res.is_ok());
    let Ok(encoded) = encoded_res else {
        return;
    };
    assert_eq!(encoded.len(), VDI_HEADER_SIZE);
    assert_eq!(VdiHeader11::decode(&encoded), Ok(hdr));

    // Valid image_type 1..=4
    for t in 1u32..=4 {
        let mut h = hdr;
        h.image_type = t;
        assert!(h.validate().is_ok());
    }
    for bad_t in [0u32, 5] {
        let mut h = hdr;
        h.image_type = bad_t;
        assert_eq!(h.validate(), Err(Errno::Einval));
    }

    // Sector size must be 512
    let mut bad_sec = hdr;
    bad_sec.sector_size = 4096;
    assert_eq!(bad_sec.validate(), Err(Errno::Einval));

    // Disk size must be > 0
    let mut zero_disk = hdr;
    zero_disk.disk_size = 0;
    assert_eq!(zero_disk.validate(), Err(Errno::Einval));

    // Block size power of 2 >= 4096
    let mut min_bs = hdr;
    min_bs.block_size = VDI_MIN_BLOCK_SIZE;
    assert!(min_bs.validate().is_ok());

    for bad_bs in [0u32, 2048, 6000] {
        let mut h = hdr;
        h.block_size = bad_bs;
        assert_eq!(h.validate(), Err(Errno::Einval));
    }

    // blocks_allocated <= blocks_in_hdd
    let mut over_alloc = hdr;
    over_alloc.blocks_allocated = hdr.blocks_in_hdd.saturating_add(1);
    assert_eq!(over_alloc.validate(), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let pre = sample_pre_header();
    let hdr = sample_header();
    assert_eq!(pre.hash_state(), pre.hash_state());
    assert_eq!(hdr.hash_state(), hdr.hash_state());

    let mut changed_hdr = hdr;
    changed_hdr.blocks_allocated = changed_hdr.blocks_allocated.saturating_add(1);
    assert_ne!(hdr.hash_state(), changed_hdr.hash_state());
}
