use ferrux_types::Errno;
use ferrux_vmdk::{
    VMDK_MAX_GRAIN_SIZE, VMDK_SPARSE_HEADER_CORE_LEN, VMDK_SPARSE_MAGIC, VmdkSparseHeader,
};

fn sample_hdr() -> VmdkSparseHeader {
    VmdkSparseHeader {
        magic_number: VMDK_SPARSE_MAGIC,
        version: 1,
        flags: 3,
        capacity: 2_097_152, // 1 GiB in 512B sectors
        grain_size: 128,     // 64 KiB grains
        descriptor_offset: 1,
        descriptor_size: 20,
        num_gtes_per_gt: 512,
        rgd_offset: 21,
        gd_offset: 128,
        over_head: 256,
        unclean_shutdown: 0,
        compress_algorithm: 0,
    }
}

#[test]
fn header_roundtrip_and_capacity_bytes() {
    let hdr = sample_hdr();
    let mut buf = [0u8; VMDK_SPARSE_HEADER_CORE_LEN];
    assert_eq!(hdr.encode(&mut buf), Ok(()));
    assert_eq!(buf.get(0..4), Some(&b"KDMV"[..]));
    assert_eq!(VmdkSparseHeader::decode(&buf), Ok(hdr));
    assert_eq!(hdr.capacity_bytes(), Ok(1_073_741_824));

    let short = [0u8; VMDK_SPARSE_HEADER_CORE_LEN - 1];
    assert_eq!(VmdkSparseHeader::decode(&short), Err(Errno::Einval));

    let mut overflow = hdr;
    overflow.capacity = u64::MAX;
    assert_eq!(overflow.capacity_bytes(), Err(Errno::Einval));
}

#[test]
fn validation_rejects_bad_magic_version_and_grain_size() {
    let base = sample_hdr();
    let mut buf = [0u8; VMDK_SPARSE_HEADER_CORE_LEN];

    let mut bad_magic = base;
    bad_magic.magic_number = 0xDEAD_BEEF;
    assert_eq!(bad_magic.encode(&mut buf), Err(Errno::Einval));

    let mut ver0 = base;
    ver0.version = 0;
    assert_eq!(ver0.validate(), Err(Errno::Einval));

    let mut ver4 = base;
    ver4.version = 4;
    assert_eq!(ver4.validate(), Err(Errno::Einval));

    let mut zero_cap = base;
    zero_cap.capacity = 0;
    assert_eq!(zero_cap.validate(), Err(Errno::Einval));

    let mut zero_grain = base;
    zero_grain.grain_size = 0;
    assert_eq!(zero_grain.validate(), Err(Errno::Einval));

    let mut non_pow2_grain = base;
    non_pow2_grain.grain_size = 96;
    assert_eq!(non_pow2_grain.validate(), Err(Errno::Einval));

    let mut huge_grain = base;
    huge_grain.grain_size = VMDK_MAX_GRAIN_SIZE.wrapping_mul(2);
    assert_eq!(huge_grain.validate(), Err(Errno::Einval));

    let mut bad_gtes = base;
    bad_gtes.num_gtes_per_gt = 300;
    assert_eq!(bad_gtes.validate(), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let hdr = sample_hdr();
    let h1 = hdr.hash_state();
    let h2 = hdr.hash_state();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);

    let mut changed = hdr;
    changed.compress_algorithm = 1;
    assert_ne!(h1, changed.hash_state());

    let mut dirty = hdr;
    dirty.unclean_shutdown = 1;
    assert_ne!(h1, dirty.hash_state());
}
