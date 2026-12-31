use ferrux_bcachefs::{BCH_SB_LEN, BCH_SB_MAGIC, BCH_SB_OFFSET, BchSuperblock};
use ferrux_types::Errno;

fn sample_bch_sb() -> BchSuperblock {
    let mut label = [0u8; 32];
    label[..6].copy_from_slice(b"ferrux");
    BchSuperblock {
        csum: [0xaa; 16],
        version: 1024,
        version_min: 1020,
        magic: BCH_SB_MAGIC,
        uuid: [1u8; 16],
        user_uuid: [2u8; 16],
        label,
        offset: 8,
        seq: 17,
        block_size: 8,
        dev_idx: 1,
        nr_devices: 3,
        u64s: 64,
        time_base_lo: 1_700_000_000,
        time_base_hi: 0,
        flags: [1, 2, 3, 4, 5, 6, 7, 8],
    }
}

#[test]
fn roundtrip_core_superblock() {
    assert_eq!(BCH_SB_OFFSET, 4096);

    let sb = sample_bch_sb();
    let encoded = sb.encode();
    assert_eq!(encoded.len(), BCH_SB_LEN);
    assert_eq!(&encoded[24..40], &BCH_SB_MAGIC);

    assert_eq!(BchSuperblock::decode(&encoded), Ok(sb));
}

#[test]
fn rejects_truncation_magic_version_block_size_and_devices() {
    let sb = sample_bch_sb();
    let encoded = sb.encode();

    assert_eq!(BchSuperblock::decode(&encoded[..207]), Err(Errno::Einval));

    // Bad magic.
    let mut bad_magic = sb;
    bad_magic.magic[0] ^= 0xff;
    assert_eq!(
        BchSuperblock::decode(&bad_magic.encode()),
        Err(Errno::Einval)
    );

    // Zero version.
    let mut zero_ver = sb;
    zero_ver.version = 0;
    assert_eq!(
        BchSuperblock::decode(&zero_ver.encode()),
        Err(Errno::Einval)
    );

    // Zero block_size.
    let mut zero_bs = sb;
    zero_bs.block_size = 0;
    assert_eq!(BchSuperblock::decode(&zero_bs.encode()), Err(Errno::Einval));

    // Zero nr_devices.
    let mut zero_nr = sb;
    zero_nr.nr_devices = 0;
    zero_nr.dev_idx = 0;
    assert_eq!(BchSuperblock::decode(&zero_nr.encode()), Err(Errno::Einval));

    // dev_idx >= nr_devices.
    let mut bad_idx = sb;
    bad_idx.dev_idx = bad_idx.nr_devices;
    assert_eq!(BchSuperblock::decode(&bad_idx.encode()), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let sb1 = sample_bch_sb();
    let mut sb2 = sb1;
    sb2.seq = 18;

    assert_eq!(sb1.hash_state(), sb1.hash_state());
    assert_ne!(sb1.hash_state(), sb2.hash_state());
}
