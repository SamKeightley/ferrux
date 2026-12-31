use ferrux_apfs::{APFS_NX_LEN, APFS_NX_MAGIC, ApfsNxSuperblock, fletcher64};
use ferrux_types::Errno;

fn sample_nx() -> ApfsNxSuperblock {
    ApfsNxSuperblock {
        cksum: 0,
        oid: 1,
        xid: 7,
        obj_type: 0x8000_0001,
        obj_subtype: 0,
        nx_magic: APFS_NX_MAGIC,
        nx_block_size: 4096,
        nx_block_count: 131_072,
        nx_features: 0x2,
        nx_readonly_compatible_features: 0,
        nx_incompatible_features: 0x1,
        nx_uuid: [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
        ],
        nx_next_oid: 1024,
        nx_next_xid: 8,
    }
}

#[test]
fn roundtrip_and_fletcher64_verification() {
    let sb = sample_nx();
    let encoded = sb.encode();
    assert_eq!(encoded.len(), APFS_NX_LEN);
    assert_eq!(&encoded[32..36], b"NXSB");

    let expected_sum = fletcher64(&encoded[8..]);
    let decoded = ApfsNxSuperblock::decode(&encoded);
    let mut expected_sb = sb;
    expected_sb.cksum = expected_sum;
    assert_eq!(decoded, Ok(expected_sb));

    // Also verifies full-length (4096-byte) container block buffers.
    let mut block = [0u8; 4096];
    block[..APFS_NX_LEN].copy_from_slice(&encoded);
    let block_sum = fletcher64(&block[8..]);
    block[..8].copy_from_slice(&block_sum.to_le_bytes());
    expected_sb.cksum = block_sum;
    assert_eq!(ApfsNxSuperblock::decode(&block), Ok(expected_sb));
}

#[test]
fn rejects_tamper_truncation_magic_blocksize_and_count() {
    let sb = sample_nx();
    let encoded = sb.encode();

    assert_eq!(ApfsNxSuperblock::decode(&encoded[..103]), Err(Errno::Einval));

    // Bit flip in payload triggers Fletcher-64 mismatch.
    let mut tampered = encoded;
    tampered[40] ^= 0x01;
    assert_eq!(ApfsNxSuperblock::decode(&tampered), Err(Errno::Einval));

    // Bad magic with recomputed checksum still fails validation.
    let mut bad_magic = sb;
    bad_magic.nx_magic = 0x4150_4653;
    assert_eq!(
        ApfsNxSuperblock::decode(&bad_magic.encode()),
        Err(Errno::Einval)
    );

    // Invalid block sizes.
    for bad_bs in [0, 2048, 6000, 131_072] {
        let mut bad = sb;
        bad.nx_block_size = bad_bs;
        assert_eq!(ApfsNxSuperblock::decode(&bad.encode()), Err(Errno::Einval));
    }

    // Zero block count.
    let mut zero_cnt = sb;
    zero_cnt.nx_block_count = 0;
    assert_eq!(
        ApfsNxSuperblock::decode(&zero_cnt.encode()),
        Err(Errno::Einval)
    );
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let sb1 = sample_nx();
    let mut sb2 = sb1;
    sb2.xid = 9;

    assert_eq!(sb1.hash_state(), sb1.hash_state());
    assert_ne!(sb1.hash_state(), sb2.hash_state());
}
