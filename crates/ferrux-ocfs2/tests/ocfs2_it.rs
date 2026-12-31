#![forbid(unsafe_code)]

use ferrux_ocfs2::{OCFS2_SB_HDR_LEN, OCFS2_SUPER_BLOCK_SIGNATURE, Ocfs2Superblock};
use ferrux_types::Errno;

fn sample_sb() -> Ocfs2Superblock {
    let mut s_label = [0u8; 64];
    s_label[..9].copy_from_slice(b"ocfs2_vol");
    Ocfs2Superblock {
        i_signature: OCFS2_SUPER_BLOCK_SIGNATURE,
        s_major_rev_level: 0,
        s_minor_rev_level: 90,
        s_mnt_count: 1,
        s_max_mnt_count: 20,
        s_state: 1,
        s_errors: 0,
        s_blocksize_bits: 12,
        s_clustersize_bits: 16,
        s_max_slots: 4,
        s_root_blkno: 5,
        s_system_dir_blkno: 6,
        s_feature_compat: 0x01,
        s_feature_incompat: 0x02,
        s_feature_ro_compat: 0x04,
        s_uuid: [0xA5; 16],
        s_label,
    }
}

#[test]
fn superblock_roundtrip_and_size_helpers() -> Result<(), Errno> {
    let sb = sample_sb();
    assert_eq!(sb.block_size()?, 4096);
    assert_eq!(sb.cluster_size()?, 65_536);

    let mut raw = [0u8; OCFS2_SB_HDR_LEN];
    assert_eq!(sb.encode(&mut raw)?, OCFS2_SB_HDR_LEN);
    let decoded = Ocfs2Superblock::decode(&raw)?;
    assert_eq!(decoded, sb);

    let mut min_sb = sb;
    min_sb.s_blocksize_bits = 9;
    min_sb.s_clustersize_bits = 12;
    assert_eq!(min_sb.block_size()?, 512);
    assert_eq!(min_sb.cluster_size()?, 4096);
    assert_eq!(min_sb.encode(&mut raw)?, OCFS2_SB_HDR_LEN);

    let mut max_sb = sb;
    max_sb.s_clustersize_bits = 20;
    assert_eq!(max_sb.cluster_size()?, 1_048_576);
    assert_eq!(max_sb.encode(&mut raw)?, OCFS2_SB_HDR_LEN);

    Ok(())
}

#[test]
fn signature_shift_and_slots_validation() {
    let mut raw = [0u8; OCFS2_SB_HDR_LEN];

    let bad_sig = Ocfs2Superblock {
        i_signature: *b"NOTOCFS\0",
        ..sample_sb()
    };
    assert_eq!(bad_sig.encode(&mut raw), Err(Errno::Einval));

    let bad_bs_low = Ocfs2Superblock {
        s_blocksize_bits: 8,
        ..sample_sb()
    };
    assert_eq!(bad_bs_low.block_size(), Err(Errno::Einval));
    assert_eq!(bad_bs_low.encode(&mut raw), Err(Errno::Einval));

    let bad_bs_high = Ocfs2Superblock {
        s_blocksize_bits: 13,
        ..sample_sb()
    };
    assert_eq!(bad_bs_high.block_size(), Err(Errno::Einval));
    assert_eq!(bad_bs_high.encode(&mut raw), Err(Errno::Einval));

    let bad_cs_low = Ocfs2Superblock {
        s_clustersize_bits: 11,
        ..sample_sb()
    };
    assert_eq!(bad_cs_low.cluster_size(), Err(Errno::Einval));
    assert_eq!(bad_cs_low.encode(&mut raw), Err(Errno::Einval));

    let bad_cs_high = Ocfs2Superblock {
        s_clustersize_bits: 21,
        ..sample_sb()
    };
    assert_eq!(bad_cs_high.cluster_size(), Err(Errno::Einval));
    assert_eq!(bad_cs_high.encode(&mut raw), Err(Errno::Einval));

    let bad_major = Ocfs2Superblock {
        s_major_rev_level: 1,
        ..sample_sb()
    };
    assert_eq!(bad_major.encode(&mut raw), Err(Errno::Einval));

    let zero_slots = Ocfs2Superblock {
        s_max_slots: 0,
        ..sample_sb()
    };
    assert_eq!(zero_slots.encode(&mut raw), Err(Errno::Einval));

    assert_eq!(sample_sb().encode(&mut [0u8; 32]), Err(Errno::Enospc));
    assert_eq!(Ocfs2Superblock::decode(&[0u8; 32]), Err(Errno::Einval));
}

#[test]
fn deterministic_hash_state() {
    let s1 = sample_sb();
    let s2 = sample_sb();
    let s3 = Ocfs2Superblock {
        s_max_slots: 8,
        ..sample_sb()
    };
    assert_eq!(s1.hash_state(), s2.hash_state());
    assert_ne!(s1.hash_state(), s3.hash_state());
}