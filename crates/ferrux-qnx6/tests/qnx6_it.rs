use ferrux_types::Errno;
use ferrux_qnx6::{
    QNX6_MAX_BLOCKSIZE, QNX6_MIN_BLOCKSIZE, QNX6_SUPER_MAGIC, QNX6_SUPERBLOCK_SIZE,
    Qnx6Superblock,
};

fn sample_superblock() -> Qnx6Superblock {
    Qnx6Superblock {
        sb_magic: QNX6_SUPER_MAGIC,
        sb_checksum: 0xDEAD_BEEF,
        sb_serial: 42,
        sb_ctime: 1_700_000_000,
        sb_atime: 1_700_001_000,
        sb_flags: 0x0001,
        sb_version1: 1,
        sb_version2: 0,
        sb_volumeid: *b"FERRUX_QNX6_VOL!",
        sb_hostname: *b"ferrux-node-0001",
        sb_blocksize: 4096,
        sb_num_inodes: 8192,
        sb_free_inodes: 4096,
        sb_num_blocks: 65536,
        sb_free_blocks: 32768,
        sb_allocgroup: 128,
        sb_num_groups: 512,
    }
}

#[test]
fn superblock_roundtrip() {
    let sb = sample_superblock();
    let encoded_res = sb.encode();
    assert!(encoded_res.is_ok());
    let Ok(encoded) = encoded_res else {
        return;
    };
    assert_eq!(encoded.len(), QNX6_SUPERBLOCK_SIZE);

    let decoded_res = Qnx6Superblock::decode(&encoded);
    assert_eq!(decoded_res, Ok(sb));

    // Short buffer rejected
    if let Some(short) = encoded.get(0..QNX6_SUPERBLOCK_SIZE.saturating_sub(1)) {
        assert_eq!(Qnx6Superblock::decode(short), Err(Errno::Einval));
    }
}

#[test]
fn validates_magic_blocksize_and_counts() {
    let base = sample_superblock();

    // Bad magic
    let mut bad = base;
    bad.sb_magic = 0x1234_5678;
    assert_eq!(bad.encode(), Err(Errno::Einval));

    // Boundary valid blocksizes
    let mut min_bs = base;
    min_bs.sb_blocksize = QNX6_MIN_BLOCKSIZE;
    assert!(min_bs.validate().is_ok());

    let mut max_bs = base;
    max_bs.sb_blocksize = QNX6_MAX_BLOCKSIZE;
    assert!(max_bs.validate().is_ok());

    // Invalid blocksizes: non-power-of-two, too small, too large
    for invalid_bs in [0u32, 256, 1500, 65536] {
        let mut s = base;
        s.sb_blocksize = invalid_bs;
        assert_eq!(s.validate(), Err(Errno::Einval));
    }

    // Zero counts rejected
    let mut zero_inodes = base;
    zero_inodes.sb_num_inodes = 0;
    assert_eq!(zero_inodes.validate(), Err(Errno::Einval));

    let mut zero_blocks = base;
    zero_blocks.sb_num_blocks = 0;
    assert_eq!(zero_blocks.validate(), Err(Errno::Einval));

    let mut zero_groups = base;
    zero_groups.sb_num_groups = 0;
    assert_eq!(zero_groups.validate(), Err(Errno::Einval));

    // free_blocks > num_blocks rejected
    let mut over_free = base;
    over_free.sb_free_blocks = base.sb_num_blocks.saturating_add(1);
    assert_eq!(over_free.validate(), Err(Errno::Einval));

    // free_blocks == num_blocks allowed
    let mut all_free = base;
    all_free.sb_free_blocks = base.sb_num_blocks;
    assert!(all_free.validate().is_ok());
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let base = sample_superblock();
    let h1 = base.hash_state();
    let h2 = base.hash_state();
    assert_eq!(h1, h2);

    let mut modified = base;
    modified.sb_serial = modified.sb_serial.saturating_add(1);
    assert_ne!(h1, modified.hash_state());
}