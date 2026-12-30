use ferrux_f2fs::{
    F2FS_MAGIC, F2FS_SUPER_CORE_LEN, F2FS_SUPER_OFFSET, F2fsSuperblock,
};
use ferrux_types::Errno;

fn sample_sb() -> F2fsSuperblock {
    F2fsSuperblock {
        magic: F2FS_MAGIC,
        major_ver: 1,
        minor_ver: 16,
        log_sectorsize: 9,
        log_sectors_per_block: 3,
        log_blocksize: 12,
        log_blocks_per_seg: 9,
        segs_per_sec: 1,
        secs_per_zone: 1,
        checksum_offset: 0,
        block_count: 262_144,
        section_count: 512,
        segment_count: 512,
        segment_count_ckpt: 2,
        segment_count_sit: 2,
        segment_count_nat: 4,
        segment_count_ssa: 2,
        segment_count_main: 502,
        root_ino: 3,
        node_ino: 1,
        meta_ino: 2,
        uuid: [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe,
        ],
    }
}

#[test]
fn roundtrip_and_volume_offset_decode() {
    let sb = sample_sb();
    let mut buf = [0u8; F2FS_SUPER_CORE_LEN];
    assert_eq!(sb.encode(&mut buf), Ok(()));
    assert_eq!(buf.get(0..4), Some(&[0x10, 0x20, 0xf5, 0xf2][..]));

    let decoded = F2fsSuperblock::decode(&buf);
    assert_eq!(decoded, Ok(sb));

    let mut volume = [0u8; F2FS_SUPER_OFFSET + F2FS_SUPER_CORE_LEN];
    let Some(dst) = volume.get_mut(F2FS_SUPER_OFFSET..) else {
        return;
    };
    dst.copy_from_slice(&buf);
    assert_eq!(F2fsSuperblock::decode_from_volume(&volume), Ok(sb));

    let short = [0u8; F2FS_SUPER_CORE_LEN - 1];
    assert_eq!(F2fsSuperblock::decode(&short), Err(Errno::Einval));
    assert_eq!(F2fsSuperblock::decode_from_volume(&buf), Err(Errno::Einval));
}

#[test]
fn validation_rejects_bad_magic_shifts_and_counts() {
    let base = sample_sb();
    let mut buf = [0u8; F2FS_SUPER_CORE_LEN];

    let mut bad_magic = base;
    bad_magic.magic = 0xDEAD_BEEF;
    assert_eq!(bad_magic.encode(&mut buf), Err(Errno::Einval));

    let mut low_sector = base;
    low_sector.log_sectorsize = 8;
    low_sector.log_blocksize = 11;
    assert_eq!(low_sector.validate(), Err(Errno::Einval));

    let mut high_sector = base;
    high_sector.log_sectorsize = 13;
    high_sector.log_blocksize = 16;
    assert_eq!(high_sector.validate(), Err(Errno::Einval));

    let mut bad_spb = base;
    bad_spb.log_sectors_per_block = 4;
    bad_spb.log_blocksize = 13;
    assert_eq!(bad_spb.validate(), Err(Errno::Einval));

    let mut mismatched_blk = base;
    mismatched_blk.log_blocksize = 13;
    assert_eq!(mismatched_blk.validate(), Err(Errno::Einval));

    let mut zero_root = base;
    zero_root.root_ino = 0;
    assert_eq!(zero_root.validate(), Err(Errno::Einval));

    let mut zero_blocks = base;
    zero_blocks.block_count = 0;
    assert_eq!(zero_blocks.validate(), Err(Errno::Einval));

    let mut zero_segs = base;
    zero_segs.segment_count = 0;
    assert_eq!(zero_segs.validate(), Err(Errno::Einval));
}

#[test]
fn block_and_sector_size_helpers() {
    let mut sb = sample_sb();
    assert_eq!(sb.sector_size(), Ok(512));
    assert_eq!(sb.block_size(), Ok(4096));

    sb.log_sectorsize = 12;
    sb.log_sectors_per_block = 0;
    sb.log_blocksize = 12;
    assert_eq!(sb.validate(), Ok(()));
    assert_eq!(sb.sector_size(), Ok(4096));
    assert_eq!(sb.block_size(), Ok(4096));

    sb.log_sectorsize = 12;
    sb.log_sectors_per_block = 3;
    sb.log_blocksize = 15;
    assert_eq!(sb.validate(), Ok(()));
    assert_eq!(sb.sector_size(), Ok(4096));
    assert_eq!(sb.block_size(), Ok(32_768));

    sb.log_sectors_per_block = 4;
    assert_eq!(sb.block_size(), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let sb = sample_sb();
    let h1 = sb.hash_state();
    let h2 = sb.hash_state();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);

    let mut changed = sb;
    changed.block_count = sb.block_count.wrapping_add(1);
    assert_ne!(h1, changed.hash_state());

    let mut changed_uuid = sb;
    if let Some(b) = changed_uuid.uuid.get_mut(0) {
        *b ^= 0x01;
    }
    assert_ne!(h1, changed_uuid.hash_state());
}
