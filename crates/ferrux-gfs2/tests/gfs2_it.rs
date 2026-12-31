use ferrux_gfs2::{
    GFS2_FORMAT_FS_1801, GFS2_FORMAT_FS_1802, GFS2_FORMAT_MULTI, GFS2_FORMAT_SB, GFS2_LOCKNAME_LEN,
    GFS2_MAGIC, GFS2_META_HEADER_LEN, GFS2_METATYPE_SB, GFS2_SUPERBLOCK_CORE_LEN, Gfs2MetaHeader,
    Gfs2Superblock,
};
use ferrux_types::Errno;

fn fixed_name(s: &[u8]) -> [u8; GFS2_LOCKNAME_LEN] {
    let mut out = [0u8; GFS2_LOCKNAME_LEN];
    if let Some(dst) = out.get_mut(..s.len()) {
        dst.copy_from_slice(s);
    }
    out
}

fn sample_sb() -> Gfs2Superblock {
    Gfs2Superblock {
        mh_header: Gfs2MetaHeader {
            mh_magic: GFS2_MAGIC,
            mh_type: GFS2_METATYPE_SB,
            mh_format: GFS2_FORMAT_SB,
            mh_jid: 0,
        },
        sb_fs_format: GFS2_FORMAT_FS_1802,
        sb_multihost_format: GFS2_FORMAT_MULTI,
        sb_bsize: 4096,
        sb_bsize_shift: 12,
        sb_master_dir_no: 2,
        sb_root_dir_no: 19,
        sb_lockproto: fixed_name(b"lock_nolock"),
        sb_locktable: fixed_name(b"cluster:ferrux"),
        sb_uuid: [
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99,
        ],
    }
}

#[test]
fn meta_header_and_superblock_roundtrip() {
    let sb = sample_sb();
    let mut hbuf = [0u8; GFS2_META_HEADER_LEN];
    assert_eq!(sb.mh_header.encode(&mut hbuf), Ok(()));
    assert_eq!(hbuf.get(0..4), Some(&[0x01, 0x16, 0x19, 0x70][..]));
    assert_eq!(Gfs2MetaHeader::decode(&hbuf), Ok(sb.mh_header));

    let mut buf = [0u8; GFS2_SUPERBLOCK_CORE_LEN];
    assert_eq!(sb.encode(&mut buf), Ok(()));
    assert_eq!(Gfs2Superblock::decode(&buf), Ok(sb));

    let mut v1801 = sb;
    v1801.sb_fs_format = GFS2_FORMAT_FS_1801;
    v1801.sb_bsize = 512;
    v1801.sb_bsize_shift = 9;
    assert_eq!(v1801.encode(&mut buf), Ok(()));
    assert_eq!(Gfs2Superblock::decode(&buf), Ok(v1801));

    let short_hdr = [0u8; GFS2_META_HEADER_LEN - 1];
    assert_eq!(Gfs2MetaHeader::decode(&short_hdr), Err(Errno::Einval));
    let short_sb = [0u8; GFS2_SUPERBLOCK_CORE_LEN - 1];
    assert_eq!(Gfs2Superblock::decode(&short_sb), Err(Errno::Einval));
}

#[test]
fn validation_rejects_bad_magic_format_bsize_and_shift() {
    let base = sample_sb();
    let mut buf = [0u8; GFS2_SUPERBLOCK_CORE_LEN];

    let mut bad_magic = base;
    bad_magic.mh_header.mh_magic = 0xDEAD_BEEF;
    assert_eq!(bad_magic.encode(&mut buf), Err(Errno::Einval));

    let mut bad_fs_fmt = base;
    bad_fs_fmt.sb_fs_format = 1800;
    assert_eq!(bad_fs_fmt.validate(), Err(Errno::Einval));

    let mut bad_multi_fmt = base;
    bad_multi_fmt.sb_multihost_format = 1901;
    assert_eq!(bad_multi_fmt.validate(), Err(Errno::Einval));

    let mut small_bsize = base;
    small_bsize.sb_bsize = 256;
    small_bsize.sb_bsize_shift = 8;
    assert_eq!(small_bsize.validate(), Err(Errno::Einval));

    let mut large_bsize = base;
    large_bsize.sb_bsize = 8192;
    large_bsize.sb_bsize_shift = 13;
    assert_eq!(large_bsize.validate(), Err(Errno::Einval));

    let mut non_pow2 = base;
    non_pow2.sb_bsize = 3072;
    non_pow2.sb_bsize_shift = 3072u32.trailing_zeros();
    assert_eq!(non_pow2.validate(), Err(Errno::Einval));

    let mut bad_shift = base;
    bad_shift.sb_bsize_shift = 11;
    assert_eq!(bad_shift.validate(), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let sb = sample_sb();
    let h1 = sb.hash_state();
    let h2 = sb.hash_state();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    assert_eq!(sb.mh_header.hash_state(), sb.mh_header.hash_state());

    let mut changed_root = sb;
    changed_root.sb_root_dir_no = sb.sb_root_dir_no.wrapping_add(1);
    assert_ne!(h1, changed_root.hash_state());

    let mut changed_uuid = sb;
    if let Some(b) = changed_uuid.sb_uuid.get_mut(0) {
        *b ^= 0x01;
    }
    assert_ne!(h1, changed_uuid.hash_state());
}
