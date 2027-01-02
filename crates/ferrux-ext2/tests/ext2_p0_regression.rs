use ferrux_ext2::{
    EXT2_BLOCK_GROUP_DESC_SIZE, EXT2_DYNAMIC_REV, EXT2_FEATURE_INCOMPAT_FILETYPE, EXT2_FT_DIR,
    EXT2_FT_REG_FILE, EXT2_ROOT_INO, EXT2_SUPER_MAGIC, EXT2_SUPERBLOCK_OFFSET, EXT2_VALID_FS,
    Ext2Error, Ext2Fs, S_IFDIR, S_IFREG,
};

fn put_u16(buf: &mut [u8], off: usize, val: u16) {
    if let Some(dst) = buf.get_mut(off..off.saturating_add(2)) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    if let Some(dst) = buf.get_mut(off..off.saturating_add(4)) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn put_bytes(buf: &mut [u8], off: usize, data: &[u8]) {
    if let Some(dst) = buf.get_mut(off..off.saturating_add(data.len())) {
        dst.copy_from_slice(data);
    }
}

fn build_minimal_ext2(feature_incompat: u32, root_dir_size: u32) -> Vec<u8> {
    let bsz = 1024usize;
    let total_blocks = 17u32;
    let mut img = vec![0u8; (total_blocks as usize).saturating_mul(bsz)];

    let sb_off = EXT2_SUPERBLOCK_OFFSET;
    put_u32(&mut img, sb_off, 16);
    put_u32(&mut img, sb_off.saturating_add(4), total_blocks);
    put_u32(&mut img, sb_off.saturating_add(12), 8);
    put_u32(&mut img, sb_off.saturating_add(16), 14);
    put_u32(&mut img, sb_off.saturating_add(20), 1);
    put_u32(&mut img, sb_off.saturating_add(24), 0);
    put_u32(&mut img, sb_off.saturating_add(32), 16);
    put_u32(&mut img, sb_off.saturating_add(36), 16);
    put_u32(&mut img, sb_off.saturating_add(40), 16);
    put_u16(&mut img, sb_off.saturating_add(56), EXT2_SUPER_MAGIC);
    put_u16(&mut img, sb_off.saturating_add(58), EXT2_VALID_FS);
    put_u32(&mut img, sb_off.saturating_add(76), EXT2_DYNAMIC_REV);
    put_u32(&mut img, sb_off.saturating_add(84), 11);
    put_u16(&mut img, sb_off.saturating_add(88), 128);
    put_u32(&mut img, sb_off.saturating_add(96), feature_incompat);

    let bgdt = 2usize.saturating_mul(bsz);
    if bgdt.saturating_add(EXT2_BLOCK_GROUP_DESC_SIZE) <= img.len() {
        put_u32(&mut img, bgdt, 3);
        put_u32(&mut img, bgdt.saturating_add(4), 4);
        put_u32(&mut img, bgdt.saturating_add(8), 5);
        put_u16(&mut img, bgdt.saturating_add(16), 1);
    }

    let itable = 5usize.saturating_mul(bsz);
    let root_off = itable.saturating_add(128);
    put_u16(&mut img, root_off, S_IFDIR | 0o755);
    put_u32(&mut img, root_off.saturating_add(4), root_dir_size);
    put_u16(&mut img, root_off.saturating_add(26), 2);
    put_u32(&mut img, root_off.saturating_add(40), 7);

    let file_off = itable.saturating_add(256);
    put_u16(&mut img, file_off, S_IFREG | 0o644);
    put_u32(&mut img, file_off.saturating_add(4), 4);
    put_u16(&mut img, file_off.saturating_add(26), 1);
    put_u32(&mut img, file_off.saturating_add(40), 8);

    let dir_off = 7usize.saturating_mul(bsz);
    put_u32(&mut img, dir_off, EXT2_ROOT_INO);
    put_u16(&mut img, dir_off.saturating_add(4), 12);
    if let Some(b) = img.get_mut(dir_off.saturating_add(6)) {
        *b = 1;
    }
    if let Some(b) = img.get_mut(dir_off.saturating_add(7)) {
        *b = EXT2_FT_DIR;
    }
    put_bytes(&mut img, dir_off.saturating_add(8), b".");

    let e2 = dir_off.saturating_add(12);
    put_u32(&mut img, e2, 3);
    put_u16(&mut img, e2.saturating_add(4), 1012);
    if let Some(b) = img.get_mut(e2.saturating_add(6)) {
        *b = 5;
    }
    if let Some(b) = img.get_mut(e2.saturating_add(7)) {
        *b = EXT2_FT_REG_FILE;
    }
    put_bytes(&mut img, e2.saturating_add(8), b"hello");
    put_bytes(&mut img, 8usize.saturating_mul(bsz), b"test");
    img
}

#[test]
fn rejects_unsupported_s_feature_incompat_bits() {
    // Supported bit (FILETYPE = 0x2) succeeds.
    let valid = build_minimal_ext2(EXT2_FEATURE_INCOMPAT_FILETYPE, 1024);
    assert!(Ext2Fs::mount(&valid).is_ok());

    // Unsupported incompat bit (e.g. EXT4_FEATURE_INCOMPAT_EXTENTS = 0x40) rejected!
    let unsupported = build_minimal_ext2(EXT2_FEATURE_INCOMPAT_FILETYPE | 0x0040, 1024);
    assert_eq!(
        Ext2Fs::mount(&unsupported).err(),
        Some(Ext2Error::InvalidSuperblock)
    );
}

#[test]
fn bounds_sparse_directory_lookup_to_prevent_dos() -> Result<(), Ext2Error> {
    // Craft a sparse directory claiming ~2 GiB on a 17-block filesystem.
    let crafted = build_minimal_ext2(EXT2_FEATURE_INCOMPAT_FILETYPE, 0x7FFF_F000);
    let fs = Ext2Fs::mount(&crafted)?;
    let root = fs.read_inode(EXT2_ROOT_INO)?;
    assert_eq!(
        fs.lookup_in_dir(&root, b"missing"),
        Err(Ext2Error::InvalidDirEntry)
    );
    Ok(())
}

#[test]
fn rejects_trailing_slash_and_dot_on_regular_files() -> Result<(), Ext2Error> {
    let raw = build_minimal_ext2(EXT2_FEATURE_INCOMPAT_FILETYPE, 1024);
    let fs = Ext2Fs::mount(&raw)?;

    assert!(fs.resolve_path("/hello").is_ok());
    assert!(fs.resolve_path("/").is_ok());
    assert_eq!(fs.resolve_path("/hello/"), Err(Ext2Error::NotADirectory));
    assert_eq!(fs.resolve_path("/hello/."), Err(Ext2Error::NotADirectory));
    assert_eq!(fs.resolve_path("/hello/.."), Err(Ext2Error::NotADirectory));
    Ok(())
}
