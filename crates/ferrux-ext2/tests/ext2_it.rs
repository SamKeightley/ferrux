#![forbid(unsafe_code)]

use ferrux_ext2::{
    BlockGroupDesc, DirEntryIter, EXT2_BLOCK_GROUP_DESC_SIZE, EXT2_DIND_BLOCK, EXT2_DYNAMIC_REV,
    EXT2_FEATURE_INCOMPAT_FILETYPE, EXT2_FT_DIR, EXT2_FT_REG_FILE, EXT2_GOOD_OLD_REV,
    EXT2_IND_BLOCK, EXT2_INODE_SIZE_REV0, EXT2_NDIR_BLOCKS, EXT2_ROOT_INO, EXT2_SUPER_MAGIC,
    EXT2_SUPERBLOCK_OFFSET, EXT2_TIND_BLOCK, EXT2_VALID_FS, Ext2Error, Ext2Fs, FileType, Inode,
    S_IFDIR, S_IFLNK, S_IFREG, Superblock,
};
use ferrux_types::{DeterministicHasher, Errno};

fn put_u16(buf: &mut [u8], off: usize, val: u16) -> Result<(), Ext2Error> {
    let bytes = val.to_le_bytes();
    let end = off.checked_add(2).ok_or(Ext2Error::ArithmeticOverflow)?;
    let dst = buf.get_mut(off..end).ok_or(Ext2Error::BufferTooShort)?;
    dst.copy_from_slice(&bytes);
    Ok(())
}

fn put_u32(buf: &mut [u8], off: usize, val: u32) -> Result<(), Ext2Error> {
    let bytes = val.to_le_bytes();
    let end = off.checked_add(4).ok_or(Ext2Error::ArithmeticOverflow)?;
    let dst = buf.get_mut(off..end).ok_or(Ext2Error::BufferTooShort)?;
    dst.copy_from_slice(&bytes);
    Ok(())
}

fn put_bytes(buf: &mut [u8], off: usize, data: &[u8]) -> Result<(), Ext2Error> {
    let end = off
        .checked_add(data.len())
        .ok_or(Ext2Error::ArithmeticOverflow)?;
    let dst = buf.get_mut(off..end).ok_or(Ext2Error::BufferTooShort)?;
    dst.copy_from_slice(data);
    Ok(())
}

fn put_byte(buf: &mut [u8], off: usize, val: u8) -> Result<(), Ext2Error> {
    let dst = buf.get_mut(off).ok_or(Ext2Error::BufferTooShort)?;
    *dst = val;
    Ok(())
}

fn write_dir_entry(
    block: &mut [u8],
    offset: usize,
    inode: u32,
    rec_len: u16,
    file_type: u8,
    name: &[u8],
) -> Result<(), Ext2Error> {
    let name_len = u8::try_from(name.len()).map_err(|_| Ext2Error::ArithmeticOverflow)?;
    put_u32(block, offset, inode)?;
    put_u16(block, offset.saturating_add(4), rec_len)?;
    put_byte(block, offset.saturating_add(6), name_len)?;
    put_byte(block, offset.saturating_add(7), file_type)?;
    put_bytes(block, offset.saturating_add(8), name)?;
    Ok(())
}

/// Builds a synthetic 1 KiB-block dynamic-rev Ext2 image with:
/// - Block 0: boot sector
/// - Block 1: superblock
/// - Block 2: BGDT (1 group)
/// - Block 3: block bitmap
/// - Block 4: inode bitmap
/// - Block 5..=8: inode table (16 inodes * 256 bytes = 4096 bytes = 4 blocks)
/// - Block 9: root directory data block (`.`, `..`, deleted slot, `hello.txt`, `sparse.bin`)
/// - Block 10..=21: 12 direct blocks for `hello.txt` (only block 10 and 21 populated)
/// - Block 22: singly-indirect pointer block for `hello.txt`
/// - Block 23: data block referenced by singly-indirect[0]
/// - Block 24: doubly-indirect block for `hello.txt`
/// - Block 25: indirect block referenced by doubly-indirect[0]
/// - Block 26: data block referenced by doubly-indirect[0][0]
/// - Block 27: triply-indirect block for `hello.txt`
/// - Block 28: doubly-indirect block referenced by triply-indirect[0]
/// - Block 29: indirect block referenced by triply-indirect[0][0]
/// - Block 30: data block referenced by triply-indirect[0][0][0]
fn build_synthetic_1k_image() -> Result<Vec<u8>, Ext2Error> {
    let block_size = 1024usize;
    let total_blocks = 65u32;
    let mut img = vec![0u8; (total_blocks as usize).saturating_mul(block_size)];

    // Superblock at offset 1024 (block 1)
    let sb = img
        .get_mut(EXT2_SUPERBLOCK_OFFSET..EXT2_SUPERBLOCK_OFFSET.saturating_add(block_size))
        .ok_or(Ext2Error::BufferTooShort)?;
    put_u32(sb, 0, 16)?; // inodes_count
    put_u32(sb, 4, total_blocks)?; // blocks_count
    put_u32(sb, 8, 2)?; // r_blocks_count
    put_u32(sb, 12, 30)?; // free_blocks_count
    put_u32(sb, 16, 12)?; // free_inodes_count
    put_u32(sb, 20, 1)?; // first_data_block (1 for 1 KiB blocks)
    put_u32(sb, 24, 0)?; // log_block_size (0 => 1024 bytes)
    put_u32(sb, 28, 0)?; // log_frag_size
    put_u32(sb, 32, 64)?; // blocks_per_group (65 - 1 = 64 => 1 group)
    put_u32(sb, 36, 64)?; // frags_per_group
    put_u32(sb, 40, 16)?; // inodes_per_group
    put_u16(sb, 56, EXT2_SUPER_MAGIC)?;
    put_u16(sb, 58, EXT2_VALID_FS)?;
    put_u32(sb, 76, EXT2_DYNAMIC_REV)?;
    put_u32(sb, 84, 11)?; // first_ino
    put_u16(sb, 88, 256)?; // inode_size
    put_u32(sb, 96, EXT2_FEATURE_INCOMPAT_FILETYPE)?;
    put_bytes(sb, 104, &[0xAA; 16])?; // uuid
    put_bytes(sb, 120, b"ferruxfs")?; // volume_name

    // BGDT at block 2
    let bgdt_start = 2usize.saturating_mul(block_size);
    let bgdt = img
        .get_mut(bgdt_start..bgdt_start.saturating_add(EXT2_BLOCK_GROUP_DESC_SIZE))
        .ok_or(Ext2Error::BufferTooShort)?;
    put_u32(bgdt, 0, 3)?; // block_bitmap
    put_u32(bgdt, 4, 4)?; // inode_bitmap
    put_u32(bgdt, 8, 5)?; // inode_table
    put_u16(bgdt, 12, 30)?; // free_blocks_count
    put_u16(bgdt, 14, 12)?; // free_inodes_count
    put_u16(bgdt, 16, 1)?; // used_dirs_count

    let inode_table_base = 5usize.saturating_mul(block_size);

    // Root inode (#2 -> index 1)
    let root_off = inode_table_base.saturating_add(256);
    let root = img
        .get_mut(root_off..root_off.saturating_add(256))
        .ok_or(Ext2Error::BufferTooShort)?;
    put_u16(root, 0, S_IFDIR | 0o755)?;
    put_u32(root, 4, block_size as u32)?; // size_lo
    put_u16(root, 26, 2)?; // links_count
    put_u32(root, 28, 2)?; // blocks_512
    put_u32(root, 40, 9)?; // direct block 0 = block 9

    // Root directory data block (block 9)
    let dir_start = 9usize.saturating_mul(block_size);
    let dir_block = img
        .get_mut(dir_start..dir_start.saturating_add(block_size))
        .ok_or(Ext2Error::BufferTooShort)?;
    write_dir_entry(dir_block, 0, EXT2_ROOT_INO, 12, EXT2_FT_DIR, b".")?;
    write_dir_entry(dir_block, 12, EXT2_ROOT_INO, 12, EXT2_FT_DIR, b"..")?;
    // Deleted entry spanning 16 bytes (must be skipped)
    write_dir_entry(dir_block, 24, 0, 16, EXT2_FT_REG_FILE, b"gone")?;
    write_dir_entry(dir_block, 40, 11, 20, EXT2_FT_REG_FILE, b"hello.txt")?;
    let last_rec_len = block_size.saturating_sub(60) as u16;
    write_dir_entry(
        dir_block,
        60,
        12,
        last_rec_len,
        EXT2_FT_REG_FILE,
        b"sparse.bin",
    )?;

    // Inode 11 (`hello.txt`) -> index 10
    let hello_off = inode_table_base.saturating_add(10usize.saturating_mul(256));
    let hello = img
        .get_mut(hello_off..hello_off.saturating_add(256))
        .ok_or(Ext2Error::BufferTooShort)?;
    put_u16(hello, 0, S_IFREG | 0o644)?;
    put_u16(hello, 2, 1000)?; // uid_lo
    put_u32(hello, 4, 13u32.saturating_mul(1024))?; // size_lo = 13 KiB (12 direct + 1 indirect)
    put_u16(hello, 24, 1000)?; // gid_lo
    put_u16(hello, 26, 1)?;
    put_u32(hello, 40, 10)?; // direct[0] = 10
    put_u32(hello, 40usize.saturating_add(11usize.saturating_mul(4)), 21)?; // direct[11] = 21
    put_u32(
        hello,
        40usize.saturating_add(EXT2_IND_BLOCK.saturating_mul(4)),
        22,
    )?; // ind = 22
    put_u32(
        hello,
        40usize.saturating_add(EXT2_DIND_BLOCK.saturating_mul(4)),
        24,
    )?; // dind = 24
    put_u32(
        hello,
        40usize.saturating_add(EXT2_TIND_BLOCK.saturating_mul(4)),
        27,
    )?; // tind = 27
    put_u16(hello, 120, 1)?; // uid_hi
    put_u16(hello, 122, 2)?; // gid_hi

    // Populate data & pointer blocks for `hello.txt`
    put_bytes(
        &mut img,
        10usize.saturating_mul(block_size),
        b"hello ferrux",
    )?;
    put_bytes(&mut img, 21usize.saturating_mul(block_size), b"direct-11")?;
    put_u32(&mut img, 22usize.saturating_mul(block_size), 23)?; // ind[0] -> 23
    put_bytes(&mut img, 23usize.saturating_mul(block_size), b"indirect-0")?;
    put_u32(&mut img, 24usize.saturating_mul(block_size), 25)?; // dind[0] -> 25
    put_u32(&mut img, 25usize.saturating_mul(block_size), 26)?; // dind[0][0] -> 26
    put_u32(&mut img, 27usize.saturating_mul(block_size), 28)?; // tind[0] -> 28
    put_u32(&mut img, 28usize.saturating_mul(block_size), 29)?; // tind[0][0] -> 29
    put_u32(&mut img, 29usize.saturating_mul(block_size), 30)?; // tind[0][0][0] -> 30

    // Inode 12 (`sparse.bin`) -> index 11: direct[0] = 0 (hole), direct[1] = 31
    let sparse_off = inode_table_base.saturating_add(11usize.saturating_mul(256));
    let sparse = img
        .get_mut(sparse_off..sparse_off.saturating_add(256))
        .ok_or(Ext2Error::BufferTooShort)?;
    put_u16(sparse, 0, S_IFREG | 0o600)?;
    put_u32(sparse, 4, 2048)?; // 2 KiB
    put_u32(sparse, 44, 31)?; // direct[1] = 31
    put_bytes(&mut img, 31usize.saturating_mul(block_size), b"TAIL")?;

    // Inode 13: symlink
    let sym_off = inode_table_base.saturating_add(12usize.saturating_mul(256));
    let sym = img
        .get_mut(sym_off..sym_off.saturating_add(256))
        .ok_or(Ext2Error::BufferTooShort)?;
    put_u16(sym, 0, S_IFLNK | 0o777)?;
    put_u32(sym, 4, 9)?;

    Ok(img)
}

#[test]
fn mount_and_superblock_validation() -> Result<(), Ext2Error> {
    let img = build_synthetic_1k_image()?;
    let fs = Ext2Fs::mount(&img)?;
    let sb = fs.superblock();

    assert_eq!(sb.magic, EXT2_SUPER_MAGIC);
    assert_eq!(sb.block_size()?, 1024);
    assert_eq!(sb.ptrs_per_block()?, 256);
    assert_eq!(sb.bgdt_block()?, 2);
    assert_eq!(fs.group_count(), 1);
    assert!(sb.is_dynamic_rev());
    assert!(sb.has_filetype());
    assert_eq!(sb.volume_name_bytes(), b"ferruxfs");

    let bgd = fs.block_group_desc(0)?;
    assert_eq!(bgd.block_bitmap, 3);
    assert_eq!(bgd.inode_bitmap, 4);
    assert_eq!(bgd.inode_table, 5);
    assert_eq!(fs.block_group_desc(1), Err(Ext2Error::InvalidBlockGroup(1)));
    Ok(())
}

#[test]
fn rejects_corrupted_superblocks() -> Result<(), Ext2Error> {
    let mut img = build_synthetic_1k_image()?;

    // Invalid magic
    put_byte(&mut img, EXT2_SUPERBLOCK_OFFSET.saturating_add(56), 0x00)?;
    assert_eq!(
        Superblock::parse_at_offset(&img),
        Err(Ext2Error::InvalidMagic(0xEF00))
    );

    // Invalid log_block_size (> 6)
    let mut img = build_synthetic_1k_image()?;
    put_u32(&mut img, EXT2_SUPERBLOCK_OFFSET.saturating_add(24), 9)?;
    assert_eq!(
        Superblock::parse_at_offset(&img),
        Err(Ext2Error::InvalidBlockSize(9))
    );

    // Wrong first_data_block for 1 KiB block size
    let mut img = build_synthetic_1k_image()?;
    put_u32(&mut img, EXT2_SUPERBLOCK_OFFSET.saturating_add(20), 0)?;
    assert_eq!(
        Superblock::parse_at_offset(&img),
        Err(Ext2Error::InvalidSuperblock)
    );

    // Invalid non-power-of-two inode size
    let mut img = build_synthetic_1k_image()?;
    put_u16(&mut img, EXT2_SUPERBLOCK_OFFSET.saturating_add(88), 192)?;
    assert_eq!(
        Superblock::parse_at_offset(&img),
        Err(Ext2Error::InvalidInodeSize(192))
    );

    // Truncated image
    assert_eq!(
        Superblock::parse_at_offset(img.get(..512).ok_or(Ext2Error::BufferTooShort)?),
        Err(Ext2Error::BufferTooShort)
    );
    Ok(())
}

#[test]
fn parses_rev0_superblock_defaults() -> Result<(), Ext2Error> {
    let mut raw = vec![0u8; 1024];
    put_u32(&mut raw, 0, 16)?;
    put_u32(&mut raw, 4, 64)?;
    put_u32(&mut raw, 20, 0)?; // first_data_block = 0 for 4 KiB blocks
    put_u32(&mut raw, 24, 2)?; // log_block_size = 2 => 4096 bytes
    put_u32(&mut raw, 32, 64)?;
    put_u32(&mut raw, 40, 16)?;
    put_u16(&mut raw, 56, EXT2_SUPER_MAGIC)?;
    put_u32(&mut raw, 76, EXT2_GOOD_OLD_REV)?;

    let sb = Superblock::parse(&raw)?;
    assert!(!sb.is_dynamic_rev());
    assert_eq!(sb.block_size()?, 4096);
    assert_eq!(sb.inode_size, EXT2_INODE_SIZE_REV0);
    assert_eq!(sb.first_ino, 11);
    assert!(!sb.has_filetype());
    Ok(())
}

#[test]
fn inode_parsing_and_block_resolution_all_levels() -> Result<(), Ext2Error> {
    let img = build_synthetic_1k_image()?;
    let fs = Ext2Fs::mount(&img)?;

    assert_eq!(fs.read_inode(0), Err(Ext2Error::InodeOutOfBounds(0)));
    assert_eq!(fs.read_inode(17), Err(Ext2Error::InodeOutOfBounds(17)));

    let hello = fs.read_inode(11)?;
    assert!(hello.is_regular_file());
    assert_eq!(hello.permissions(), 0o644);
    assert_eq!(hello.full_uid(), (1 << 16) | 1000);
    assert_eq!(hello.full_gid(), (2 << 16) | 1000);
    assert_eq!(hello.size(), 13u64.saturating_mul(1024));

    // Direct
    assert_eq!(fs.resolve_block(&hello, 0)?, Some(10));
    assert_eq!(fs.resolve_block(&hello, 1)?, None); // sparse direct slot
    assert_eq!(fs.resolve_block(&hello, 11)?, Some(21));

    // Singly indirect (ppb = 256)
    let ind_start = EXT2_NDIR_BLOCKS as u32;
    assert_eq!(fs.resolve_block(&hello, ind_start)?, Some(23));
    assert_eq!(fs.resolve_block(&hello, ind_start.saturating_add(1))?, None);

    // Doubly indirect
    let dind_start = ind_start.saturating_add(256);
    assert_eq!(fs.resolve_block(&hello, dind_start)?, Some(26));
    assert_eq!(
        fs.resolve_block(&hello, dind_start.saturating_add(1))?,
        None
    );

    // Triply indirect
    let tind_start = dind_start.saturating_add(256u32.saturating_mul(256));
    assert_eq!(fs.resolve_block(&hello, tind_start)?, Some(30));
    assert_eq!(
        fs.resolve_block(&hello, tind_start.saturating_add(1))?,
        None
    );

    // Out-of-range logical block (> max triple-indirect span)
    assert_eq!(
        fs.resolve_block(&hello, u32::MAX),
        Err(Ext2Error::LogicalBlockOutOfRange(u32::MAX))
    );

    // Symlink check
    let sym = fs.read_inode(13)?;
    assert!(sym.is_symlink());
    assert_eq!(sym.file_type(), FileType::Symlink);
    Ok(())
}

#[test]
fn directory_iteration_lookup_and_file_read() -> Result<(), Ext2Error> {
    let img = build_synthetic_1k_image()?;
    let fs = Ext2Fs::mount(&img)?;
    let root = fs.read_inode(EXT2_ROOT_INO)?;
    assert!(root.is_dir());

    let mut entries = Vec::new();
    for item in fs.dir_entries(&root, 0)? {
        entries.push(item?);
    }
    assert_eq!(entries.len(), 4);
    assert_eq!(entries.first().and_then(|e| e.name_str()), Some("."));
    assert_eq!(entries.get(1).and_then(|e| e.name_str()), Some(".."));
    assert_eq!(entries.get(2).and_then(|e| e.name_str()), Some("hello.txt"));
    assert_eq!(entries.get(2).map(|e| e.inode), Some(11));
    assert_eq!(
        entries.get(2).map(|e| e.file_type),
        Some(FileType::RegularFile)
    );
    assert_eq!(
        entries.get(3).and_then(|e| e.name_str()),
        Some("sparse.bin")
    );
    assert_eq!(entries.get(3).map(|e| e.inode), Some(12));

    assert_eq!(fs.lookup_in_dir(&root, b"hello.txt")?, Some(11));
    assert_eq!(fs.lookup_in_dir(&root, b"gone")?, None);
    assert_eq!(fs.lookup_in_dir(&root, b"missing")?, None);

    // Read file data from direct block and indirect block
    let hello = fs.read_inode(11)?;
    let mut buf = [0u8; 12];
    assert_eq!(fs.read_file_data(&hello, 0, &mut buf)?, 12);
    assert_eq!(&buf, b"hello ferrux");

    let mut ind_buf = [0u8; 10];
    assert_eq!(
        fs.read_file_data(&hello, 12u64.saturating_mul(1024), &mut ind_buf)?,
        10
    );
    assert_eq!(&ind_buf, b"indirect-0");

    // Sparse file hole fills with zeroes across block boundary
    let sparse = fs.read_inode(12)?;
    let mut sbuf = [0xFFu8; 12];
    assert_eq!(fs.read_file_data(&sparse, 1016, &mut sbuf)?, 12);
    assert_eq!(sbuf.get(..8), Some(&[0u8; 8][..]));
    assert_eq!(sbuf.get(8..12), Some(&b"TAIL"[..]));

    // Error mapping
    assert_eq!(
        fs.read_file_data(&root, 0, &mut buf),
        Err(Ext2Error::IsADirectory)
    );
    assert_eq!(Errno::from(Ext2Error::IsADirectory), Errno::Eisdir);
    assert_eq!(
        fs.dir_entries(&hello, 0).err(),
        Some(Ext2Error::NotADirectory)
    );
    Ok(())
}

#[test]
fn rejects_malformed_directory_entries() -> Result<(), Ext2Error> {
    let mut block = [0u8; 32];
    // Misaligned rec_len (10)
    write_dir_entry(&mut block, 0, 2, 10, EXT2_FT_DIR, b"a")?;
    let mut it = DirEntryIter::new(&block, true);
    assert_eq!(it.next(), Some(Err(Ext2Error::InvalidDirEntry)));
    assert_eq!(it.next(), None); // stops after error

    // name_len exceeds rec_len
    let mut block = [0u8; 16];
    put_u32(&mut block, 0, 2)?;
    put_u16(&mut block, 4, 12)?;
    put_byte(&mut block, 6, 8)?; // 8 + 8 = 16 > rec_len 12
    let mut it = DirEntryIter::new(&block, true);
    assert_eq!(it.next(), Some(Err(Ext2Error::InvalidDirEntry)));

    // Truncated trailing bytes
    let mut block = [0u8; 4];
    block.fill(1);
    let mut it = DirEntryIter::new(&block, false);
    assert_eq!(it.next(), Some(Err(Ext2Error::InvalidDirEntry)));
    Ok(())
}

#[test]
fn deterministic_hash_state_and_fingerprint() -> Result<(), Ext2Error> {
    let img1 = build_synthetic_1k_image()?;
    let mut img2 = img1.clone();

    let fs1 = Ext2Fs::mount(&img1)?;
    let fs2 = Ext2Fs::mount(&img2)?;
    assert_eq!(fs1.state_fingerprint()?, fs2.state_fingerprint()?);

    // Mutating a BGDT field changes the fingerprint
    put_u16(
        &mut img2,
        2usize.saturating_mul(1024).saturating_add(12),
        29,
    )?;
    let fs2_mod = Ext2Fs::mount(&img2)?;
    assert_ne!(fs1.state_fingerprint()?, fs2_mod.state_fingerprint()?);

    // Sub-structure hash_state determinism
    let mut h1 = DeterministicHasher::new();
    let mut h2 = DeterministicHasher::new();
    let bgd_start = 2usize.saturating_mul(1024);
    let bgd = BlockGroupDesc::parse(
        img1.get(bgd_start..bgd_start.saturating_add(32))
            .ok_or(Ext2Error::BufferTooShort)?,
    )?;
    bgd.hash_state(&mut h1);
    bgd.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    let ino_start = 5usize.saturating_mul(1024).saturating_add(256);
    let raw_inode = img1
        .get(ino_start..ino_start.saturating_add(256))
        .ok_or(Ext2Error::BufferTooShort)?;
    let ino = Inode::parse(raw_inode, 256)?;
    ino.hash_state(&mut h1);
    ino.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
    Ok(())
}
