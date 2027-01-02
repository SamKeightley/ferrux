use ferrux_ext2::{
    EXT2_BLOCK_GROUP_DESC_SIZE, EXT2_DYNAMIC_REV, EXT2_FEATURE_INCOMPAT_FILETYPE, EXT2_FT_DIR,
    EXT2_FT_REG_FILE, EXT2_ROOT_INO, EXT2_SUPER_MAGIC, EXT2_SUPERBLOCK_OFFSET, EXT2_VALID_FS,
    Ext2Error, Ext2Fs, FileType, S_IFDIR, S_IFREG, file_type_to_vfs_mode,
};
use ferrux_traits::{FileSystem, VfsNodeKind};
use ferrux_types::{DevId, Errno, Gid, Uid};
use ferrux_vfs::{MAX_FILE_BYTES, VfsState};

fn put_u16(buf: &mut [u8], off: usize, val: u16) -> Result<(), Ext2Error> {
    let end = off.checked_add(2).ok_or(Ext2Error::ArithmeticOverflow)?;
    let dst = buf.get_mut(off..end).ok_or(Ext2Error::BufferTooShort)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn put_u32(buf: &mut [u8], off: usize, val: u32) -> Result<(), Ext2Error> {
    let end = off.checked_add(4).ok_or(Ext2Error::ArithmeticOverflow)?;
    let dst = buf.get_mut(off..end).ok_or(Ext2Error::BufferTooShort)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn put_byte(buf: &mut [u8], off: usize, val: u8) -> Result<(), Ext2Error> {
    let dst = buf.get_mut(off).ok_or(Ext2Error::BufferTooShort)?;
    *dst = val;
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

struct InodeSpec {
    ino: u32,
    mode: u16,
    links: u16,
    size: u32,
    block0: u32,
}

fn write_inode(
    img: &mut [u8],
    inode_table_base: usize,
    inode_size: usize,
    spec: InodeSpec,
) -> Result<(), Ext2Error> {
    let idx =
        usize::try_from(spec.ino.saturating_sub(1)).map_err(|_| Ext2Error::ArithmeticOverflow)?;
    let off = inode_table_base
        .checked_add(
            idx.checked_mul(inode_size)
                .ok_or(Ext2Error::ArithmeticOverflow)?,
        )
        .ok_or(Ext2Error::ArithmeticOverflow)?;
    put_u16(img, off, spec.mode)?;
    put_u32(img, off.saturating_add(4), spec.size)?;
    put_u16(img, off.saturating_add(26), spec.links)?;
    put_u32(img, off.saturating_add(28), 2)?; // 2 * 512B blocks
    put_u32(img, off.saturating_add(40), spec.block0)?;
    Ok(())
}

/// Builds a 1 KiB-block Ext2 image containing `/`, `/etc`, `/etc/motd`, and `/big.bin`.
fn build_vfs_test_image() -> Result<Vec<u8>, Ext2Error> {
    let bsz = 1024usize;
    let total_blocks = 33u32;
    let mut img = vec![0u8; (total_blocks as usize).saturating_mul(bsz)];

    // Superblock at block 1 (offset 1024).
    let sb = img
        .get_mut(EXT2_SUPERBLOCK_OFFSET..EXT2_SUPERBLOCK_OFFSET.saturating_add(bsz))
        .ok_or(Ext2Error::BufferTooShort)?;
    put_u32(sb, 0, 16)?;
    put_u32(sb, 4, total_blocks)?;
    put_u32(sb, 12, 16)?;
    put_u32(sb, 16, 12)?;
    put_u32(sb, 20, 1)?;
    put_u32(sb, 24, 0)?;
    put_u32(sb, 32, 32)?;
    put_u32(sb, 36, 32)?;
    put_u32(sb, 40, 16)?;
    put_u16(sb, 56, EXT2_SUPER_MAGIC)?;
    put_u16(sb, 58, EXT2_VALID_FS)?;
    put_u32(sb, 76, EXT2_DYNAMIC_REV)?;
    put_u32(sb, 84, 11)?;
    put_u16(sb, 88, 128)?;
    put_u32(sb, 96, EXT2_FEATURE_INCOMPAT_FILETYPE)?;

    // BGDT at block 2.
    let bgdt = img
        .get_mut(
            2usize.saturating_mul(bsz)
                ..2usize
                    .saturating_mul(bsz)
                    .saturating_add(EXT2_BLOCK_GROUP_DESC_SIZE),
        )
        .ok_or(Ext2Error::BufferTooShort)?;
    put_u32(bgdt, 0, 3)?;
    put_u32(bgdt, 4, 4)?;
    put_u32(bgdt, 8, 5)?;
    put_u16(bgdt, 16, 2)?;

    let itable = 5usize.saturating_mul(bsz);
    let motd = b"ferrux ext2 root\n";
    let motd_len = u32::try_from(motd.len()).map_err(|_| Ext2Error::ArithmeticOverflow)?;
    let big_len = u32::try_from(MAX_FILE_BYTES.saturating_add(8))
        .map_err(|_| Ext2Error::ArithmeticOverflow)?;

    write_inode(
        &mut img,
        itable,
        128,
        InodeSpec {
            ino: EXT2_ROOT_INO,
            mode: S_IFDIR | 0o755,
            links: 3,
            size: 1024,
            block0: 7,
        },
    )?;
    write_inode(
        &mut img,
        itable,
        128,
        InodeSpec {
            ino: 3,
            mode: S_IFDIR | 0o755,
            links: 2,
            size: 1024,
            block0: 8,
        },
    )?;
    write_inode(
        &mut img,
        itable,
        128,
        InodeSpec {
            ino: 4,
            mode: S_IFREG | 0o644,
            links: 1,
            size: motd_len,
            block0: 9,
        },
    )?;
    write_inode(
        &mut img,
        itable,
        128,
        InodeSpec {
            ino: 5,
            mode: S_IFREG | 0o644,
            links: 1,
            size: big_len,
            block0: 10,
        },
    )?;

    // Root dir block (block 7).
    let root_off = 7usize.saturating_mul(bsz);
    let root_blk = img
        .get_mut(root_off..root_off.saturating_add(bsz))
        .ok_or(Ext2Error::BufferTooShort)?;
    write_dir_entry(root_blk, 0, EXT2_ROOT_INO, 12, EXT2_FT_DIR, b".")?;
    write_dir_entry(root_blk, 12, EXT2_ROOT_INO, 12, EXT2_FT_DIR, b"..")?;
    write_dir_entry(root_blk, 24, 3, 12, EXT2_FT_DIR, b"etc")?;
    write_dir_entry(root_blk, 36, 5, 988, EXT2_FT_REG_FILE, b"big.bin")?;

    // /etc dir block (block 8).
    let etc_off = 8usize.saturating_mul(bsz);
    let etc_blk = img
        .get_mut(etc_off..etc_off.saturating_add(bsz))
        .ok_or(Ext2Error::BufferTooShort)?;
    write_dir_entry(etc_blk, 0, 3, 12, EXT2_FT_DIR, b".")?;
    write_dir_entry(etc_blk, 12, EXT2_ROOT_INO, 12, EXT2_FT_DIR, b"..")?;
    write_dir_entry(etc_blk, 24, 4, 1000, EXT2_FT_REG_FILE, b"motd")?;

    // /etc/motd data (block 9).
    put_bytes(&mut img, 9usize.saturating_mul(bsz), motd)?;
    // /big.bin data (block 10).
    let big_data = vec![0x5Au8; MAX_FILE_BYTES.saturating_add(8)];
    put_bytes(&mut img, 10usize.saturating_mul(bsz), &big_data)?;

    Ok(img)
}

#[test]
fn resolve_path_lookup_stat_and_read_path() -> Result<(), Ext2Error> {
    let img = build_vfs_test_image()?;
    let fs = Ext2Fs::mount(&img)?;

    let (root_ino, root_inode) = fs.resolve_path("/")?;
    assert_eq!(root_ino, EXT2_ROOT_INO);
    assert!(root_inode.is_dir());

    let (motd_ino, _) = fs.resolve_path("/etc//./motd")?;
    assert_eq!(motd_ino, 4);

    // `..` resolves back to root and clamps at root.
    assert_eq!(fs.resolve_path("/etc/../etc/motd")?.0, 4);
    assert_eq!(fs.resolve_path("/../../etc/motd")?.0, 4);

    let st = fs.lookup_stat("etc/motd")?;
    assert_eq!(st.ino, 4);
    assert_eq!(st.mode, ferrux_vfs::S_IFREG | 0o644);
    assert_eq!(st.nlink, 1);
    assert_eq!(st.size, 17);
    assert_eq!(st.blksize, 1024);
    assert_eq!(st.blocks, 2);

    assert_eq!(
        file_type_to_vfs_mode(FileType::Directory),
        ferrux_vfs::S_IFDIR
    );
    assert_eq!(file_type_to_vfs_mode(FileType::Fifo), ferrux_vfs::S_IFIFO);
    assert_eq!(
        file_type_to_vfs_mode(FileType::CharDevice),
        ferrux_vfs::S_IFCHR
    );

    let mut buf = [0u8; 32];
    let n = fs.read_path("/etc/motd", 7, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"ext2 root\n".as_slice()));

    assert_eq!(fs.resolve_path(""), Err(Ext2Error::InvalidPath));
    assert_eq!(fs.resolve_path("/etc/a\0b"), Err(Ext2Error::InvalidPath));
    assert_eq!(fs.resolve_path("/etc/missing"), Err(Ext2Error::NotFound));
    assert_eq!(Errno::from(Ext2Error::NotFound), Errno::Enoent);
    assert_eq!(
        fs.resolve_path("/etc/motd/child"),
        Err(Ext2Error::NotADirectory)
    );
    Ok(())
}

#[test]
fn load_into_vfs_copies_regular_file_and_rejects_oversized() -> Result<(), Errno> {
    let img = build_vfs_test_image().map_err(Ext2Error::to_errno)?;
    let fs = Ext2Fs::mount(&img).map_err(Ext2Error::to_errno)?;
    let mut vfs = VfsState::new();

    let _dir = fs.load_into_vfs(&mut vfs, "/etc", "/mnt-etc")?;
    assert!(vfs.find_inode(b"/mnt-etc").is_some());

    let _file = fs.load_into_vfs(&mut vfs, "/etc/motd", "/etc/motd")?;
    let table = vfs.create_fd_table()?;
    let flags = ferrux_abi::OpenFlags {
        readable: true,
        writable: false,
        create: false,
        truncate: false,
        append: false,
    };
    let fd = vfs.sys_openat(table, b"/etc/motd", flags)?;
    let (data, n) = vfs.sys_read(table, fd, 64)?;
    assert_eq!(data.get(..n), Some(b"ferrux ext2 root\n".as_slice()));

    // Oversized files are rejected rather than truncated.
    assert_eq!(
        fs.load_into_vfs(&mut vfs, "/big.bin", "/big.bin"),
        Err(Errno::Enospc)
    );
    assert_eq!(
        fs.load_into_vfs(&mut vfs, "/etc/motd", "relative"),
        Err(Errno::Einval)
    );
    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn filesystem_trait_object_dispatch() -> Result<(), Errno> {
    let img = build_vfs_test_image().map_err(Ext2Error::to_errno)?;
    let mut fs = Ext2Fs::mount(&img).map_err(Ext2Error::to_errno)?;

    {
        let dyn_fs: &dyn FileSystem = &fs;
        assert_eq!(dyn_fs.fs_type(), "ext2");

        // Both "" and "/" resolve to the root directory.
        let root_empty = dyn_fs.stat("")?;
        let root_slash = dyn_fs.stat("/")?;
        assert_eq!(root_empty, root_slash);
        assert_eq!(root_slash.ino, u64::from(EXT2_ROOT_INO));
        assert_eq!(root_slash.kind, VfsNodeKind::Directory);
        assert_eq!(root_slash.mode, ferrux_vfs::S_IFDIR | 0o755);
        assert_eq!(root_slash.nlink, 3);
        assert_eq!(root_slash.uid, Uid(0));
        assert_eq!(root_slash.gid, Gid(0));
        assert_eq!(root_slash.rdev, DevId(0));

        // Stat & read a nested regular file.
        let motd_stat = dyn_fs.stat("etc/motd")?;
        assert_eq!(motd_stat.ino, 4);
        assert_eq!(motd_stat.kind, VfsNodeKind::RegularFile);
        assert_eq!(motd_stat.mode, ferrux_vfs::S_IFREG | 0o644);
        assert_eq!(motd_stat.size, 17);

        let mut buf = [0u8; 32];
        let n = dyn_fs.read("/etc/motd", 0, &mut buf)?;
        assert_eq!(buf.get(..n), Some(b"ferrux ext2 root\n".as_slice()));

        let n_off = dyn_fs.read("etc/motd", 7, &mut buf)?;
        assert_eq!(buf.get(..n_off), Some(b"ext2 root\n".as_slice()));

        // Reading a directory returns EISDIR; missing path returns ENOENT.
        assert_eq!(dyn_fs.read("/etc", 0, &mut buf), Err(Errno::Eisdir));
        assert_eq!(dyn_fs.stat("/does-not-exist"), Err(Errno::Enoent));

        // Readdir lists all entries with kinds and inodes.
        let mut root_entries: Vec<(String, VfsNodeKind, u64)> = Vec::new();
        dyn_fs.readdir("", &mut |name, kind, ino| {
            root_entries.push((name.to_owned(), kind, ino));
            true
        })?;
        assert_eq!(
            root_entries,
            vec![
                (".".to_owned(), VfsNodeKind::Directory, 2),
                ("..".to_owned(), VfsNodeKind::Directory, 2),
                ("etc".to_owned(), VfsNodeKind::Directory, 3),
                ("big.bin".to_owned(), VfsNodeKind::RegularFile, 5),
            ]
        );

        // Early termination when sink returns false.
        let mut limited = Vec::new();
        dyn_fs.readdir("/etc", &mut |name, kind, ino| {
            limited.push((name.to_owned(), kind, ino));
            limited.len() < 2
        })?;
        assert_eq!(limited.len(), 2);

        // Readdir on a regular file returns ENOTDIR.
        assert_eq!(
            dyn_fs.readdir("/etc/motd", &mut |_, _, _| true),
            Err(Errno::Enotdir)
        );
    }

    // Read-only filesystem rejects writes with EROFS.
    let dyn_fs_mut: &mut dyn FileSystem = &mut fs;
    assert_eq!(dyn_fs_mut.write("/etc/motd", 0, b"x"), Err(Errno::Erofs));
    Ok(())
}
