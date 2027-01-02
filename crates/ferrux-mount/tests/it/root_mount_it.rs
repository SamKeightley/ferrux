use ferrux_ext2::{
    EXT2_BLOCK_GROUP_DESC_SIZE, EXT2_DYNAMIC_REV, EXT2_FEATURE_INCOMPAT_FILETYPE, EXT2_FT_DIR,
    EXT2_FT_REG_FILE, EXT2_ROOT_INO, EXT2_SUPER_MAGIC, EXT2_SUPERBLOCK_OFFSET, EXT2_VALID_FS,
    Ext2Fs, S_IFDIR, S_IFREG,
};
use ferrux_mount::{
    EXT2_FS_ID, INITRAMFS_FS_ID, MS_RDONLY, MS_REMOUNT, MountFlags, RAMFS_FS_ID, RootFsKind,
    RootMount,
};
use ferrux_pseudofs::initramfs::{CPIO_NEWC_MAGIC, CPIO_TRAILER_NAME, CpioArchive};
use ferrux_types::Errno;
use ferrux_vfs::VfsState;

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

fn build_ext2_image(msg: &[u8]) -> Vec<u8> {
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
    put_u32(
        &mut img,
        sb_off.saturating_add(96),
        EXT2_FEATURE_INCOMPAT_FILETYPE,
    );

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
    put_u32(&mut img, root_off.saturating_add(4), 1024);
    put_u16(&mut img, root_off.saturating_add(26), 2);
    put_u32(&mut img, root_off.saturating_add(40), 7);

    let file_off = itable.saturating_add(256);
    put_u16(&mut img, file_off, S_IFREG | 0o644);
    put_u32(
        &mut img,
        file_off.saturating_add(4),
        u32::try_from(msg.len()).unwrap_or(0),
    );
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
        *b = 10;
    }
    if let Some(b) = img.get_mut(e2.saturating_add(7)) {
        *b = EXT2_FT_REG_FILE;
    }
    put_bytes(&mut img, e2.saturating_add(8), b"banner.txt");

    put_bytes(&mut img, 8usize.saturating_mul(bsz), msg);
    img
}

fn push_hex(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(format!("{value:08x}").as_bytes());
}

fn push_cpio(out: &mut Vec<u8>, ino: u32, mode: u32, name: &[u8], data: &[u8]) {
    let start = out.len();
    out.extend_from_slice(CPIO_NEWC_MAGIC);
    push_hex(out, ino);
    push_hex(out, mode);
    push_hex(out, 0);
    push_hex(out, 0);
    push_hex(out, 1);
    push_hex(out, 0);
    push_hex(out, u32::try_from(data.len()).unwrap_or(0));
    push_hex(out, 0);
    push_hex(out, 0);
    push_hex(out, 0);
    push_hex(out, 0);
    push_hex(
        out,
        u32::try_from(name.len().saturating_add(1)).unwrap_or(0),
    );
    push_hex(out, 0);
    out.extend_from_slice(name);
    out.push(0);
    let after_name = out.len().saturating_sub(start);
    if (after_name & 3) != 0 {
        out.resize(
            out.len()
                .saturating_add(4usize.saturating_sub(after_name & 3)),
            0,
        );
    }
    out.extend_from_slice(data);
    let rem = out.len() & 3;
    if rem != 0 {
        out.resize(out.len().saturating_add(4usize.saturating_sub(rem)), 0);
    }
}

fn build_cpio_archive() -> Vec<u8> {
    let mut buf = Vec::new();
    push_cpio(
        &mut buf,
        10,
        ferrux_pseudofs::initramfs::S_IFREG | 0o755,
        b"init",
        b"#!/bin/sh\n",
    );
    push_cpio(&mut buf, 0, 0, CPIO_TRAILER_NAME.as_bytes(), &[]);
    buf
}

#[test]
fn unified_root_mount_dispatches_ramfs_initramfs_and_ext2() -> Result<(), Errno> {
    let ext2_raw = build_ext2_image(b"hello from ext2\n");
    let ext2_fs = Ext2Fs::mount(&ext2_raw).map_err(|e| e.to_errno())?;
    let cpio_raw = build_cpio_archive();
    let archive = CpioArchive::parse(&cpio_raw).map_err(|e| e.to_errno())?;
    let mut vfs = VfsState::new();

    let mut root: RootMount<'_, 8, 64> = RootMount::new_ramfs(MountFlags::EMPTY)?;
    let ro = MountFlags::from_raw(MS_RDONLY)?;
    let _ = root.mount_initramfs("/initrd", archive, ro)?;
    let _ = root.mount_ext2("/mnt/ext2", ext2_fs, ro)?;

    // RamFS path resolution & stat handoff.
    let ram_res = root.resolve_path("/etc/hostname")?;
    assert_eq!(ram_res.kind, RootFsKind::Ramfs);
    assert_eq!(ram_res.fs_id, RAMFS_FS_ID);
    assert_eq!(root.check_writable("/etc/hostname"), Ok(()));
    assert_eq!(root.stat_path("/etc/hostname", &vfs), Err(Errno::Enosys));
    assert_eq!(root.stat_path("/etc/nope", &vfs), Err(Errno::Enoent));

    // Initramfs mount dispatch.
    let init_res = root.resolve_path("/initrd/init")?;
    assert_eq!(init_res.kind, RootFsKind::Initramfs);
    assert_eq!(init_res.fs_id, INITRAMFS_FS_ID);
    assert!(init_res.is_read_only());
    assert_eq!(root.check_writable("/initrd/init"), Err(Errno::Erofs));
    let init_st = root.stat_path("/initrd/init", &vfs)?;
    assert_eq!(init_st.ino, 10);
    let mut buf = [0u8; 32];
    let n = root.read_file("/initrd/init", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"#!/bin/sh\n".as_slice()));

    // Ext2 mount dispatch.
    let ext2_res = root.resolve_path("/mnt/ext2/banner.txt")?;
    assert_eq!(ext2_res.kind, RootFsKind::Ext2);
    assert_eq!(ext2_res.fs_id, EXT2_FS_ID);
    assert_eq!(
        root.check_writable("/mnt/ext2/banner.txt"),
        Err(Errno::Erofs)
    );
    let ext2_st = root.stat_path("/mnt/ext2/banner.txt", &vfs)?;
    assert_eq!(ext2_st.ino, 3);
    assert_eq!(ext2_st.size, 16);
    let n2 = root.read_file("/mnt/ext2/banner.txt", 6, &mut buf)?;
    assert_eq!(buf.get(..n2), Some(b"from ext2\n".as_slice()));

    // Remounting root read-only propagates EROFS to RamFS paths.
    let _ = root
        .mount_table_mut()
        .remount("/", MountFlags::from_raw(MS_REMOUNT | MS_RDONLY)?)?;
    assert_eq!(root.check_writable("/etc/hostname"), Err(Errno::Erofs));

    // Convenience population into VfsState works deterministically.
    let report = root.populate_vfs_from_initramfs(&mut vfs)?;
    assert_eq!(report.files_loaded, 1);
    assert!(vfs.find_inode(b"/init").is_some());

    // Deterministic hashing matches across identical setups.
    let h1 = root.hash_state()?;
    let h2 = root.hash_state()?;
    assert_eq!(h1, h2);
    Ok(())
}

#[test]
fn ext2_and_initramfs_can_be_mounted_as_root() -> Result<(), Errno> {
    let ext2_raw = build_ext2_image(b"root ext2\n");
    let ext2_fs = Ext2Fs::mount(&ext2_raw).map_err(|e| e.to_errno())?;
    let vfs = VfsState::new();
    let ro = MountFlags::from_raw(MS_RDONLY)?;

    let ext2_root: RootMount<'_, 4, 64> = RootMount::new_with_ext2_root(ext2_fs, ro)?;
    let st = ext2_root.stat_path("/", &vfs)?;
    assert_eq!(st.ino, u64::from(EXT2_ROOT_INO));
    let mut buf = [0u8; 16];
    let n = ext2_root.read_file("/banner.txt", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"root ext2\n".as_slice()));

    let cpio_raw = build_cpio_archive();
    let archive = CpioArchive::parse(&cpio_raw).map_err(|e| e.to_errno())?;
    let initramfs_root: RootMount<'_, 4, 64> = RootMount::new_with_initramfs_root(archive, ro)?;
    let n2 = initramfs_root.read_file("/init", 0, &mut buf)?;
    assert_eq!(buf.get(..n2), Some(b"#!/bin/sh\n".as_slice()));
    Ok(())
}
