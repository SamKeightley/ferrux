use ferrux_pseudofs::tmpfs::{FileKind, Tmpfs, TmpfsError, TmpfsLimits};
use ferrux_types::LogicalTick;

#[test]
fn nested_paths_mkdir_create_stat_and_dot_segments() {
    let mut fs: Tmpfs = Tmpfs::new().expect("new tmpfs");
    fs.set_tick(LogicalTick(10));

    let root_stat = fs.stat("/").expect("stat root");
    assert_eq!(root_stat.kind, FileKind::Directory);
    assert_eq!(root_stat.nlink, 2);

    let etc_ino = fs.mkdir("/etc", 0o755).expect("mkdir /etc");
    let net_ino = fs.mkdir("/etc/net", 0o755).expect("mkdir /etc/net");
    assert_ne!(etc_ino, net_ino);
    assert_eq!(fs.stat("/").expect("stat root").nlink, 3);
    assert_eq!(fs.stat("/etc").expect("stat /etc").nlink, 3);

    fs.set_tick(LogicalTick(25));
    let hosts_ino = fs.create("/etc/net/hosts", 0o644).expect("create hosts");
    let st = fs
        .stat("/etc/net/../net/./hosts")
        .expect("stat via dot segments");
    assert_eq!(st.ino, hosts_ino);
    assert_eq!(st.kind, FileKind::Regular);
    assert_eq!(st.mode, 0o644);
    assert_eq!(st.nlink, 1);
    assert_eq!(st.size, 0);
    assert_eq!(st.mtime, LogicalTick(25));

    assert_eq!(
        fs.mkdir("/etc/net/hosts/sub", 0o755),
        Err(TmpfsError::Enotdir)
    );
    assert_eq!(fs.create("/missing/file", 0o644), Err(TmpfsError::Enoent));
    assert_eq!(fs.mkdir("/etc", 0o755), Err(TmpfsError::Eexist));
}

#[test]
fn read_write_offset_multiblock_and_truncate() {
    let mut fs: Tmpfs<16, 32, 16, 64> = Tmpfs::new().expect("new tmpfs");
    fs.create("/data", 0o644).expect("create");

    // Sparse write at offset 128 (leaves blocks 0..2 unallocated).
    let payload = b"hello-sparse-tmpfs-across-block-boundary-0123456789ABCDEF";
    let written = fs.write("/data", 128, payload).expect("write");
    assert_eq!(written, payload.len());

    let st = fs.stat("/data").expect("stat");
    assert_eq!(st.size, (128 + payload.len()) as u64);
    assert_eq!(st.blocks, 1);

    // Unallocated hole reads back as zeros.
    let mut hole = [0xFFu8; 8];
    let n = fs.read("/data", 10, &mut hole).expect("read hole");
    assert_eq!(n, 8);
    assert_eq!(hole, [0u8; 8]);

    // Write spanning block 0 -> block 1.
    let span = [0xABu8; 80];
    assert_eq!(fs.write("/data", 40, &span).expect("write span"), 80);
    let mut out = [0u8; 80];
    assert_eq!(fs.read("/data", 40, &mut out).expect("read span"), 80);
    assert_eq!(out, span);

    // Truncate down releases trailing block and zeroes partial tail.
    fs.truncate("/data", 50).expect("truncate down");
    let st_after = fs.stat("/data").expect("stat after truncate");
    assert_eq!(st_after.size, 50);
    assert_eq!(st_after.blocks, 1);
    assert_eq!(fs.used_blocks(), 1);
    assert_eq!(fs.used_bytes(), 64);

    // Reading past EOF returns 0.
    let mut eof_buf = [0u8; 16];
    assert_eq!(fs.read("/data", 50, &mut eof_buf).expect("read eof"), 0);

    // Truncate to 0 frees the last block.
    fs.truncate("/data", 0).expect("truncate 0");
    assert_eq!(fs.used_blocks(), 0);
    assert_eq!(fs.used_bytes(), 0);

    // Truncate up grows sparsely without allocating blocks.
    fs.truncate("/data", 200).expect("truncate up");
    assert_eq!(fs.stat("/data").expect("stat grown").size, 200);
    assert_eq!(fs.used_blocks(), 0);
}

#[test]
fn hardlink_refcounts_and_block_reclamation() {
    let mut fs: Tmpfs<16, 32, 16, 64> = Tmpfs::new().expect("new tmpfs");
    fs.mkdir("/dir", 0o755).expect("mkdir");
    assert_eq!(fs.hardlink("/dir", "/dir_link"), Err(TmpfsError::Eperm));

    let ino = fs.create("/a", 0o644).expect("create /a");
    fs.write("/a", 0, b"shared-data").expect("write /a");
    assert_eq!(fs.used_blocks(), 1);

    fs.hardlink("/a", "/dir/b").expect("hardlink /dir/b");
    assert_eq!(fs.stat("/a").expect("stat /a").nlink, 2);
    assert_eq!(fs.stat("/dir/b").expect("stat /dir/b").ino, ino);
    assert_eq!(fs.stat("/dir/b").expect("stat /dir/b").nlink, 2);

    // Unlink original path: inode and data block must stay alive via /dir/b.
    fs.unlink("/a").expect("unlink /a");
    assert_eq!(fs.stat("/a"), Err(TmpfsError::Enoent));
    assert_eq!(fs.stat("/dir/b").expect("stat /dir/b").nlink, 1);
    assert_eq!(fs.used_blocks(), 1);

    let mut buf = [0u8; 11];
    assert_eq!(fs.read("/dir/b", 0, &mut buf).expect("read /dir/b"), 11);
    assert_eq!(&buf, b"shared-data");

    // Unlink last link: inode and data block are reclaimed.
    fs.unlink("/dir/b").expect("unlink /dir/b");
    assert_eq!(fs.used_blocks(), 0);
    assert_eq!(fs.used_bytes(), 0);
    assert_eq!(fs.used_inodes(), 2); // root + /dir
}

#[test]
fn symlink_resolution_absolute_relative_readlink_and_eloop() {
    let mut fs: Tmpfs = Tmpfs::new().expect("new tmpfs");
    fs.mkdir("/sub", 0o755).expect("mkdir /sub");
    fs.create("/sub/target", 0o644).expect("create target");
    fs.write("/sub/target", 0, b"payload")
        .expect("write target");

    fs.symlink("/sub/target", "/abs_link").expect("abs symlink");
    fs.symlink("target", "/sub/rel_link").expect("rel symlink");
    fs.symlink("/abs_link", "/chain_link")
        .expect("chain symlink");

    assert_eq!(
        fs.readlink("/abs_link").expect("readlink abs"),
        "/sub/target"
    );
    assert_eq!(
        fs.readlink("/sub/rel_link").expect("readlink rel"),
        "target"
    );
    assert_eq!(fs.readlink("/sub/target"), Err(TmpfsError::Einval));

    // lstat sees Symlink; stat follows to Regular.
    assert_eq!(
        fs.lstat("/abs_link").expect("lstat").kind,
        FileKind::Symlink
    );
    assert_eq!(fs.stat("/abs_link").expect("stat").kind, FileKind::Regular);

    let mut buf = [0u8; 7];
    assert_eq!(fs.read("/chain_link", 0, &mut buf).expect("read chain"), 7);
    assert_eq!(&buf, b"payload");
    assert_eq!(fs.read("/sub/rel_link", 0, &mut buf).expect("read rel"), 7);
    assert_eq!(&buf, b"payload");

    // Direct self-loop and mutual loop trigger Eloop.
    fs.symlink("/loop_a", "/loop_b").expect("symlink b->a");
    fs.symlink("/loop_b", "/loop_a").expect("symlink a->b");
    assert_eq!(fs.stat("/loop_a"), Err(TmpfsError::Eloop));
    assert_eq!(
        fs.lstat("/loop_a").expect("lstat loop").kind,
        FileKind::Symlink
    );
}

#[test]
fn enospc_and_enfile_limits_with_atomic_write_rollback() {
    // Allow 3 inodes (root + 2 files) and 128 bytes (2 blocks of 64B).
    let limits = TmpfsLimits::new(3, 128);
    let mut fs: Tmpfs<8, 16, 8, 64> = Tmpfs::with_limits(limits).expect("with_limits");

    fs.create("/f1", 0o644).expect("create f1");
    fs.create("/f2", 0o644).expect("create f2");
    assert_eq!(fs.create("/f3", 0o644), Err(TmpfsError::Enfile));
    assert_eq!(fs.mkdir("/d1", 0o755), Err(TmpfsError::Enfile));

    // Writing 1 block (64B) succeeds.
    assert_eq!(fs.write("/f1", 0, &[1u8; 64]).expect("write 64B"), 64);
    assert_eq!(fs.used_bytes(), 64);

    // Writing 2 more blocks (128B) exceeds max_bytes=128 and rolls back cleanly.
    let before_hash = fs.hash_state();
    assert_eq!(fs.write("/f2", 0, &[2u8; 128]), Err(TmpfsError::Enospc));
    assert_eq!(fs.used_bytes(), 64);
    assert_eq!(fs.used_blocks(), 1);
    assert_eq!(fs.stat("/f2").expect("stat f2").size, 0);
    assert_eq!(fs.hash_state(), before_hash);
}

#[test]
fn rmdir_enotempty_and_atomic_overwrite_rename() {
    let mut fs: Tmpfs = Tmpfs::new().expect("new tmpfs");
    fs.mkdir("/d1", 0o755).expect("mkdir d1");
    fs.mkdir("/d2", 0o755).expect("mkdir d2");
    fs.create("/d1/old", 0o644).expect("create old");
    fs.write("/d1/old", 0, b"old-content").expect("write old");
    fs.create("/d2/new", 0o644).expect("create new");
    fs.write("/d2/new", 0, b"new-content").expect("write new");

    // Cannot rmdir non-empty directory or root.
    assert_eq!(fs.rmdir("/d1"), Err(TmpfsError::Enotempty));
    assert_eq!(fs.rmdir("/"), Err(TmpfsError::Ebusy));

    // Atomic overwrite rename: /d1/old -> /d2/new reclaims overwritten block.
    assert_eq!(fs.used_blocks(), 2);
    let old_ino = fs.stat("/d1/old").expect("stat old").ino;
    fs.rename("/d1/old", "/d2/new").expect("overwrite rename");
    assert_eq!(fs.stat("/d1/old"), Err(TmpfsError::Enoent));
    assert_eq!(fs.stat("/d2/new").expect("stat replaced").ino, old_ino);
    assert_eq!(fs.used_blocks(), 1);

    let mut buf = [0u8; 11];
    assert_eq!(fs.read("/d2/new", 0, &mut buf).expect("read replaced"), 11);
    assert_eq!(&buf, b"old-content");

    // Overwriting a non-empty directory fails with Enotempty.
    assert_eq!(fs.rename("/d1", "/d2"), Err(TmpfsError::Enotempty));
    // Overwriting a directory with a file fails with Eisdir.
    assert_eq!(fs.rename("/d2/new", "/d1"), Err(TmpfsError::Eisdir));
    // Overwriting a file with a directory fails with Enotdir.
    assert_eq!(fs.rename("/d1", "/d2/new"), Err(TmpfsError::Enotdir));

    // Cannot rename a directory into itself / descendant.
    fs.mkdir("/d2/sub", 0o755).expect("mkdir sub");
    assert_eq!(fs.rename("/d2", "/d2/sub/bad"), Err(TmpfsError::Einval));

    // Overwriting an empty directory with another empty directory succeeds.
    fs.mkdir("/empty_dst", 0o755).expect("mkdir empty_dst");
    fs.rename("/d1", "/empty_dst")
        .expect("dir overwrite rename");
    assert_eq!(fs.stat("/d1"), Err(TmpfsError::Enoent));
    assert_eq!(
        fs.stat("/empty_dst").expect("stat empty_dst").kind,
        FileKind::Directory
    );

    // Cleaning up allows rmdir.
    fs.unlink("/d2/new").expect("unlink");
    fs.rmdir("/d2/sub").expect("rmdir sub");
    fs.rmdir("/d2").expect("rmdir d2");
    fs.rmdir("/empty_dst").expect("rmdir empty_dst");
    assert_eq!(fs.stat("/").expect("stat root").nlink, 2);
}

#[test]
fn hash_state_is_deterministic_across_identical_runs() {
    fn build_and_hash() -> u64 {
        let mut fs: Tmpfs = Tmpfs::new().expect("new tmpfs");
        fs.set_tick(LogicalTick(1));
        fs.mkdir("/var", 0o755).expect("mkdir");
        fs.create("/var/log", 0o600).expect("create");
        fs.set_tick(LogicalTick(2));
        fs.write("/var/log", 0, b"boot ok").expect("write");
        fs.symlink("/var/log", "/latest").expect("symlink");
        fs.hardlink("/var/log", "/var/log.bak").expect("hardlink");
        fs.hash_state()
    }

    let h1 = build_and_hash();
    let h2 = build_and_hash();
    assert_eq!(h1, h2);

    let mut fs: Tmpfs = Tmpfs::new().expect("new tmpfs");
    fs.set_tick(LogicalTick(1));
    fs.mkdir("/var", 0o755).expect("mkdir");
    fs.create("/var/log", 0o600).expect("create");
    fs.set_tick(LogicalTick(2));
    fs.write("/var/log", 0, b"boot OK").expect("write");
    fs.symlink("/var/log", "/latest").expect("symlink");
    fs.hardlink("/var/log", "/var/log.bak").expect("hardlink");
    assert_ne!(fs.hash_state(), h1);
}
