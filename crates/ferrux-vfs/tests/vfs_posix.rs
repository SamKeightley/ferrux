#![forbid(unsafe_code)]

use ferrux_abi::{EffectBatch, OpenFlags, Whence};
use ferrux_types::{DeterministicHasher, Errno, Fd};
use ferrux_vfs::{
    F_DUPFD, F_GETFL, F_SETFL, FcntlCmd, MAX_FD_TABLES, MAX_FDS_PER_PROC, MAX_FILE_BYTES,
    MAX_OPEN_FILES, O_CLOEXEC, S_IFCHR, S_IFDIR, S_IFREG, VfsState,
};

const fn rdonly() -> OpenFlags {
    OpenFlags {
        readable: true,
        writable: false,
        create: false,
        truncate: false,
        append: false,
    }
}

const fn wronly() -> OpenFlags {
    OpenFlags {
        readable: false,
        writable: true,
        create: false,
        truncate: false,
        append: false,
    }
}

const fn rdwr_create() -> OpenFlags {
    OpenFlags {
        readable: true,
        writable: true,
        create: true,
        truncate: false,
        append: false,
    }
}

const fn rdwr_append() -> OpenFlags {
    OpenFlags {
        readable: true,
        writable: true,
        create: false,
        truncate: false,
        append: true,
    }
}

const fn wronly_trunc() -> OpenFlags {
    OpenFlags {
        readable: false,
        writable: true,
        create: false,
        truncate: true,
        append: false,
    }
}

const fn rdonly_trunc() -> OpenFlags {
    OpenFlags {
        readable: true,
        writable: false,
        create: false,
        truncate: true,
        append: false,
    }
}

const fn makedev(major: u64, minor: u64) -> u64 {
    (major << 8) | minor
}

fn state_hash(vfs: &VfsState) -> u64 {
    let mut hasher = DeterministicHasher::new();
    vfs.hash_state(&mut hasher);
    hasher.finish()
}

// ---------------------------------------------------------------------------
// dup3 atomic replacement
// ---------------------------------------------------------------------------

#[test]
fn dup3_rejects_invalid_args_and_bounds() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let fd = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;

    // oldfd == newfd must fail with EINVAL with or without O_CLOEXEC.
    assert_eq!(vfs.sys_dup3(table, fd, fd, 0), Err(Errno::Einval));
    assert_eq!(vfs.sys_dup3(table, fd, fd, O_CLOEXEC), Err(Errno::Einval));

    // Any flag bit outside O_CLOEXEC must fail with EINVAL.
    assert_eq!(vfs.sys_dup3(table, fd, Fd(10), 1), Err(Errno::Einval));
    assert_eq!(
        vfs.sys_dup3(table, fd, Fd(10), O_CLOEXEC | 0x40),
        Err(Errno::Einval)
    );

    // Out-of-bounds newfd or unopened oldfd must fail with EBADF.
    let oob_fd = u32::try_from(MAX_FDS_PER_PROC).map_err(|_| Errno::Eoverflow)?;
    assert_eq!(vfs.sys_dup3(table, fd, Fd(oob_fd), 0), Err(Errno::Ebadf));
    assert_eq!(vfs.sys_dup3(table, Fd(14), Fd(10), 0), Err(Errno::Ebadf));

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn dup3_atomically_replaces_target_and_shares_description() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let mut effects = EffectBatch::new();

    let fd_a = vfs.sys_openat(table, b"/tmp/a.txt", rdwr_create())?;
    let fd_b = vfs.sys_openat(table, b"/tmp/b.txt", rdwr_create())?;
    assert_eq!(vfs.sys_write(table, fd_a, b"abcdef", &mut effects), Ok(6));
    assert_eq!(vfs.sys_write(table, fd_b, b"123456", &mut effects), Ok(6));
    assert_eq!(vfs.sys_lseek(table, fd_a, 0, Whence::SeekSet), Ok(0));

    // Replace fd_b with fd_a; fd_b now refers to /tmp/a.txt and shares its offset.
    assert_eq!(vfs.sys_dup3(table, fd_a, fd_b, O_CLOEXEC), Ok(fd_b));
    assert_eq!(vfs.verify_invariants(), Ok(()));

    let (buf1, n1) = vfs.sys_read(table, fd_a, 2)?;
    assert_eq!(n1, 2);
    assert_eq!(buf1.get(..2), Some(b"ab".as_slice()));

    let (buf2, n2) = vfs.sys_read(table, fd_b, 4)?;
    assert_eq!(n2, 4);
    assert_eq!(buf2.get(..4), Some(b"cdef".as_slice()));

    // Closing oldfd leaves newfd fully usable.
    assert_eq!(vfs.sys_close(table, fd_a), Ok(()));
    assert_eq!(vfs.sys_lseek(table, fd_b, 0, Whence::SeekSet), Ok(0));
    let (buf3, n3) = vfs.sys_read(table, fd_b, 6)?;
    assert_eq!(n3, 6);
    assert_eq!(buf3.get(..6), Some(b"abcdef".as_slice()));

    // /tmp/b.txt must remain intact after its OpenFile was atomically closed.
    let fd_b_reopen = vfs.sys_openat(table, b"/tmp/b.txt", rdonly())?;
    let (buf_b, nb) = vfs.sys_read(table, fd_b_reopen, 6)?;
    assert_eq!(nb, 6);
    assert_eq!(buf_b.get(..6), Some(b"123456".as_slice()));

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn dup3_onto_same_open_file_and_shared_stdio_conserves_refcounts() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let mut effects = EffectBatch::new();

    // Fd(1) and Fd(2) share the same console OpenFile (ref_count == 2).
    assert_eq!(vfs.sys_dup3(table, Fd(1), Fd(2), 0), Ok(Fd(2)));
    assert_eq!(vfs.verify_invariants(), Ok(()));

    // Replacing Fd(2) with /etc/hostname decrements console ref_count to 1, leaving Fd(1) live.
    let fd_host = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;
    assert_eq!(vfs.sys_dup3(table, fd_host, Fd(2), 0), Ok(Fd(2)));
    assert_eq!(vfs.verify_invariants(), Ok(()));

    assert_eq!(vfs.sys_write(table, Fd(1), b"ok", &mut effects), Ok(2));
    assert_eq!(effects.len(), 1);

    let (buf, n) = vfs.sys_read(table, Fd(2), 16)?;
    assert_eq!(n, 7);
    assert_eq!(buf.get(..7), Some(b"ferrux\n".as_slice()));

    // Closing Fd(1) and Fd(2) preserves fd_host until fd_host is closed.
    assert_eq!(vfs.sys_close(table, Fd(1)), Ok(()));
    assert_eq!(vfs.sys_close(table, Fd(2)), Ok(()));
    assert_eq!(vfs.sys_lseek(table, fd_host, 0, Whence::SeekSet), Ok(0));
    assert_eq!(vfs.sys_close(table, fd_host), Ok(()));
    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn dup3_is_isolated_across_fd_tables() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let t1 = vfs.create_fd_table()?;
    let t2 = vfs.create_fd_table()?;

    let host_t1 = vfs.sys_openat(t1, b"/etc/hostname", rdonly())?;
    assert_eq!(vfs.sys_dup3(t1, host_t1, Fd(1), 0), Ok(Fd(1)));

    // t1's Fd(1) is now a regular file; t2's Fd(1) is still /dev/console.
    assert_eq!(vfs.sys_fstat(t1, Fd(1))?.mode, S_IFREG | 0o644);
    assert_eq!(vfs.sys_fstat(t2, Fd(1))?.mode, S_IFCHR | 0o620);
    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

// ---------------------------------------------------------------------------
// fcntl (F_DUPFD / F_GETFL / F_SETFL)
// ---------------------------------------------------------------------------

#[test]
fn fcntl_decode_accepts_supported_cmds_and_rejects_unknown() {
    assert_eq!(FcntlCmd::decode(F_DUPFD, 5), Ok(FcntlCmd::DupFd(Fd(5))));
    assert_eq!(FcntlCmd::decode(F_GETFL, 0), Ok(FcntlCmd::GetFl));
    assert_eq!(
        FcntlCmd::decode(F_SETFL, OpenFlags::O_APPEND),
        Ok(FcntlCmd::SetFl(OpenFlags::O_APPEND))
    );
    assert_eq!(FcntlCmd::decode(1, 0), Ok(FcntlCmd::GetFd));
    assert_eq!(FcntlCmd::decode(2, 1), Ok(FcntlCmd::SetFd(1)));
    assert_eq!(FcntlCmd::decode(1030, 5), Ok(FcntlCmd::DupFdCloexec(Fd(5))));
    assert_eq!(FcntlCmd::decode(5, 0), Err(Errno::Einval));
    assert_eq!(FcntlCmd::decode(999, 0), Err(Errno::Einval));
}

#[test]
fn fcntl_getfl_and_setfl_preserve_access_mode_and_share_status() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;

    let fd_ro = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;
    let fd_rw = vfs.sys_openat(table, b"/tmp/fl.txt", rdwr_create())?;

    assert_eq!(
        vfs.sys_fcntl(table, fd_ro, FcntlCmd::GetFl),
        Ok(OpenFlags::O_RDONLY)
    );
    assert_eq!(
        vfs.sys_fcntl(table, Fd(1), FcntlCmd::GetFl),
        Ok(OpenFlags::O_WRONLY)
    );
    assert_eq!(
        vfs.sys_fcntl(table, fd_rw, FcntlCmd::GetFl),
        Ok(OpenFlags::O_RDWR)
    );

    // F_SETFL updates only O_APPEND, ignoring access mode and creation/truncation bits.
    let raw_enable =
        OpenFlags::O_RDONLY | OpenFlags::O_CREAT | OpenFlags::O_TRUNC | OpenFlags::O_APPEND;
    assert_eq!(
        vfs.sys_fcntl(table, fd_rw, FcntlCmd::SetFl(raw_enable)),
        Ok(0)
    );
    assert_eq!(
        vfs.sys_fcntl(table, fd_rw, FcntlCmd::GetFl),
        Ok(OpenFlags::O_RDWR | OpenFlags::O_APPEND)
    );

    // A duplicated FD shares the OpenFile and immediately sees the toggled O_APPEND bit.
    let dup_fd = Fd(vfs.sys_fcntl(table, fd_rw, FcntlCmd::DupFd(Fd(9)))?);
    assert_eq!(
        vfs.sys_fcntl(table, dup_fd, FcntlCmd::GetFl),
        Ok(OpenFlags::O_RDWR | OpenFlags::O_APPEND)
    );

    // Clearing O_APPEND on the duplicate clears it on the original as well.
    assert_eq!(
        vfs.sys_fcntl(table, dup_fd, FcntlCmd::SetFl(OpenFlags::O_WRONLY)),
        Ok(0)
    );
    assert_eq!(
        vfs.sys_fcntl(table, fd_rw, FcntlCmd::GetFl),
        Ok(OpenFlags::O_RDWR)
    );

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn fcntl_dupfd_skips_occupied_slots_and_checks_bounds() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let fd = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;

    // Occupy slot 0..=3, so min_fd=0 must choose slot 4.
    let d4 = vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(0)))?;
    assert_eq!(d4, 4);

    // Explicit min_fd=7 skips empty slots 5 and 6.
    let d7 = vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(7)))?;
    assert_eq!(d7, 7);

    // Next DupFd(7) must skip occupied slot 7 and pick 8.
    let d8 = vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(7)))?;
    assert_eq!(d8, 8);

    // min_fd >= MAX_FDS_PER_PROC returns EINVAL.
    let oob_fd = u32::try_from(MAX_FDS_PER_PROC).map_err(|_| Errno::Eoverflow)?;
    assert_eq!(
        vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(oob_fd))),
        Err(Errno::Einval)
    );

    // Fill slot 15 and confirm DupFd(15) returns EMFILE.
    assert_eq!(vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(15)))?, 15);
    assert_eq!(
        vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(15))),
        Err(Errno::Emfile)
    );

    // Unopened FD fails with EBADF across all fcntl commands.
    assert_eq!(
        vfs.sys_fcntl(table, Fd(6), FcntlCmd::GetFl),
        Err(Errno::Ebadf)
    );
    assert_eq!(
        vfs.sys_fcntl(table, Fd(6), FcntlCmd::SetFl(0)),
        Err(Errno::Ebadf)
    );
    assert_eq!(
        vfs.sys_fcntl(table, Fd(6), FcntlCmd::DupFd(Fd(0))),
        Err(Errno::Ebadf)
    );

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

// ---------------------------------------------------------------------------
// O_APPEND writes
// ---------------------------------------------------------------------------

#[test]
fn o_append_always_writes_at_eof_across_seeks_and_independent_opens() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let mut effects = EffectBatch::new();

    let fd1 = vfs.sys_openat(table, b"/tmp/append.log", rdwr_create())?;
    assert_eq!(vfs.sys_write(table, fd1, b"first", &mut effects), Ok(5));
    assert_eq!(vfs.sys_close(table, fd1), Ok(()));

    let a1 = vfs.sys_openat(table, b"/tmp/append.log", rdwr_append())?;
    let a2 = vfs.sys_openat(table, b"/tmp/append.log", rdwr_append())?;

    // Even after seeking to 0, O_APPEND must write at current EOF.
    assert_eq!(vfs.sys_lseek(table, a1, 0, Whence::SeekSet), Ok(0));
    assert_eq!(vfs.sys_write(table, a1, b"-two", &mut effects), Ok(4));

    assert_eq!(vfs.sys_lseek(table, a2, 0, Whence::SeekSet), Ok(0));
    assert_eq!(vfs.sys_write(table, a2, b"-three", &mut effects), Ok(6));

    assert_eq!(vfs.sys_lseek(table, a1, 0, Whence::SeekSet), Ok(0));
    let (buf, n) = vfs.sys_read(table, a1, 64)?;
    assert_eq!(n, 15);
    assert_eq!(buf.get(..15), Some(b"first-two-three".as_slice()));

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn o_append_toggle_via_fcntl_switches_between_append_and_positional() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let mut effects = EffectBatch::new();

    let fd = vfs.sys_openat(table, b"/tmp/toggle.txt", rdwr_create())?;
    assert_eq!(
        vfs.sys_write(table, fd, b"0123456789", &mut effects),
        Ok(10)
    );

    // Enable O_APPEND and seek to 0 -> write appends to end.
    assert_eq!(
        vfs.sys_fcntl(table, fd, FcntlCmd::SetFl(OpenFlags::O_APPEND)),
        Ok(0)
    );
    assert_eq!(vfs.sys_lseek(table, fd, 0, Whence::SeekSet), Ok(0));
    assert_eq!(vfs.sys_write(table, fd, b"XYZ", &mut effects), Ok(3));

    // Disable O_APPEND and seek to 2 -> write overwrites at offset 2.
    assert_eq!(vfs.sys_fcntl(table, fd, FcntlCmd::SetFl(0)), Ok(0));
    assert_eq!(vfs.sys_lseek(table, fd, 2, Whence::SeekSet), Ok(2));
    assert_eq!(vfs.sys_write(table, fd, b"__", &mut effects), Ok(2));

    assert_eq!(vfs.sys_lseek(table, fd, 0, Whence::SeekSet), Ok(0));
    let (buf, n) = vfs.sys_read(table, fd, 32)?;
    assert_eq!(n, 13);
    assert_eq!(buf.get(..13), Some(b"01__456789XYZ".as_slice()));

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn o_append_at_max_file_bytes_and_on_rdonly_fd() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let mut effects = EffectBatch::new();

    let fd = vfs.sys_openat(table, b"/tmp/cap.bin", rdwr_create())?;
    assert_eq!(
        vfs.sys_fcntl(table, fd, FcntlCmd::SetFl(OpenFlags::O_APPEND)),
        Ok(0)
    );
    let full = [0x5Au8; MAX_FILE_BYTES];
    assert_eq!(
        vfs.sys_write(table, fd, &full, &mut effects),
        Ok(MAX_FILE_BYTES)
    );

    // Even after seeking back to 0, O_APPEND targets EOF (MAX_FILE_BYTES) -> ENOSPC.
    assert_eq!(vfs.sys_lseek(table, fd, 0, Whence::SeekSet), Ok(0));
    assert_eq!(
        vfs.sys_write(table, fd, b"!", &mut effects),
        Err(Errno::Enospc)
    );
    assert_eq!(vfs.sys_write(table, fd, b"", &mut effects), Ok(0));

    let ro = vfs.sys_openat(table, b"/tmp/cap.bin", rdonly())?;
    assert_eq!(
        vfs.sys_fcntl(table, ro, FcntlCmd::SetFl(OpenFlags::O_APPEND)),
        Ok(0)
    );
    assert_eq!(
        vfs.sys_write(table, ro, b"x", &mut effects),
        Err(Errno::Ebadf)
    );

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

// ---------------------------------------------------------------------------
// lseek bounds and holes
// ---------------------------------------------------------------------------

#[test]
fn lseek_modes_bounds_and_unmodified_offset_on_error() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let fd = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;

    assert_eq!(vfs.sys_lseek(table, fd, 3, Whence::SeekSet), Ok(3));
    assert_eq!(vfs.sys_lseek(table, fd, 2, Whence::SeekCur), Ok(5));
    assert_eq!(vfs.sys_lseek(table, fd, -2, Whence::SeekEnd), Ok(5));

    // Failing seeks must not mutate the current offset.
    assert_eq!(
        vfs.sys_lseek(table, fd, -1, Whence::SeekSet),
        Err(Errno::Einval)
    );
    assert_eq!(
        vfs.sys_lseek(table, fd, -6, Whence::SeekCur),
        Err(Errno::Einval)
    );
    assert_eq!(
        vfs.sys_lseek(table, fd, -8, Whence::SeekEnd),
        Err(Errno::Einval)
    );
    assert_eq!(
        vfs.sys_lseek(table, fd, i64::MAX, Whence::SeekCur),
        Err(Errno::Eoverflow)
    );
    assert_eq!(
        vfs.sys_lseek(table, fd, i64::MAX, Whence::SeekEnd),
        Err(Errno::Eoverflow)
    );

    // Offset must still be 5 -> reads "x\n".
    let (buf, n) = vfs.sys_read(table, fd, 16)?;
    assert_eq!(n, 2);
    assert_eq!(buf.get(..2), Some(b"x\n".as_slice()));

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn lseek_past_eof_creates_zero_filled_hole_on_write() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let mut effects = EffectBatch::new();

    let fd = vfs.sys_openat(table, b"/tmp/hole.bin", rdwr_create())?;
    assert_eq!(vfs.sys_write(table, fd, b"hi", &mut effects), Ok(2));

    // Seek past EOF: reading returns 0 bytes (EOF) without changing file size.
    assert_eq!(vfs.sys_lseek(table, fd, 10, Whence::SeekSet), Ok(10));
    let (_, n_eof) = vfs.sys_read(table, fd, 16)?;
    assert_eq!(n_eof, 0);
    assert_eq!(vfs.sys_fstat(table, fd)?.size, 2);

    // Writing at offset 10 leaves bytes 2..10 zero-filled and extends size to 12.
    assert_eq!(vfs.sys_write(table, fd, b"ok", &mut effects), Ok(2));
    assert_eq!(vfs.sys_fstat(table, fd)?.size, 12);

    assert_eq!(vfs.sys_lseek(table, fd, 0, Whence::SeekSet), Ok(0));
    let (buf, n) = vfs.sys_read(table, fd, 16)?;
    assert_eq!(n, 12);
    assert_eq!(buf.get(..12), Some(b"hi\0\0\0\0\0\0\0\0ok".as_slice()));

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn lseek_on_devices_directory_and_bad_fd() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;

    // Console descriptors are non-seekable character streams (ESPIPE).
    for fd in [Fd(0), Fd(1), Fd(2)] {
        assert_eq!(
            vfs.sys_lseek(table, fd, 0, Whence::SeekSet),
            Err(Errno::Espipe)
        );
    }

    // Directory, /dev/null, and /dev/zero report length 0.
    for path in [
        b"/".as_slice(),
        b"/dev/null".as_slice(),
        b"/dev/zero".as_slice(),
    ] {
        let fd = vfs.sys_openat(table, path, rdonly())?;
        assert_eq!(vfs.sys_lseek(table, fd, 0, Whence::SeekEnd), Ok(0));
        assert_eq!(vfs.sys_lseek(table, fd, 4, Whence::SeekSet), Ok(4));
        assert_eq!(
            vfs.sys_lseek(table, fd, -1, Whence::SeekSet),
            Err(Errno::Einval)
        );
        assert_eq!(vfs.sys_close(table, fd), Ok(()));
    }

    assert_eq!(
        vfs.sys_lseek(table, Fd(15), 0, Whence::SeekSet),
        Err(Errno::Ebadf)
    );
    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

// ---------------------------------------------------------------------------
// fstat across regular, dir, and dev inodes
// ---------------------------------------------------------------------------

#[test]
fn fstat_covers_regular_dir_and_dev_inodes_with_unique_inos() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let expected_blksize = u64::try_from(MAX_FILE_BYTES).map_err(|_| Errno::Eoverflow)?;

    let fd_dir = vfs.sys_openat(table, b"/", rdonly())?;
    let st_dir = vfs.sys_fstat(table, fd_dir)?;
    assert_eq!(st_dir.mode, S_IFDIR | 0o755);
    assert_eq!(st_dir.nlink, 2);
    assert_eq!(st_dir.size, 0);
    assert_eq!(st_dir.rdev, 0);
    assert_eq!(st_dir.blocks, 0);
    assert_eq!(st_dir.blksize, expected_blksize);

    let fd_reg = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;
    let st_reg = vfs.sys_fstat(table, fd_reg)?;
    assert_eq!(st_reg.mode, S_IFREG | 0o644);
    assert_eq!(st_reg.nlink, 1);
    assert_eq!(st_reg.size, 7);
    assert_eq!(st_reg.blocks, 1);
    assert_eq!(st_reg.rdev, 0);
    assert_eq!(st_reg.blksize, expected_blksize);

    let fd_null = vfs.sys_openat(table, b"/dev/null", rdonly())?;
    let st_null = vfs.sys_fstat(table, fd_null)?;
    assert_eq!(st_null.mode, S_IFCHR | 0o666);
    assert_eq!(st_null.nlink, 1);
    assert_eq!(st_null.size, 0);
    assert_eq!(st_null.rdev, makedev(1, 3));

    let fd_zero = vfs.sys_openat(table, b"/dev/zero", rdonly())?;
    let st_zero = vfs.sys_fstat(table, fd_zero)?;
    assert_eq!(st_zero.mode, S_IFCHR | 0o666);
    assert_eq!(st_zero.nlink, 1);
    assert_eq!(st_zero.size, 0);
    assert_eq!(st_zero.rdev, makedev(1, 5));

    let st_con = vfs.sys_fstat(table, Fd(0))?;
    assert_eq!(st_con.mode, S_IFCHR | 0o620);
    assert_eq!(st_con.nlink, 1);
    assert_eq!(st_con.size, 0);
    assert_eq!(st_con.rdev, makedev(5, 1));

    // All distinct inodes must have distinct inode numbers.
    let inos = [st_dir.ino, st_reg.ino, st_null.ino, st_zero.ino, st_con.ino];
    for (i, a) in inos.iter().enumerate() {
        for b in inos.iter().skip(i.saturating_add(1)) {
            assert_ne!(a, b);
        }
    }

    // Two opens and a dup of the same inode share the same ino.
    let fd_reg2 = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;
    let fd_dup = Fd(vfs.sys_fcntl(table, fd_reg, FcntlCmd::DupFd(Fd(10)))?);
    assert_eq!(vfs.sys_fstat(table, fd_reg2)?.ino, st_reg.ino);
    assert_eq!(vfs.sys_fstat(table, fd_dup)?.ino, st_reg.ino);

    // Closed / invalid FDs return EBADF.
    assert_eq!(vfs.sys_close(table, fd_reg2), Ok(()));
    assert_eq!(vfs.sys_fstat(table, fd_reg2), Err(Errno::Ebadf));
    assert_eq!(vfs.sys_fstat(table, Fd(15)), Err(Errno::Ebadf));

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn fstat_tracks_regular_file_growth_and_truncation() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let mut effects = EffectBatch::new();

    let fd = vfs.sys_openat(table, b"/tmp/stat-size.bin", rdwr_create())?;
    assert_eq!(vfs.sys_fstat(table, fd)?.size, 0);
    assert_eq!(vfs.sys_fstat(table, fd)?.blocks, 0);

    let payload = [0x11u8; MAX_FILE_BYTES];
    assert_eq!(
        vfs.sys_write(table, fd, &payload, &mut effects),
        Ok(MAX_FILE_BYTES)
    );
    assert_eq!(
        vfs.sys_fstat(table, fd)?.size,
        u64::try_from(MAX_FILE_BYTES).map_err(|_| Errno::Eoverflow)?
    );
    assert_eq!(vfs.sys_fstat(table, fd)?.blocks, 1);

    let trunc_fd = vfs.sys_openat(table, b"/tmp/stat-size.bin", wronly_trunc())?;
    assert_eq!(vfs.sys_fstat(table, trunc_fd)?.size, 0);
    assert_eq!(vfs.sys_fstat(table, trunc_fd)?.blocks, 0);
    assert_eq!(vfs.sys_fstat(table, fd)?.size, 0);

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

// ---------------------------------------------------------------------------
// Refcount conservation and determinism
// ---------------------------------------------------------------------------

#[test]
fn refcount_conservation_recovers_open_file_and_fd_table_capacity() -> Result<(), Errno> {
    let mut vfs = VfsState::new();

    // Repeatedly create, populate with dups, and destroy FD tables beyond MAX_FD_TABLES/MAX_OPEN_FILES.
    let iterations = MAX_FD_TABLES.saturating_mul(2);
    for _ in 0..iterations {
        let table = vfs.create_fd_table()?;
        let fd = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;
        let d1 = Fd(vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(6)))?);
        let d2 = Fd(vfs.sys_fcntl(table, d1, FcntlCmd::DupFd(Fd(10)))?);
        assert_eq!(vfs.sys_dup3(table, d2, Fd(1), 0), Ok(Fd(1)));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        assert!(vfs.destroy_fd_table(table)?.is_empty());
        assert_eq!(vfs.verify_invariants(), Ok(()));
    }

    // Confirm a full MAX_OPEN_FILES budget is still available after reclamation.
    let mut tables = Vec::with_capacity(5);
    let mut total_open = 0usize;
    for _ in 0..5 {
        let t = vfs.create_fd_table()?;
        tables.push(t);
        // Each new table creates 2 OpenFile entries (stdin + shared stdout/stderr).
        total_open = total_open.saturating_add(2);
    }
    for &t in &tables {
        while total_open < MAX_OPEN_FILES {
            match vfs.sys_openat(t, b"/dev/null", rdonly()) {
                Ok(_) => total_open = total_open.saturating_add(1),
                Err(Errno::Emfile) => break,
                Err(e) => return Err(e),
            }
        }
    }
    assert_eq!(total_open, MAX_OPEN_FILES);
    assert_eq!(vfs.verify_invariants(), Ok(()));

    for t in tables {
        assert!(vfs.destroy_fd_table(t)?.is_empty());
    }
    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn identical_posix_sequences_produce_identical_state_hashes() -> Result<(), Errno> {
    fn run_workload() -> Result<u64, Errno> {
        let mut vfs = VfsState::new();
        let table = vfs.create_fd_table()?;
        let mut effects = EffectBatch::new();
        let fd = vfs.sys_openat(table, b"/tmp/det.txt", rdwr_create())?;
        let _ = vfs.sys_write(table, fd, b"ferrux", &mut effects)?;
        let dup = Fd(vfs.sys_fcntl(table, fd, FcntlCmd::DupFd(Fd(8)))?);
        let _ = vfs.sys_fcntl(table, dup, FcntlCmd::SetFl(OpenFlags::O_APPEND))?;
        let _ = vfs.sys_lseek(table, fd, 0, Whence::SeekSet)?;
        let _ = vfs.sys_write(table, fd, b"-vfs", &mut effects)?;
        let _ = vfs.sys_dup3(table, dup, Fd(12), O_CLOEXEC)?;
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(state_hash(&vfs))
    }

    assert_eq!(run_workload()?, run_workload()?);
    Ok(())
}

// ---------------------------------------------------------------------------
// O_TRUNC rollback
// ---------------------------------------------------------------------------

#[test]
fn o_trunc_rolls_back_on_emfile() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let mut effects = EffectBatch::new();

    let fd = vfs.sys_openat(table, b"/tmp/keep-emfile.txt", rdwr_create())?;
    assert_eq!(
        vfs.sys_write(table, fd, b"keep-intact", &mut effects),
        Ok(11)
    );

    while vfs.sys_openat(table, b"/dev/null", rdonly()).is_ok() {}

    assert_eq!(
        vfs.sys_openat(table, b"/tmp/keep-emfile.txt", wronly_trunc()),
        Err(Errno::Emfile)
    );

    assert_eq!(vfs.sys_lseek(table, fd, 0, Whence::SeekSet), Ok(0));
    let (buf, n) = vfs.sys_read(table, fd, 32)?;
    assert_eq!(n, 11);
    assert_eq!(buf.get(..11), Some(b"keep-intact".as_slice()));
    assert_eq!(vfs.sys_fstat(table, fd)?.size, 11);
    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn o_trunc_rolls_back_on_global_enomem() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let mut effects = EffectBatch::new();

    // Create 5 FD tables (5 * 2 = 10 OpenFiles) and write target file via table 0.
    let mut tables = Vec::with_capacity(5);
    for _ in 0..5 {
        tables.push(vfs.create_fd_table()?);
    }
    let t0 = *tables.first().ok_or(Errno::Ebadf)?;
    let t4 = *tables.get(4).ok_or(Errno::Ebadf)?;

    let target_fd = vfs.sys_openat(t0, b"/tmp/keep-enomem.txt", rdwr_create())?;
    assert_eq!(
        vfs.sys_write(t0, target_fd, b"global-safe", &mut effects),
        Ok(11)
    );

    // Exhaust MAX_OPEN_FILES across tables 0..=4 while leaving free FD slots in t4.
    let mut open_count = 11usize;
    for &t in &tables {
        while open_count < MAX_OPEN_FILES {
            match vfs.sys_openat(t, b"/dev/null", rdonly()) {
                Ok(_) => open_count = open_count.saturating_add(1),
                Err(Errno::Emfile) => break,
                Err(e) => return Err(e),
            }
        }
    }
    assert_eq!(open_count, MAX_OPEN_FILES);

    // t4 still has free FD slots, so openat fails with ENOMEM (not EMFILE).
    assert_eq!(
        vfs.sys_openat(t4, b"/tmp/keep-enomem.txt", wronly_trunc()),
        Err(Errno::Enomem)
    );

    // File must retain original content and size.
    assert_eq!(vfs.sys_lseek(t0, target_fd, 0, Whence::SeekSet), Ok(0));
    let (buf, n) = vfs.sys_read(t0, target_fd, 32)?;
    assert_eq!(n, 11);
    assert_eq!(buf.get(..11), Some(b"global-safe".as_slice()));
    assert_eq!(vfs.sys_fstat(t0, target_fd)?.size, 11);
    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn o_trunc_respects_rdonly_and_directory_errors() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let mut effects = EffectBatch::new();

    let fd = vfs.sys_openat(table, b"/tmp/no-trunc.txt", rdwr_create())?;
    assert_eq!(
        vfs.sys_write(table, fd, b"still-here", &mut effects),
        Ok(10)
    );

    // O_TRUNC without write access must not truncate the file.
    let ro_fd = vfs.sys_openat(table, b"/tmp/no-trunc.txt", rdonly_trunc())?;
    let (buf, n) = vfs.sys_read(table, ro_fd, 32)?;
    assert_eq!(n, 10);
    assert_eq!(buf.get(..10), Some(b"still-here".as_slice()));

    // O_TRUNC | O_WRONLY on a directory returns EISDIR.
    assert_eq!(
        vfs.sys_openat(table, b"/", wronly_trunc()),
        Err(Errno::Eisdir)
    );
    assert_eq!(vfs.sys_openat(table, b"/", wronly()), Err(Errno::Eisdir));

    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}
