use ferrux_abi::OpenFlags;
use ferrux_ipc::PipeArena;
use ferrux_types::{DevId, Errno, Fd};
use ferrux_vfs::{
    FD_CLOEXEC, FcntlCmd, InodeKind, MAX_FD_TABLES, MAX_OPEN_FILES, O_CLOEXEC, VfsState,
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

#[test]
fn cloexec_is_tracked_per_fd_not_on_open_file_description() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let fd_orig = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;
    assert_eq!(vfs.get_cloexec(table, fd_orig), Ok(false));

    // dup3 with O_CLOEXEC sets cloexec ONLY on the new FD.
    let (fd_dup, _) = vfs.dup3_fd(table, fd_orig, Fd(7), O_CLOEXEC)?;
    assert_eq!(vfs.get_cloexec(table, fd_orig), Ok(false));
    assert_eq!(vfs.get_cloexec(table, fd_dup), Ok(true));
    assert_eq!(vfs.sys_fcntl(table, fd_orig, FcntlCmd::GetFd), Ok(0));
    assert_eq!(
        vfs.sys_fcntl(table, fd_dup, FcntlCmd::GetFd),
        Ok(FD_CLOEXEC)
    );

    // F_SETFD toggles cloexec per-FD independently.
    assert_eq!(
        vfs.sys_fcntl(table, fd_orig, FcntlCmd::SetFd(FD_CLOEXEC)),
        Ok(0)
    );
    assert_eq!(vfs.get_cloexec(table, fd_orig), Ok(true));
    assert_eq!(vfs.sys_fcntl(table, fd_dup, FcntlCmd::SetFd(0)), Ok(0));
    assert_eq!(vfs.get_cloexec(table, fd_dup), Ok(false));

    // F_DUPFD_CLOEXEC sets cloexec only on the newly duplicated FD.
    let dup_ce = Fd(vfs.sys_fcntl(table, fd_dup, FcntlCmd::DupFdCloexec(Fd(9)))?);
    assert_eq!(vfs.get_cloexec(table, fd_dup), Ok(false));
    assert_eq!(vfs.get_cloexec(table, dup_ce), Ok(true));

    // close_cloexec_fds closes fd_orig and dup_ce while keeping fd_dup open.
    let closed = vfs.close_cloexec_fds(table)?;
    assert!(closed.is_empty());
    assert_eq!(vfs.get_cloexec(table, fd_orig), Err(Errno::Ebadf));
    assert_eq!(vfs.get_cloexec(table, dup_ce), Err(Errno::Ebadf));
    assert_eq!(vfs.get_cloexec(table, fd_dup), Ok(false));
    vfs.verify_invariants()
}

#[test]
fn dup3_and_destroy_fd_table_return_closed_pipe_notifications() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;
    let mut pipes: PipeArena<4> = PipeArena::new();
    let pipe_id = pipes.create_pipe()?;

    let (_rfd, wfd) = vfs.insert_pipe_pair(table, pipe_id)?;
    let reg_fd = vfs.sys_openat(table, b"/etc/hostname", rdonly())?;

    // Replacing wfd via dup3 closes the pipe write end and notifies caller.
    let (replaced, closed) = vfs.dup3_fd(table, reg_fd, wfd, 0)?;
    assert_eq!(replaced, wfd);
    assert_eq!(closed, Some((pipe_id, false, true)));
    pipes.close_write(pipe_id)?;

    // Destroying the FD table closes the remaining read end and notifies caller.
    let batch = vfs.destroy_fd_table(table)?;
    assert_eq!(batch.len(), 1);
    assert_eq!(batch.iter().next().copied(), Some((pipe_id, true, false)));
    pipes.close_read(pipe_id)?;
    assert!(pipes.is_empty());
    vfs.verify_invariants()
}

#[test]
fn create_fd_table_rolls_back_cleanly_on_oom() -> Result<(), Errno> {
    // 1. Exhaust MAX_FD_TABLES so fd_tables.insert fails after open_files succeeded.
    let mut vfs = VfsState::new();
    let mut tables = Vec::new();
    for _ in 0..MAX_FD_TABLES {
        tables.push(vfs.create_fd_table()?);
    }
    assert_eq!(vfs.create_fd_table(), Err(Errno::Enomem));
    // Must not leave orphaned OpenFiles!
    vfs.verify_invariants()?;

    for t in tables {
        let _ = vfs.destroy_fd_table(t)?;
    }
    vfs.verify_invariants()?;

    // 2. Exhaust MAX_OPEN_FILES to exactly 1 free slot so stdout_file fails after stdin_file succeeds.
    let mut vfs2 = VfsState::new();
    let mut open_count = 0usize;
    let mut t_list = Vec::new();
    for _ in 0..5 {
        t_list.push(vfs2.create_fd_table()?);
        open_count = open_count.saturating_add(2);
    }
    for &t in &t_list {
        while open_count < MAX_OPEN_FILES.saturating_sub(1) {
            match vfs2.sys_openat(t, b"/dev/null", rdonly()) {
                Ok(_) => open_count = open_count.saturating_add(1),
                Err(Errno::Emfile) => break,
                Err(e) => return Err(e),
            }
        }
    }
    assert_eq!(open_count, MAX_OPEN_FILES.saturating_sub(1));
    assert_eq!(vfs2.create_fd_table(), Err(Errno::Enomem));
    vfs2.verify_invariants()
}

#[test]
fn rejects_embedded_nul_in_paths_and_uses_devid_makedev() -> Result<(), Errno> {
    let mut vfs = VfsState::new();
    let table = vfs.create_fd_table()?;

    assert_eq!(
        vfs.create_inode(b"/tmp/a\0b", InodeKind::Directory),
        Err(Errno::Einval)
    );
    assert_eq!(
        vfs.sys_openat(table, b"/etc/host\0name", rdonly()),
        Err(Errno::Einval)
    );
    assert_eq!(vfs.find_inode(b"/etc/host\0name"), None);

    let fd_null = vfs.sys_openat(table, b"/dev/null", rdonly())?;
    let fd_zero = vfs.sys_openat(table, b"/dev/zero", rdonly())?;
    assert_eq!(
        vfs.sys_fstat(table, fd_null)?.rdev,
        DevId::makedev(1, 3).raw()
    );
    assert_eq!(
        vfs.sys_fstat(table, fd_zero)?.rdev,
        DevId::makedev(1, 5).raw()
    );
    assert_eq!(
        vfs.sys_fstat(table, Fd(0))?.rdev,
        DevId::makedev(5, 1).raw()
    );
    vfs.verify_invariants()
}
