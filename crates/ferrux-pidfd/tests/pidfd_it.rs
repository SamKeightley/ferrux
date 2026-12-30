use ferrux_pidfd::{PIDFD_NONBLOCK, POLLIN, Pidfd, PidfdTable};
use ferrux_types::{DeterministicHasher, Errno, Pid};

#[test]
fn pid_reuse_prevents_signal_misdelivery_and_getfd_leak() {
    let mut table: PidfdTable<8, 8> = PidfdTable::new();
    let pid = Pid(42);

    let gen1 = table.spawn(pid);
    assert_eq!(gen1, Ok(1));

    let fd1 = table.pidfd_open(pid, PIDFD_NONBLOCK);
    assert!(fd1.is_ok());
    let Ok(fd1) = fd1 else {
        return;
    };

    // Live process is not yet exit-ready and accepts signals
    assert_eq!(table.poll_exit(fd1), Ok(0));
    assert_eq!(table.pidfd_send_signal(fd1, 15, 0), Ok(()));
    assert_eq!(table.pidfd_getfd(fd1, 3, 0), Ok(3));
    assert_eq!(table.status(pid).and_then(|s| s.last_signal), Some(15));
    assert_eq!(table.status(pid).map(|s| s.signals_received), Some(1));

    // Process exits -> poll_exit returns POLLIN, signals return ESRCH
    assert_eq!(table.exit(pid, 0), Ok(()));
    assert_eq!(table.poll_exit(fd1), Ok(POLLIN));
    assert_eq!(table.pidfd_send_signal(fd1, 9, 0), Err(Errno::Esrch));
    assert_eq!(table.pidfd_getfd(fd1, 3, 0), Err(Errno::Esrch));

    // PID is reused by a brand-new process with bumped generation
    let gen2 = table.spawn(pid);
    assert_eq!(gen2, Ok(2));

    // Old pidfd MUST still report POLLIN and refuse to signal/getfd the new process
    assert_eq!(table.poll_exit(fd1), Ok(POLLIN));
    assert_eq!(table.pidfd_send_signal(fd1, 9, 0), Err(Errno::Esrch));
    assert_eq!(table.pidfd_getfd(fd1, 3, 0), Err(Errno::Esrch));
    assert_eq!(table.status(pid).map(|s| s.signals_received), Some(0));

    // New pidfd targets the new process cleanly
    let fd2 = table.pidfd_open(pid, 0);
    assert!(fd2.is_ok());
    let Ok(fd2) = fd2 else {
        return;
    };
    assert_eq!(table.poll_exit(fd2), Ok(0));
    assert_eq!(table.pidfd_send_signal(fd2, 10, 0), Ok(()));
    assert_eq!(table.status(pid).and_then(|s| s.last_signal), Some(10));
    assert_eq!(table.status(pid).map(|s| s.signals_received), Some(1));
}

#[test]
fn invalid_signals_pids_flags_and_close_errors() {
    let mut table: PidfdTable<4, 4> = PidfdTable::new();

    // Unknown PID and invalid flags
    assert_eq!(table.pidfd_open(Pid(99), 0), Err(Errno::Esrch));
    assert_eq!(table.spawn(Pid(1)), Ok(1));
    assert_eq!(table.spawn(Pid(1)), Err(Errno::Eexist));
    assert_eq!(table.pidfd_open(Pid(1), 0x1), Err(Errno::Einval));

    let Ok(fd) = table.pidfd_open(Pid(1), 0) else {
        return;
    };

    // Signal 0 is liveness check (does not increment signals_received)
    assert_eq!(table.pidfd_send_signal(fd, 0, 0), Ok(()));
    assert_eq!(table.status(Pid(1)).map(|s| s.signals_received), Some(0));

    // Out-of-range signal or non-zero flags -> EINVAL
    assert_eq!(table.pidfd_send_signal(fd, 65, 0), Err(Errno::Einval));
    assert_eq!(table.pidfd_send_signal(fd, 9, 1), Err(Errno::Einval));
    assert_eq!(table.pidfd_getfd(fd, 0, 1), Err(Errno::Einval));

    // Invalid/closed pidfd -> EBADF
    assert_eq!(table.close(fd), Ok(()));
    assert_eq!(table.close(fd), Err(Errno::Ebadf));
    assert_eq!(table.poll_exit(fd), Err(Errno::Ebadf));
    assert_eq!(table.pidfd_send_signal(fd, 9, 0), Err(Errno::Ebadf));
    assert_eq!(table.pidfd_getfd(fd, 0, 0), Err(Errno::Ebadf));
    assert_eq!(table.poll_exit(Pidfd(999)), Err(Errno::Ebadf));
}

#[test]
fn hash_state_is_deterministic_and_sensitive_to_transitions() {
    let mut t1: PidfdTable<4, 4> = PidfdTable::new();
    let mut t2: PidfdTable<4, 4> = PidfdTable::new();

    for t in [&mut t1, &mut t2] {
        assert_eq!(t.spawn(Pid(10)), Ok(1));
        assert_eq!(t.spawn(Pid(20)), Ok(1));
        if let Ok(fd) = t.pidfd_open(Pid(10), PIDFD_NONBLOCK) {
            assert_eq!(t.pidfd_send_signal(fd, 15, 0), Ok(()));
        }
    }

    let mut h1 = DeterministicHasher::new();
    t1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    t2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    // Exiting process changes state hash
    assert_eq!(t2.exit(Pid(10), 143), Ok(()));
    let mut h3 = DeterministicHasher::new();
    t2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
