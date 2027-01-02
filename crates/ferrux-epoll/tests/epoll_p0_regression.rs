use ferrux_epoll::{
    EpollEvent, EpollFlags, EpollInstance, EpollTable, ReadinessSnapshot, pipe_readiness,
    pipe_write_end_readiness,
};
use ferrux_types::{Errno, Fd};

#[test]
fn broken_pipe_write_end_emits_epollerr() {
    // Write-end with peer reader closed emits EPOLLERR (Linux fs/pipe.c pipe_poll).
    assert_eq!(
        pipe_readiness(false, true, true, false),
        EpollFlags::EPOLLOUT | EpollFlags::EPOLLERR
    );
    // Dedicated write-end helper emits EPOLLERR even when buffer is full (!has_space).
    assert_eq!(
        pipe_write_end_readiness(false, true, false),
        EpollFlags::EPOLLERR
    );
    assert_eq!(
        ReadinessSnapshot::pipe_write_end(true, true, false).flags,
        EpollFlags::EPOLLOUT | EpollFlags::EPOLLERR
    );
    // Read-end with peer writer closed continues emitting EPOLLHUP.
    assert_eq!(
        pipe_readiness(false, false, true, false),
        EpollFlags::EPOLLHUP
    );
}

#[test]
fn epoll_rejects_self_watch_with_einval() -> Result<(), Errno> {
    let epfd = Fd(5);
    let mut inst = EpollInstance::with_self_fd(epfd);
    assert_eq!(inst.self_fd(), Some(epfd));
    assert_eq!(
        inst.ctl_add(epfd, EpollEvent::new(EpollFlags::EPOLLIN, 1)),
        Err(Errno::Einval)
    );
    inst.ctl_add(Fd(6), EpollEvent::new(EpollFlags::EPOLLIN, 2))?;
    inst.verify_invariants()?;

    let mut table = EpollTable::new();
    let id = table.create_with_fd(epfd)?;
    assert_eq!(
        table.ctl_add(id, epfd, EpollEvent::new(EpollFlags::EPOLLIN, 1)),
        Err(Errno::Einval)
    );
    let id2 = table.create()?;
    assert_eq!(
        table.ctl_add_checked(id2, Fd(9), Fd(9), EpollEvent::new(EpollFlags::EPOLLIN, 1)),
        Err(Errno::Einval)
    );
    table.ctl_add_checked(id2, Fd(9), Fd(10), EpollEvent::new(EpollFlags::EPOLLIN, 1))?;
    table.verify_invariants()
}
