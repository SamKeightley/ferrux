#![forbid(unsafe_code)]

use ferrux_epoll::{
    EpollFlags, FD_SETSIZE, FdSet, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, POLLPRI, PollFd,
    ReadinessProvider, do_poll, do_select,
};
use ferrux_types::{Errno, Fd};

struct MapProvider {
    entries: [(u32, EpollFlags); 4],
}

impl ReadinessProvider for MapProvider {
    fn poll_fd_readiness(&self, fd: Fd) -> EpollFlags {
        for (id, flags) in &self.entries {
            if *id == fd.0 {
                return *flags;
            }
        }
        EpollFlags::empty()
    }
}

#[test]
fn do_poll_handles_ready_negative_invalid_and_always_reported_bits() {
    let provider = MapProvider {
        entries: [
            (3, EpollFlags::EPOLLIN | EpollFlags::EPOLLOUT),
            (4, EpollFlags::EPOLLHUP),
            (5, EpollFlags::EPOLLERR),
            (6, EpollFlags::EPOLLPRI),
        ],
    };
    let mut fds = [
        PollFd::new(-1, POLLIN),
        PollFd::new(3, POLLIN),
        PollFd::new(4, POLLOUT), // POLLHUP is always reported
        PollFd::new(5, POLLIN),  // POLLERR is always reported
        PollFd::new(6, POLLIN),  // POLLPRI not requested -> 0
        PollFd::new(9, POLLIN),  // invalid fd -> POLLNVAL
    ];

    let n = do_poll(&mut fds, &provider, |fd| fd.0 <= 6);
    assert_eq!(n, 4);
    assert_eq!(fds.first().map(|p| p.revents), Some(0));
    assert_eq!(fds.get(1).map(|p| p.revents), Some(POLLIN));
    assert_eq!(fds.get(2).map(|p| p.revents), Some(POLLHUP));
    assert_eq!(fds.get(3).map(|p| p.revents), Some(POLLERR));
    assert_eq!(fds.get(4).map(|p| p.revents), Some(0));
    assert_eq!(fds.get(5).map(|p| p.revents), Some(POLLNVAL));
}

#[test]
fn do_select_filters_sets_and_rejects_bad_bounds_and_fds() -> Result<(), Errno> {
    let provider = MapProvider {
        entries: [
            (3, EpollFlags::EPOLLIN),
            (4, EpollFlags::EPOLLOUT),
            (5, EpollFlags::EPOLLPRI),
            (6, EpollFlags::EPOLLHUP),
        ],
    };

    let mut r = FdSet::new();
    let mut w = FdSet::new();
    let mut e = FdSet::new();
    r.set(Fd(3))?;
    r.set(Fd(4))?; // not readable
    r.set(Fd(6))?; // HUP triggers readfds
    w.set(Fd(4))?;
    e.set(Fd(5))?;

    let ready = do_select(
        8,
        Some(&mut r),
        Some(&mut w),
        Some(&mut e),
        &provider,
        |fd| fd.0 <= 6,
    )?;
    assert_eq!(ready, 4);
    assert!(r.is_set(Fd(3)));
    assert!(!r.is_set(Fd(4)));
    assert!(r.is_set(Fd(6)));
    assert!(w.is_set(Fd(4)));
    assert!(e.is_set(Fd(5)));

    // nfds > FD_SETSIZE -> EINVAL
    assert_eq!(
        do_select(FD_SETSIZE + 1, None, None, None, &provider, |_| true),
        Err(Errno::Einval)
    );
    // Out-of-bounds FdSet::set -> EINVAL
    let mut bad = FdSet::new();
    let oob = u32::try_from(FD_SETSIZE).map_err(|_| Errno::Eoverflow)?;
    assert_eq!(bad.set(Fd(oob)), Err(Errno::Einval));

    // Invalid watched FD -> EBADF
    let mut r_bad = FdSet::new();
    r_bad.set(Fd(12))?;
    assert_eq!(
        do_select(16, Some(&mut r_bad), None, None, &provider, |fd| fd.0 < 10),
        Err(Errno::Ebadf)
    );

    let _ = POLLPRI;
    Ok(())
}
