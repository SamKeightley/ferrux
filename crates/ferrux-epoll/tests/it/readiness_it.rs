use ferrux_epoll::{
    EpollEvent, EpollFlags, EpollInstance, EpollNotification, EpollTable, ReadinessProvider,
    ReadinessSnapshot, ReadinessSource, ReadinessSourceKind, eventfd_readiness, pipe_readiness,
    socket_readiness, tty_readiness,
};
use ferrux_types::{Errno, Fd};

struct StubEndpoint {
    kind: ReadinessSourceKind,
    flags: EpollFlags,
}

impl ReadinessSource for StubEndpoint {
    fn readiness_kind(&self) -> ReadinessSourceKind {
        self.kind
    }

    fn readiness_flags(&self) -> EpollFlags {
        self.flags
    }
}

struct StubProvider {
    pipe: StubEndpoint,
    socket: StubEndpoint,
    eventfd: StubEndpoint,
    tty: StubEndpoint,
}

impl ReadinessProvider for StubProvider {
    fn poll_fd_readiness(&self, fd: Fd) -> EpollFlags {
        match fd.0 {
            3 => self.pipe.readiness_snapshot().flags,
            4 => self.socket.readiness_snapshot().flags,
            5 => self.eventfd.readiness_snapshot().flags,
            6 => self.tty.readiness_snapshot().flags,
            _ => EpollFlags::empty(),
        }
    }
}

#[test]
fn canonical_readiness_builders_cover_all_source_kinds() {
    assert_eq!(
        pipe_readiness(true, false, true, false),
        EpollFlags::EPOLLIN | EpollFlags::EPOLLHUP
    );
    assert_eq!(
        ReadinessSnapshot::pipe(false, true, false, true).kind,
        ReadinessSourceKind::Pipe
    );
    assert_eq!(
        socket_readiness(true, true, true, true, false, false),
        EpollFlags::EPOLLIN | EpollFlags::EPOLLOUT | EpollFlags::EPOLLRDHUP | EpollFlags::EPOLLPRI
    );
    assert_eq!(
        eventfd_readiness(true, true, false),
        EpollFlags::EPOLLIN | EpollFlags::EPOLLOUT
    );
    assert_eq!(eventfd_readiness(false, false, true), EpollFlags::EPOLLERR);
    assert_eq!(
        tty_readiness(true, false, true, false),
        EpollFlags::EPOLLIN | EpollFlags::EPOLLHUP
    );

    // Modifier bits must be stripped by ReadinessSnapshot::new.
    let snap = ReadinessSnapshot::new(
        ReadinessSourceKind::Unknown,
        EpollFlags::EPOLLIN | EpollFlags::EPOLLET | EpollFlags::EPOLLONESHOT,
    );
    assert_eq!(snap.flags, EpollFlags::EPOLLIN);
    assert!(!snap.flags.is_edge_triggered());
    assert!(!snap.flags.is_oneshot());
}

#[test]
fn poll_with_provider_evaluates_mixed_fd_kinds_in_sorted_order() -> Result<(), Errno> {
    let mut ep = EpollInstance::new();
    ep.ctl_add(Fd(6), EpollEvent::new(EpollFlags::EPOLLIN, 60))?;
    ep.ctl_add(
        Fd(4),
        EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLRDHUP, 40),
    )?;
    ep.ctl_add(Fd(3), EpollEvent::new(EpollFlags::EPOLLIN, 30))?;
    ep.ctl_add(Fd(5), EpollEvent::new(EpollFlags::EPOLLOUT, 50))?;

    let provider = StubProvider {
        pipe: StubEndpoint {
            kind: ReadinessSourceKind::Pipe,
            flags: pipe_readiness(true, false, false, false),
        },
        socket: StubEndpoint {
            kind: ReadinessSourceKind::Socket,
            flags: socket_readiness(true, false, true, false, false, false),
        },
        eventfd: StubEndpoint {
            kind: ReadinessSourceKind::EventFd,
            flags: eventfd_readiness(true, true, false),
        },
        tty: StubEndpoint {
            kind: ReadinessSourceKind::Tty,
            flags: tty_readiness(false, true, true, false),
        },
    };

    let mut out = [EpollEvent::empty(); 4];
    let n = ep.poll_with_provider(&provider, &mut out);
    assert_eq!(n, 4);
    assert_eq!(
        out.first().copied(),
        Some(EpollEvent::new(EpollFlags::EPOLLIN, 30))
    );
    assert_eq!(
        out.get(1).copied(),
        Some(EpollEvent::new(
            EpollFlags::EPOLLIN | EpollFlags::EPOLLRDHUP,
            40
        ))
    );
    assert_eq!(
        out.get(2).copied(),
        Some(EpollEvent::new(EpollFlags::EPOLLOUT, 50))
    );
    // EPOLLHUP is always reported on TTY even though only EPOLLIN was requested.
    assert_eq!(
        out.get(3).copied(),
        Some(EpollEvent::new(EpollFlags::EPOLLHUP, 60))
    );
    ep.verify_invariants()
}

#[test]
fn would_trigger_and_notify_fd_preserve_edge_and_oneshot_semantics() -> Result<(), Errno> {
    let mut ep = EpollInstance::new();
    let et_oneshot = EpollFlags::EPOLLIN | EpollFlags::EPOLLET | EpollFlags::EPOLLONESHOT;
    ep.ctl_add(Fd(7), EpollEvent::new(et_oneshot, 77))?;

    assert!(!ep.would_trigger(Fd(99), EpollFlags::EPOLLIN));
    assert!(ep.would_trigger(Fd(7), EpollFlags::EPOLLIN));
    // Pure query must not consume the edge or disarm the watch.
    assert!(ep.would_trigger(Fd(7), EpollFlags::EPOLLIN));
    assert_eq!(ep.is_armed(Fd(7)), Some(true));

    assert_eq!(
        ep.notify_fd(Fd(7), EpollFlags::EPOLLIN),
        Some(EpollEvent::new(EpollFlags::EPOLLIN, 77))
    );
    assert_eq!(ep.is_armed(Fd(7)), Some(false));
    assert!(!ep.would_trigger(Fd(7), EpollFlags::EPOLLIN));
    assert_eq!(ep.notify_fd(Fd(7), EpollFlags::EPOLLIN), None);

    // Re-arm via ctl_mod; steady edge reports again after reset.
    ep.ctl_mod(
        Fd(7),
        EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLET, 78),
    )?;
    assert_eq!(
        ep.notify_fd(Fd(7), EpollFlags::EPOLLIN),
        Some(EpollEvent::new(EpollFlags::EPOLLIN, 78))
    );
    assert_eq!(ep.notify_fd(Fd(7), EpollFlags::EPOLLIN), None);
    assert_eq!(ep.notify_fd(Fd(7), EpollFlags::empty()), None);
    assert_eq!(
        ep.notify_fd(Fd(7), EpollFlags::EPOLLIN),
        Some(EpollEvent::new(EpollFlags::EPOLLIN, 78))
    );
    ep.verify_invariants()
}

#[test]
fn table_notify_fd_broadcasts_without_losing_edges_when_out_is_full() -> Result<(), Errno> {
    let mut table = EpollTable::new();
    let e1 = table.create()?;
    let e2 = table.create()?;
    let e3 = table.create()?;

    let et_in = EpollFlags::EPOLLIN | EpollFlags::EPOLLET;
    table.ctl_add(e1, Fd(10), EpollEvent::new(et_in, 100))?;
    table.ctl_add(e2, Fd(10), EpollEvent::new(et_in, 200))?;
    table.ctl_add(e3, Fd(11), EpollEvent::new(et_in, 300))?;

    let mut one = [EpollNotification::new(e1, EpollEvent::empty()); 1];
    let n1 = table.notify_fd(Fd(10), EpollFlags::EPOLLIN, &mut one);
    assert_eq!(n1, 1);
    assert_eq!(
        one.first().copied(),
        Some(EpollNotification::new(
            e1,
            EpollEvent::new(EpollFlags::EPOLLIN, 100)
        ))
    );

    // Second call must deliver e2's preserved rising edge without re-firing e1.
    let n2 = table.notify_fd(Fd(10), EpollFlags::EPOLLIN, &mut one);
    assert_eq!(n2, 1);
    assert_eq!(
        one.first().copied(),
        Some(EpollNotification::new(
            e2,
            EpollEvent::new(EpollFlags::EPOLLIN, 200)
        ))
    );

    // Both edges consumed; third call produces 0 notifications.
    assert_eq!(table.notify_fd(Fd(10), EpollFlags::EPOLLIN, &mut one), 0);

    let mut empty: [EpollNotification; 0] = [];
    assert_eq!(table.notify_fd(Fd(11), EpollFlags::EPOLLIN, &mut empty), 0);
    // Empty out buffer must not consume Fd(11)'s edge.
    assert_eq!(table.notify_fd(Fd(11), EpollFlags::EPOLLIN, &mut one), 1);
    assert_eq!(
        one.first().copied(),
        Some(EpollNotification::new(
            e3,
            EpollEvent::new(EpollFlags::EPOLLIN, 300)
        ))
    );
    table.verify_invariants()
}

#[test]
fn ferrux_traits_readiness_source_and_provider_dispatch() -> Result<(), Errno> {
    use ferrux_epoll::{ReadinessBridge, TraitProviderAdapter};
    use ferrux_traits::{
        ReadinessProvider as TraitReadinessProvider, ReadinessSource as TraitReadinessSource,
    };
    use ferrux_types::PollFlags;

    let snap = ReadinessSnapshot::pipe(true, false, true, false);
    let src: &dyn TraitReadinessSource = &snap;
    assert_eq!(src.poll_readiness(), PollFlags::POLLIN | PollFlags::POLLHUP);

    let flags_src: &dyn TraitReadinessSource = &(EpollFlags::EPOLLOUT | EpollFlags::EPOLLET);
    assert_eq!(flags_src.poll_readiness(), PollFlags::POLLOUT);

    let provider = StubProvider {
        pipe: StubEndpoint {
            kind: ReadinessSourceKind::Pipe,
            flags: pipe_readiness(true, false, false, false),
        },
        socket: StubEndpoint {
            kind: ReadinessSourceKind::Socket,
            flags: socket_readiness(false, true, false, false, false, false),
        },
        eventfd: StubEndpoint {
            kind: ReadinessSourceKind::EventFd,
            flags: eventfd_readiness(true, true, false),
        },
        tty: StubEndpoint {
            kind: ReadinessSourceKind::Tty,
            flags: tty_readiness(false, false, true, false),
        },
    };

    let bridge = ReadinessBridge(&provider);
    let dyn_provider: &dyn TraitReadinessProvider = &bridge;
    assert_eq!(dyn_provider.poll_fd_readiness(Fd(3)), PollFlags::POLLIN);

    let mut ep = EpollInstance::new();
    ep.ctl_add(Fd(3), EpollEvent::new(EpollFlags::EPOLLIN, 33))?;
    ep.ctl_add(Fd(4), EpollEvent::new(EpollFlags::EPOLLOUT, 44))?;

    let mut out = [EpollEvent::empty(); 2];
    let n = ep.poll_with_trait_provider(dyn_provider, &mut out);
    assert_eq!(n, 2);
    assert_eq!(
        out.first().copied(),
        Some(EpollEvent::new(EpollFlags::EPOLLIN, 33))
    );
    assert_eq!(
        out.get(1).copied(),
        Some(EpollEvent::new(EpollFlags::EPOLLOUT, 44))
    );

    let adapted = TraitProviderAdapter(dyn_provider);
    let mut table = EpollTable::new();
    let eid = table.create()?;
    table.ctl_add(eid, Fd(5), EpollEvent::new(EpollFlags::EPOLLIN, 55))?;
    assert_eq!(table.poll_with_provider(eid, &adapted, &mut out)?, 1);
    assert_eq!(
        table.poll_with_trait_provider(eid, dyn_provider, &mut out)?,
        1
    );
    ep.verify_invariants()
}
