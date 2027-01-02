use ferrux_eventfd::{
    EFD_CLOEXEC, EFD_COUNTER_MAX, EFD_NONBLOCK, EFD_SEMAPHORE, EventObject, EventTable, Eventfd,
    EventfdFlags, ItimerSpec, POLLIN, POLLOUT, SFD_NONBLOCK, SignalInfo, SignalMask, Signalfd,
    SignalfdFlags, TFD_NONBLOCK, TFD_TIMER_ABSTIME, TimerClockId, Timerfd, TimerfdFlags,
};
use ferrux_types::{DeterministicHasher, Errno, LogicalTick, Pid};

#[test]
fn eventfd_counter_and_nonblock_semantics() -> Result<(), Errno> {
    let mut efd = Eventfd::from_raw_flags(5, EFD_NONBLOCK | EFD_CLOEXEC)?;
    assert_eq!(efd.poll_events(), POLLIN | POLLOUT);
    assert!(efd.flags().is_nonblock());
    assert!(efd.flags().is_cloexec());
    assert_eq!(efd.verify_invariants(), Ok(()));

    assert_eq!(efd.write(3), Ok(()));
    assert_eq!(efd.counter(), 8);
    assert_eq!(efd.read(), Ok(8));
    assert_eq!(efd.counter(), 0);
    assert_eq!(efd.poll_events(), POLLOUT);
    assert_eq!(efd.read(), Err(Errno::Eagain));

    assert_eq!(efd.write(u64::MAX), Err(Errno::Einval));
    assert_eq!(efd.write(EFD_COUNTER_MAX), Ok(()));
    assert_eq!(efd.poll_events(), POLLIN);
    assert_eq!(efd.write(1), Err(Errno::Eagain));
    assert_eq!(efd.counter(), EFD_COUNTER_MAX);
    Ok(())
}

#[test]
fn eventfd_semaphore_mode_drains_one_per_read() -> Result<(), Errno> {
    let flags = EventfdFlags::from_raw(EFD_SEMAPHORE | EFD_NONBLOCK)?;
    let mut efd = Eventfd::new(3, flags);
    assert_eq!(efd.read(), Ok(1));
    assert_eq!(efd.read(), Ok(1));
    assert_eq!(efd.read(), Ok(1));
    assert_eq!(efd.read(), Err(Errno::Eagain));
    assert_eq!(efd.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn eventfd_rejects_unknown_flags() {
    assert_eq!(EventfdFlags::from_raw(0x1234), Err(Errno::Einval));
    assert_eq!(SignalfdFlags::from_raw(0x10), Err(Errno::Einval));
    assert_eq!(TimerfdFlags::from_raw(0x20), Err(Errno::Einval));
    assert_eq!(Timerfd::from_raw(99, 0), Err(Errno::Einval));
}

#[test]
fn signalfd_filters_and_snapshots_pending_queue() -> Result<(), Errno> {
    let mut mask = SignalMask::EMPTY;
    assert_eq!(mask.insert(10), Ok(())); // SIGUSR1
    assert_eq!(mask.insert(15), Ok(())); // SIGTERM
    assert_eq!(mask.insert(0), Err(Errno::Einval));
    assert_eq!(mask.insert(65), Err(Errno::Einval));

    let flags = SignalfdFlags::from_raw(SFD_NONBLOCK)?;
    let mut sfd: Signalfd<2> = Signalfd::new(mask, flags);
    assert_eq!(sfd.read(), Err(Errno::Eagain));

    let sig_usr1 = SignalInfo::new(10, Pid(7), 1000, LogicalTick(100));
    let sig_int = SignalInfo::new(2, Pid(7), 1000, LogicalTick(101));
    let sig_term = SignalInfo::new(15, Pid(8), 0, LogicalTick(102));
    let sig_extra = SignalInfo::new(10, Pid(9), 0, LogicalTick(103));

    assert_eq!(sfd.enqueue(sig_int), Ok(false));
    assert_eq!(sfd.enqueue(sig_usr1), Ok(true));
    assert_eq!(sfd.enqueue(sig_term), Ok(true));
    assert_eq!(sfd.enqueue(sig_extra), Err(Errno::Eagain));
    assert_eq!(sfd.dropped_count(), 1);
    assert_eq!(sfd.poll_events(), POLLIN);
    assert_eq!(sfd.peek(), Some(&sig_usr1));
    assert_eq!(sfd.read(), Ok(sig_usr1));
    assert_eq!(sfd.read(), Ok(sig_term));
    assert_eq!(sfd.read(), Err(Errno::Eagain));
    assert_eq!(sfd.verify_invariants(), Ok(()));

    let loaded = sfd.load_snapshot(&[sig_int, sig_term, sig_usr1, sig_extra]);
    assert_eq!(loaded, Ok(2));
    assert_eq!(sfd.read(), Ok(sig_term));
    assert_eq!(sfd.read(), Ok(sig_usr1));
    assert_eq!(sfd.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn timerfd_oneshot_and_periodic_reload() -> Result<(), Errno> {
    let mut tfd = Timerfd::from_raw(TimerClockId::Monotonic as u32, TFD_NONBLOCK)?;
    assert_eq!(tfd.read(), Err(Errno::Eagain));

    // One-shot relative timer.
    let spec = ItimerSpec {
        interval_ns: 0,
        value_ns: 500,
    };
    assert_eq!(
        tfd.settime(spec, LogicalTick(100), 0),
        Ok(ItimerSpec::DISARMED)
    );
    assert_eq!(tfd.gettime(LogicalTick(250)).value_ns, 350);
    assert_eq!(tfd.advance_to(LogicalTick(599)), 0);
    assert_eq!(tfd.advance_to(LogicalTick(600)), 1);
    assert!(!tfd.is_armed());
    assert_eq!(tfd.poll_events(), POLLIN);
    assert_eq!(tfd.read(), Ok(1));
    assert_eq!(tfd.read(), Err(Errno::Eagain));

    // Periodic absolute timer.
    let periodic = ItimerSpec {
        interval_ns: 100,
        value_ns: 1_000,
    };
    assert_eq!(
        tfd.settime(periodic, LogicalTick(700), TFD_TIMER_ABSTIME),
        Ok(ItimerSpec::DISARMED)
    );
    assert_eq!(tfd.advance_to(LogicalTick(1_250)), 3); // 1000, 1100, 1200
    assert!(tfd.is_armed());
    assert_eq!(tfd.gettime(LogicalTick(1_250)).value_ns, 50); // next expiry 1300
    assert_eq!(tfd.read(), Ok(3));
    assert_eq!(tfd.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn deterministic_state_hash_and_table_integration() -> Result<(), Errno> {
    let run = || -> Result<u64, Errno> {
        let mut table: EventTable<8, 4> = EventTable::new();
        let e_id = table.insert(EventObject::Event(Eventfd::new(2, EventfdFlags::default())))?;
        let mut mask = SignalMask::EMPTY;
        mask.insert(10)?;
        let s_id = table.insert(EventObject::Signal(Signalfd::new(
            mask,
            SignalfdFlags::default(),
        )))?;
        let t_id = table.insert(EventObject::Timer(Timerfd::new(
            TimerClockId::Monotonic,
            TimerfdFlags::default(),
        )))?;

        if let Some(EventObject::Timer(t)) = table.get_mut(t_id) {
            let _ = t.settime(
                ItimerSpec {
                    interval_ns: 50,
                    value_ns: 100,
                },
                LogicalTick(0),
                0,
            )?;
        }
        assert_eq!(table.advance_timers(LogicalTick(160)), 2);

        if let Some(EventObject::Event(e)) = table.get_mut(e_id) {
            e.write(5)?;
        }
        if let Some(EventObject::Signal(s)) = table.get_mut(s_id) {
            let _ = s.enqueue(SignalInfo::new(10, Pid(4), 1000, LogicalTick(160)))?;
        }

        assert_eq!(table.verify_invariants(), Ok(()));
        let mut hasher = DeterministicHasher::new();
        table.hash_state(&mut hasher);
        Ok(hasher.finish())
    };

    assert_eq!(run()?, run()?);
    Ok(())
}

#[test]
fn oneshot_timerfd_resets_next_expiry_and_write_u64_requires_exact_len_8() -> Result<(), Errno> {
    let mut tfd = Timerfd::from_raw(TimerClockId::Monotonic as u32, TFD_NONBLOCK)?;
    tfd.settime(
        ItimerSpec {
            interval_ns: 0,
            value_ns: 250,
        },
        LogicalTick(100),
        0,
    )?;
    assert_eq!(tfd.advance_to(LogicalTick(350)), 1);
    assert!(!tfd.is_armed());
    // Regression: one-shot expiry must reset next_expiry_ns = 0 so verify_invariants succeeds.
    assert_eq!(tfd.verify_invariants(), Ok(()));
    assert_eq!(tfd.read(), Ok(1));

    // Regression: write_u64_bytes must reject both short (< 8) and oversized (> 8) buffers.
    let mut tbl: EventTable<4> = EventTable::new();
    let eid = tbl.create_eventfd(0, EFD_NONBLOCK)?;
    assert_eq!(tbl.write_u64_bytes(eid, &[1u8; 7]), Err(Errno::Einval));
    assert_eq!(tbl.write_u64_bytes(eid, &[1u8; 9]), Err(Errno::Einval));
    assert_eq!(tbl.write_u64_bytes(eid, &[1u8; 16]), Err(Errno::Einval));
    assert_eq!(tbl.write_u64_bytes(eid, &5u64.to_le_bytes()), Ok(8));
    assert_eq!(tbl.eventfd_read(eid), Ok(5));
    Ok(())
}
