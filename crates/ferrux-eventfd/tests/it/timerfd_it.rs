use ferrux_eventfd::timerfd::{
    CLOCK_MONOTONIC, CLOCK_REALTIME, ClockId, Itimerspec, NSEC_PER_SEC, TFD_CLOEXEC, TFD_NONBLOCK,
    TFD_TIMER_ABSTIME, TimerfdTable,
};
use ferrux_types::{Errno, Timespec};

#[test]
fn one_shot_relative_timer_fires_once_and_disarms() {
    let mut tbl: TimerfdTable<8> = TimerfdTable::new();
    let fd = tbl
        .timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC)
        .ok();
    assert!(fd.is_some());
    let Some(fd) = fd else { return };

    let old = tbl.timerfd_settime(fd, 0, Itimerspec::from_nanos(0, 500));
    assert_eq!(old, Ok(Itimerspec::disarmed()));

    // Not yet expired.
    assert_eq!(tbl.tick(499), 0);
    assert_eq!(tbl.read(fd), Err(Errno::Eagain));
    assert_eq!(tbl.timerfd_gettime(fd), Ok(Itimerspec::from_nanos(0, 1)));

    // Exact expiration tick.
    assert_eq!(tbl.tick(1), 1);
    assert_eq!(tbl.timerfd_gettime(fd), Ok(Itimerspec::disarmed()));
    assert_eq!(tbl.read(fd), Ok(1));

    // Counter resets and one-shot does not fire again.
    assert_eq!(tbl.read(fd), Err(Errno::Eagain));
    assert_eq!(tbl.tick(10_000), 0);
    assert_eq!(tbl.read(fd), Err(Errno::Eagain));
}

#[test]
fn periodic_timer_accumulates_multi_period_overruns() {
    let mut tbl: TimerfdTable<8> = TimerfdTable::new();
    let fd = tbl.timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK).ok();
    assert!(fd.is_some());
    let Some(fd) = fd else { return };

    // Initial delay 100 ns, repeat every 50 ns.
    let res = tbl.timerfd_settime(fd, 0, Itimerspec::from_nanos(50, 100));
    assert_eq!(res, Ok(Itimerspec::disarmed()));

    // Jump to 370 ns: fires at 100, 150, 200, 250, 300, 350 => 6 expirations.
    // Next expiry is 400 ns (30 ns remaining).
    assert_eq!(tbl.advance_clock(ClockId::Monotonic, 370), 6);
    assert_eq!(tbl.timerfd_gettime(fd), Ok(Itimerspec::from_nanos(50, 30)));
    assert_eq!(tbl.read(fd), Ok(6));
    assert_eq!(tbl.read(fd), Err(Errno::Eagain));

    // Advance another 80 ns to 450 ns: fires at 400 and 450 => 2 expirations.
    // Next expiry is 500 ns (50 ns remaining).
    assert_eq!(tbl.advance_clock(ClockId::Monotonic, 80), 2);
    assert_eq!(tbl.timerfd_gettime(fd), Ok(Itimerspec::from_nanos(50, 50)));
    assert_eq!(tbl.read(fd), Ok(2));
}

#[test]
fn absolute_disarm_and_rearm_on_realtime_clock() {
    let mut tbl: TimerfdTable<8> = TimerfdTable::with_clocks(0, 1_000);
    let fd = tbl.timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK).ok();
    assert!(fd.is_some());
    let Some(fd) = fd else { return };

    // Arm at absolute 1_500 ns (500 ns remaining).
    let set = tbl.timerfd_settime(fd, TFD_TIMER_ABSTIME, Itimerspec::from_nanos(0, 1_500));
    assert_eq!(set, Ok(Itimerspec::disarmed()));
    assert_eq!(tbl.timerfd_gettime(fd), Ok(Itimerspec::from_nanos(0, 500)));

    // Monotonic clock advance must NOT affect CLOCK_REALTIME timer.
    assert_eq!(tbl.advance_clock(ClockId::Monotonic, 5_000), 0);
    assert_eq!(tbl.timerfd_gettime(fd), Ok(Itimerspec::from_nanos(0, 500)));

    // Disarm by setting it_value = 0; returns previous remaining time.
    let prev = tbl.timerfd_settime(fd, 0, Itimerspec::disarmed());
    assert_eq!(prev, Ok(Itimerspec::from_nanos(0, 500)));
    assert_eq!(tbl.timerfd_gettime(fd), Ok(Itimerspec::disarmed()));

    // Rearm with an absolute time already in the past (800 <= 1_000) and interval 100:
    // expires immediately at 800, 900, 1_000 => 3 expirations; next expiry 1_100 (100 remaining).
    let rearm = tbl.timerfd_settime(fd, TFD_TIMER_ABSTIME, Itimerspec::from_nanos(100, 800));
    assert_eq!(rearm, Ok(Itimerspec::disarmed()));
    assert_eq!(tbl.read(fd), Ok(3));
    assert_eq!(
        tbl.timerfd_gettime(fd),
        Ok(Itimerspec::from_nanos(100, 100))
    );
}

#[test]
fn nonblock_reads_validation_and_capacity_limits() {
    let mut tbl: TimerfdTable<2> = TimerfdTable::new();
    let fd1 = tbl.timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK).ok();
    let fd2 = tbl.timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK).ok();
    assert!(fd1.is_some());
    assert!(fd2.is_some());
    let (Some(fd1), Some(fd2)) = (fd1, fd2) else {
        return;
    };

    // Fixed capacity enforced.
    assert_eq!(tbl.timerfd_create(CLOCK_MONOTONIC, 0), Err(Errno::Enomem));
    // Invalid clock and flags rejected.
    assert_eq!(tbl.timerfd_create(99, 0), Err(Errno::Einval));
    assert_eq!(
        tbl.timerfd_create(CLOCK_MONOTONIC, 0x10),
        Err(Errno::Einval)
    );
    // Nonblock read on unarmed timer returns EAGAIN.
    assert_eq!(tbl.read(fd1), Err(Errno::Eagain));

    // Invalid timespec (tv_nsec >= NSEC_PER_SEC) rejected.
    let bad_spec = Itimerspec {
        it_interval: Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        it_value: Timespec {
            tv_sec: 0,
            tv_nsec: NSEC_PER_SEC,
        },
    };
    assert_eq!(tbl.timerfd_settime(fd1, 0, bad_spec), Err(Errno::Einval));

    // Unknown settime flag rejected.
    assert_eq!(
        tbl.timerfd_settime(fd1, 0x4, Itimerspec::from_nanos(0, 10)),
        Err(Errno::Einval)
    );

    // Relative overflow rejected cleanly.
    assert_eq!(
        tbl.advance_clock(ClockId::Monotonic, u64::MAX.saturating_sub(5)),
        0
    );
    assert_eq!(
        tbl.timerfd_settime(fd1, 0, Itimerspec::from_nanos(0, 10)),
        Err(Errno::Eoverflow)
    );

    // Closing invalidates handle with EBADF and frees a slot.
    assert_eq!(tbl.close(fd2), Ok(()));
    assert_eq!(tbl.read(fd2), Err(Errno::Ebadf));
    assert_eq!(tbl.timerfd_gettime(fd2), Err(Errno::Ebadf));
    assert_eq!(tbl.close(fd2), Err(Errno::Ebadf));
    assert!(tbl.timerfd_create(CLOCK_REALTIME, 0).is_ok());
}

#[test]
fn deterministic_hash_state_tracks_identical_runs() {
    fn run_trace() -> u64 {
        let mut tbl: TimerfdTable<4> = TimerfdTable::new();
        let Ok(t1) = tbl.timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK) else {
            return 0;
        };
        let Ok(t2) = tbl.timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK) else {
            return 0;
        };
        let _ = tbl.timerfd_settime(t1, 0, Itimerspec::from_nanos(25, 100));
        let _ = tbl.timerfd_settime(t2, TFD_TIMER_ABSTIME, Itimerspec::from_nanos(0, 150));
        let _ = tbl.tick(180);
        tbl.hash_state()
    }

    let h1 = run_trace();
    let h2 = run_trace();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
}

#[test]
fn epoll_readiness_transitions_on_expiry_and_read() {
    use ferrux_eventfd::timerfd::EPOLLIN;

    let mut tbl: TimerfdTable<8> = TimerfdTable::new();
    let Ok(fd1) = tbl.timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK) else {
        return;
    };
    let Ok(fd2) = tbl.timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK) else {
        return;
    };

    assert_eq!(tbl.is_readable(fd1), Ok(false));
    assert_eq!(tbl.poll_readiness(fd1), Ok(0));

    let _ = tbl.timerfd_settime(fd1, 0, Itimerspec::from_nanos(0, 100));
    let _ = tbl.timerfd_settime(fd2, 0, Itimerspec::from_nanos(0, 200));

    assert_eq!(tbl.advance_clock(ClockId::Monotonic, 100), 1);
    assert_eq!(tbl.is_readable(fd1), Ok(true));
    assert_eq!(tbl.poll_readiness(fd1), Ok(EPOLLIN));
    assert_eq!(tbl.poll_readiness(fd2), Ok(0));

    let mut ready: [Option<(_, u32)>; 4] = [None; 4];
    assert_eq!(tbl.poll_ready_fds(&mut ready), 1);
    assert_eq!(ready.first().and_then(|x| *x), Some((fd1, EPOLLIN)));

    // Reading clears EPOLLIN readiness cleanly.
    assert_eq!(tbl.read(fd1), Ok(1));
    assert_eq!(tbl.poll_readiness(fd1), Ok(0));
    assert_eq!(tbl.poll_ready_fds(&mut ready), 0);

    // Closed fd returns EBADF for readiness queries.
    assert_eq!(tbl.close(fd1), Ok(()));
    assert_eq!(tbl.poll_readiness(fd1), Err(Errno::Ebadf));
}

#[test]
fn periodic_rollover_near_u64_max_disarms_without_refire() {
    let mut tbl: TimerfdTable<4> = TimerfdTable::with_clocks(u64::MAX - 10, 0);
    let Ok(fd) = tbl.timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK) else {
        return;
    };

    // Absolute deadline at u64::MAX - 5 with interval 100 ns.
    let res = tbl.timerfd_settime(
        fd,
        TFD_TIMER_ABSTIME,
        Itimerspec::from_nanos(100, u64::MAX - 5),
    );
    assert_eq!(res, Ok(Itimerspec::disarmed()));

    // Jump to u64::MAX: fires once, next phase-aligned expiry overflows u64::MAX, so disarm.
    assert_eq!(tbl.advance_clock(ClockId::Monotonic, 10), 1);
    assert_eq!(tbl.read(fd), Ok(1));
    assert_eq!(tbl.timerfd_gettime(fd), Ok(Itimerspec::disarmed()));

    // Subsequent tick must NOT re-fire at u64::MAX.
    assert_eq!(tbl.advance_clock(ClockId::Monotonic, 0), 0);
    assert_eq!(tbl.read(fd), Err(Errno::Eagain));
}

#[test]
fn clock_drift_bounds_and_realtime_backward_step() {
    let mut tbl: TimerfdTable<4> = TimerfdTable::with_clocks(1_000, 2_000);
    assert_eq!(tbl.clock_offset_ns(), 1_000);

    // Monotonic rejects backward step and excessive drift.
    assert_eq!(
        tbl.set_clock_checked(ClockId::Monotonic, 999),
        Err(Errno::Einval)
    );
    assert_eq!(
        tbl.check_clock_drift(ClockId::Monotonic, 1_600, 500),
        Err(Errno::Erange)
    );
    assert_eq!(
        tbl.check_clock_drift(ClockId::Monotonic, 1_250, 500),
        Ok(250)
    );

    // Arm a CLOCK_REALTIME timer at 2_500 ns (500 ns remaining).
    let Ok(fd) = tbl.timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK) else {
        return;
    };
    let _ = tbl.timerfd_settime(fd, TFD_TIMER_ABSTIME, Itimerspec::from_nanos(0, 2_500));

    // Step CLOCK_REALTIME backward to 500 ns: does not expire, remaining increases to 2_000 ns.
    assert_eq!(
        tbl.set_clock_checked(ClockId::Realtime, 500),
        Ok((-1_500, 0))
    );
    assert_eq!(tbl.clock_offset_ns(), -500);
    assert_eq!(
        tbl.timerfd_gettime(fd),
        Ok(Itimerspec::from_nanos(0, 2_000))
    );
    assert_eq!(tbl.poll_readiness(fd), Ok(0));

    // Step CLOCK_REALTIME forward past expiry: fires once and becomes readable.
    assert_eq!(
        tbl.set_clock_checked(ClockId::Realtime, 2_500),
        Ok((2_000, 1))
    );
    assert_eq!(tbl.is_readable(fd), Ok(true));
}
