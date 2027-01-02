// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-timer`.

#![forbid(unsafe_code)]

use ferrux_timer::{
    ClockId, FiredTimer, ItimerWhich, MAX_TIMERS, NUM_CLOCKS, SIGALRM_NUM, SIGPROF_NUM,
    SIGVTALRM_NUM, TimerWheel,
};
use ferrux_types::{Errno, LogicalTick, Pid};

#[test]
fn clock_id_and_itimer_raw_conversions_and_boundaries() {
    assert_eq!(ClockId::ALL.len(), NUM_CLOCKS);
    for clock in ClockId::ALL {
        assert_eq!(ClockId::from_raw(clock.to_raw()), Ok(clock));
        assert_eq!(clock.is_monotonic(), clock != ClockId::Realtime);
    }

    for invalid in [5u32, 6, 8, 99, u32::MAX] {
        assert_eq!(ClockId::from_raw(invalid), Err(Errno::Einval));
    }

    assert_eq!(ItimerWhich::from_raw(0), Ok(ItimerWhich::Real));
    assert_eq!(ItimerWhich::from_raw(1), Ok(ItimerWhich::Virtual));
    assert_eq!(ItimerWhich::from_raw(2), Ok(ItimerWhich::Prof));
    for invalid in [3u32, 10, u32::MAX] {
        assert_eq!(ItimerWhich::from_raw(invalid), Err(Errno::Einval));
    }

    assert_eq!(ItimerWhich::Real.clock(), ClockId::Realtime);
    assert_eq!(ItimerWhich::Real.signal_num(), SIGALRM_NUM);
    assert_eq!(ItimerWhich::Virtual.clock(), ClockId::ProcessCputimeId);
    assert_eq!(ItimerWhich::Virtual.signal_num(), SIGVTALRM_NUM);
    assert_eq!(ItimerWhich::Prof.clock(), ClockId::ProcessCputimeId);
    assert_eq!(ItimerWhich::Prof.signal_num(), SIGPROF_NUM);
}

#[test]
fn clock_domains_track_ticks_and_deadlines_independently() -> Result<(), Errno> {
    let mut wheel = TimerWheel::new();
    assert_eq!(wheel.capacity(), MAX_TIMERS);
    assert!(wheel.is_empty());

    for (idx, clock) in ClockId::ALL.into_iter().enumerate() {
        let base = u64::try_from(idx)
            .unwrap_or(0)
            .saturating_add(1)
            .saturating_mul(100);
        let _ = wheel.arm(clock, Pid(1), LogicalTick(base), 0, SIGALRM_NUM, base)?;
        assert_eq!(wheel.next_deadline(clock), Some(LogicalTick(base)));
        assert_eq!(wheel.clock_tick(clock), LogicalTick(0));
    }
    assert_eq!(wheel.len(), NUM_CLOCKS);

    let mut out: [Option<FiredTimer>; 4] = [None; 4];
    let fired = wheel.fire_due(ClockId::Boottime, LogicalTick(600), &mut out)?;
    assert_eq!(fired, 1);
    assert_eq!(
        out.first()
            .and_then(Option::as_ref)
            .map(|f| (f.clock, f.tag)),
        Some((ClockId::Boottime, 600))
    );
    assert_eq!(wheel.clock_tick(ClockId::Boottime), LogicalTick(600));
    assert_eq!(wheel.next_deadline(ClockId::Boottime), None);

    // Other clocks must remain untouched.
    for (idx, clock) in ClockId::ALL.into_iter().enumerate() {
        if clock == ClockId::Boottime {
            continue;
        }
        let base = u64::try_from(idx)
            .unwrap_or(0)
            .saturating_add(1)
            .saturating_mul(100);
        assert_eq!(wheel.clock_tick(clock), LogicalTick(0));
        assert_eq!(wheel.next_deadline(clock), Some(LogicalTick(base)));
    }
    assert_eq!(wheel.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn monotonic_clocks_reject_backward_ticks_realtime_allows() -> Result<(), Errno> {
    let mut wheel = TimerWheel::new();
    let mut out: [Option<FiredTimer>; 4] = [None; 4];

    for clock in ClockId::ALL {
        let _ = wheel.arm(
            clock,
            Pid(2),
            LogicalTick(1000),
            0,
            0,
            u64::from(clock.to_raw()),
        )?;
        assert_eq!(wheel.fire_due(clock, LogicalTick(500), &mut out), Ok(0));
        assert_eq!(wheel.clock_tick(clock), LogicalTick(500));

        // Equal tick is permitted for all clocks.
        assert_eq!(wheel.fire_due(clock, LogicalTick(500), &mut out), Ok(0));

        if clock.is_monotonic() {
            assert_eq!(
                wheel.fire_due(clock, LogicalTick(499), &mut out),
                Err(Errno::Einval)
            );
            assert_eq!(wheel.clock_tick(clock), LogicalTick(500));
        } else {
            assert_eq!(wheel.fire_due(clock, LogicalTick(100), &mut out), Ok(0));
            assert_eq!(wheel.clock_tick(clock), LogicalTick(100));
        }
    }

    assert_eq!(wheel.len(), NUM_CLOCKS);
    assert_eq!(wheel.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn fire_due_partial_output_drains_in_canonical_order() -> Result<(), Errno> {
    let mut wheel = TimerWheel::new();
    // Arm out of deadline order with ties at deadline 20.
    let _ = wheel.arm(ClockId::Monotonic, Pid(1), LogicalTick(30), 0, 14, 10)?;
    let _ = wheel.arm(ClockId::Monotonic, Pid(1), LogicalTick(20), 0, 14, 20)?;
    let _ = wheel.arm(ClockId::Monotonic, Pid(1), LogicalTick(10), 0, 14, 30)?;
    let _ = wheel.arm(ClockId::Monotonic, Pid(1), LogicalTick(20), 0, 14, 40)?;
    let _ = wheel.arm(ClockId::Monotonic, Pid(1), LogicalTick(20), 0, 14, 50)?;
    let _ = wheel.arm(ClockId::Monotonic, Pid(1), LogicalTick(90), 0, 14, 60)?;

    // Zero-capacity output buffer advances the clock without firing timers.
    let mut empty: [Option<FiredTimer>; 0] = [];
    assert_eq!(
        wheel.fire_due(ClockId::Monotonic, LogicalTick(50), &mut empty),
        Ok(0)
    );
    assert_eq!(wheel.clock_tick(ClockId::Monotonic), LogicalTick(50));
    assert_eq!(wheel.len(), 6);

    let mut batch: [Option<FiredTimer>; 2] = [None; 2];
    assert_eq!(
        wheel.fire_due(ClockId::Monotonic, LogicalTick(50), &mut batch),
        Ok(2)
    );
    assert_eq!(
        batch.first().and_then(Option::as_ref).map(|f| f.tag),
        Some(30)
    );
    assert_eq!(
        batch.get(1).and_then(Option::as_ref).map(|f| f.tag),
        Some(20)
    );

    batch = [None; 2];
    assert_eq!(
        wheel.fire_due(ClockId::Monotonic, LogicalTick(50), &mut batch),
        Ok(2)
    );
    assert_eq!(
        batch.first().and_then(Option::as_ref).map(|f| f.tag),
        Some(40)
    );
    assert_eq!(
        batch.get(1).and_then(Option::as_ref).map(|f| f.tag),
        Some(50)
    );

    batch = [None; 2];
    assert_eq!(
        wheel.fire_due(ClockId::Monotonic, LogicalTick(50), &mut batch),
        Ok(1)
    );
    assert_eq!(
        batch.first().and_then(Option::as_ref).map(|f| f.tag),
        Some(10)
    );
    assert!(batch.get(1).and_then(Option::as_ref).is_none());

    assert_eq!(wheel.len(), 1);
    assert_eq!(
        wheel.next_deadline(ClockId::Monotonic),
        Some(LogicalTick(90))
    );
    assert_eq!(wheel.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn arm_after_zero_delay_and_overflow_bounds() -> Result<(), Errno> {
    let mut wheel = TimerWheel::new();
    let h_zero = wheel.arm_after(
        ClockId::Monotonic,
        Pid(5),
        LogicalTick(40),
        0,
        0,
        SIGALRM_NUM,
    )?;
    assert_eq!(
        wheel.next_deadline(ClockId::Monotonic),
        Some(LogicalTick(40))
    );

    let hash_before = wheel.hash_state();
    assert_eq!(
        wheel.arm_after(
            ClockId::Monotonic,
            Pid(5),
            LogicalTick(1),
            u64::MAX,
            0,
            SIGALRM_NUM
        ),
        Err(Errno::Eoverflow)
    );
    assert_eq!(wheel.hash_state(), hash_before);
    assert_eq!(wheel.len(), 1);

    let h_max = wheel.arm_after(
        ClockId::Monotonic,
        Pid(5),
        LogicalTick(u64::MAX),
        0,
        0,
        SIGALRM_NUM,
    )?;
    assert_eq!(
        wheel.get(h_max).map(|e| e.deadline),
        Some(LogicalTick(u64::MAX))
    );

    let mut out: [Option<FiredTimer>; 2] = [None; 2];
    assert_eq!(
        wheel.fire_due(ClockId::Monotonic, LogicalTick(40), &mut out),
        Ok(1)
    );
    assert_eq!(
        out.first().and_then(Option::as_ref).map(|f| f.id),
        Some(h_zero)
    );
    assert_eq!(wheel.get(h_zero), None);
    assert_eq!(wheel.cancel(h_zero), Err(Errno::Enoent));
    assert_eq!(wheel.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn periodic_reload_catchup_overflow_and_rearm() -> Result<(), Errno> {
    let mut wheel = TimerWheel::new();
    let id = wheel.arm(
        ClockId::MonotonicRaw,
        Pid(9),
        LogicalTick(100),
        25,
        SIGALRM_NUM,
        77,
    )?;

    let mut out: [Option<FiredTimer>; 4] = [None; 4];
    // Exact hit reloads to deadline + interval (125).
    assert_eq!(
        wheel.fire_due(ClockId::MonotonicRaw, LogicalTick(100), &mut out),
        Ok(1)
    );
    assert_eq!(
        out.first()
            .and_then(Option::as_ref)
            .map(|f| (f.id, f.tag, f.reloaded, f.next_deadline)),
        Some((id, 77, true, Some(LogicalTick(125))))
    );

    // Jump past several intervals; hrtimer_forward preserves phase (125, 150, 175, 200 -> next 225).
    assert_eq!(
        wheel.fire_due(ClockId::MonotonicRaw, LogicalTick(210), &mut out),
        Ok(1)
    );
    assert_eq!(
        out.first()
            .and_then(Option::as_ref)
            .map(|f| (f.overruns, f.reloaded, f.next_deadline)),
        Some((4, true, Some(LogicalTick(225))))
    );

    // Cancel and re-arm reuses slot with new generation; old handle stays stale.
    let _ = wheel.cancel(id)?;
    let rearmed = wheel.arm(
        ClockId::MonotonicRaw,
        Pid(9),
        LogicalTick(300),
        50,
        SIGALRM_NUM,
        88,
    )?;
    assert_eq!(id.index(), rearmed.index());
    assert_ne!(id.generation(), rearmed.generation());
    assert_eq!(wheel.get(id), None);
    assert_eq!(wheel.get(rearmed).map(|e| e.tag), Some(88));

    // Overflowing periodic reload retires the timer cleanly.
    let near_max = u64::MAX.saturating_sub(10);
    let ov_id = wheel.arm(
        ClockId::MonotonicRaw,
        Pid(9),
        LogicalTick(near_max),
        100,
        SIGALRM_NUM,
        99,
    )?;
    assert_eq!(
        wheel.fire_due(ClockId::MonotonicRaw, LogicalTick(u64::MAX), &mut out),
        Ok(2)
    );
    let ov_fired = out.get(1).and_then(Option::as_ref);
    assert_eq!(
        ov_fired.map(|f| (f.id, f.reloaded, f.next_deadline)),
        Some((ov_id, false, None))
    );
    assert_eq!(wheel.get(ov_id), None);
    assert_eq!(wheel.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn itimer_coexistence_overflow_and_full_wheel_replace() -> Result<(), Errno> {
    let mut wheel = TimerWheel::new();
    let owner = Pid(42);

    let (real_id, prev) = wheel.set_itimer(owner, ItimerWhich::Real, LogicalTick(10), 100, 50)?;
    assert!(real_id.is_some());
    assert!(prev.is_none());

    let (virt_id, prev) = wheel.set_itimer(owner, ItimerWhich::Virtual, LogicalTick(10), 200, 0)?;
    assert!(virt_id.is_some());
    assert!(prev.is_none());

    let (prof_id, prev) = wheel.set_itimer(owner, ItimerWhich::Prof, LogicalTick(10), 300, 25)?;
    assert!(prof_id.is_some());
    assert!(prev.is_none());
    assert_eq!(wheel.len(), 3);

    // Overflowing set_itimer must not cancel the existing entry.
    assert_eq!(
        wheel.set_itimer(owner, ItimerWhich::Real, LogicalTick(10), u64::MAX, 0),
        Err(Errno::Eoverflow)
    );
    assert_eq!(wheel.len(), 3);
    assert_eq!(
        wheel.next_deadline(ClockId::Realtime),
        Some(LogicalTick(110))
    );

    // Fill remaining capacity to MAX_TIMERS.
    let remaining = MAX_TIMERS.saturating_sub(wheel.len());
    for i in 0..remaining {
        let tag = u64::try_from(i).unwrap_or(0);
        let _ = wheel.arm(
            ClockId::ThreadCputimeId,
            Pid(99),
            LogicalTick(500),
            0,
            0,
            tag,
        )?;
    }
    assert_eq!(wheel.len(), MAX_TIMERS);

    // Inserting a brand-new itimer when full fails with ENOMEM.
    assert_eq!(
        wheel.set_itimer(Pid(7), ItimerWhich::Real, LogicalTick(0), 50, 0),
        Err(Errno::Enomem)
    );
    assert_eq!(wheel.len(), MAX_TIMERS);

    // Replacing an existing itimer when full succeeds in place.
    let (new_real, old_real) =
        wheel.set_itimer(owner, ItimerWhich::Real, LogicalTick(20), 500, 100)?;
    assert!(new_real.is_some());
    assert_eq!(old_real.map(|e| e.deadline), Some(LogicalTick(110)));
    assert_eq!(wheel.len(), MAX_TIMERS);
    assert_eq!(
        wheel.next_deadline(ClockId::Realtime),
        Some(LogicalTick(520))
    );

    // Disarming removes only the targeted itimer.
    let (disarmed, removed) = wheel.set_itimer(owner, ItimerWhich::Real, LogicalTick(20), 0, 0)?;
    assert!(disarmed.is_none());
    assert_eq!(removed.map(|e| e.signal_num), Some(SIGALRM_NUM));
    assert_eq!(wheel.len(), MAX_TIMERS.saturating_sub(1));
    assert_eq!(wheel.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn cancel_for_pid_isolation_and_deterministic_hash_replay() -> Result<(), Errno> {
    let run = |extra_tag: u64| -> Result<u64, Errno> {
        let mut wheel = TimerWheel::new();
        let _ = wheel.arm(
            ClockId::Monotonic,
            Pid(1),
            LogicalTick(100),
            20,
            SIGALRM_NUM,
            1,
        )?;
        let _ = wheel.arm(
            ClockId::Boottime,
            Pid(1),
            LogicalTick(120),
            0,
            SIGALRM_NUM,
            2,
        )?;
        let _ = wheel.arm(
            ClockId::Realtime,
            Pid(2),
            LogicalTick(150),
            0,
            SIGALRM_NUM,
            extra_tag,
        )?;
        let _ = wheel.set_itimer(Pid(3), ItimerWhich::Prof, LogicalTick(0), 200, 50)?;

        assert_eq!(wheel.cancel_for_pid(Pid(999)), 0);
        assert_eq!(wheel.cancel_for_pid(Pid(1)), 2);
        assert_eq!(wheel.len(), 2);

        let pre_fire_hash = wheel.hash_state();
        let mut out: [Option<FiredTimer>; 4] = [None; 4];
        assert_eq!(
            wheel.fire_due(ClockId::Realtime, LogicalTick(150), &mut out),
            Ok(1)
        );
        assert_eq!(wheel.verify_invariants(), Ok(()));
        assert_ne!(wheel.hash_state(), pre_fire_hash);
        Ok(pre_fire_hash)
    };

    assert_eq!(run(10)?, run(10)?);
    assert_ne!(run(10)?, run(11)?);
    Ok(())
}

#[test]
fn hrtimer_forward_preserves_phase_and_overruns() {
    use ferrux_timer::compute_hrtimer_forward;

    // Non-multiple jump preserves phase: 100, 150, 200, 250, 300, 350 -> 6 overruns, next = 400.
    assert_eq!(
        compute_hrtimer_forward(LogicalTick(100), LogicalTick(370), 50),
        (6, Some(LogicalTick(400)))
    );

    // Exact hit on period boundary advances strictly past now.
    assert_eq!(
        compute_hrtimer_forward(LogicalTick(100), LogicalTick(400), 50),
        (7, Some(LogicalTick(450)))
    );

    // Overflowing phase-aligned expiry retires cleanly without wrapping or stalling.
    assert_eq!(
        compute_hrtimer_forward(LogicalTick(u64::MAX - 5), LogicalTick(u64::MAX), 100),
        (1, None)
    );

    let mut wheel = TimerWheel::new();
    let _ = wheel.arm(ClockId::Monotonic, Pid(42), LogicalTick(100), 50, 14, 7);
    let mut out: [Option<FiredTimer>; 4] = [None; 4];
    assert_eq!(
        wheel.fire_due(ClockId::Monotonic, LogicalTick(370), &mut out),
        Ok(1)
    );
    let fired = out.first().and_then(|f| f.as_ref());
    assert_eq!(fired.map(|f| f.overruns), Some(6));
    assert_eq!(fired.map(|f| f.reloaded), Some(true));
    assert_eq!(fired.and_then(|f| f.next_deadline), Some(LogicalTick(400)));
    assert_eq!(wheel.verify_invariants(), Ok(()));
}

#[test]
fn clock_drift_bounds_and_realtime_offset() {
    let mut wheel = TimerWheel::new();
    assert_eq!(
        wheel.advance_clock(ClockId::Monotonic, 1_000),
        Ok(LogicalTick(1_000))
    );
    assert_eq!(wheel.realtime_offset_ns(), -1_000);

    // Realtime jumps ahead of monotonic.
    assert_eq!(
        wheel.set_clock_checked(ClockId::Realtime, LogicalTick(2_500)),
        Ok(2_500)
    );
    assert_eq!(wheel.realtime_offset_ns(), 1_500);

    // Realtime may step backwards; offset tracks negative delta cleanly.
    assert_eq!(
        wheel.set_clock_checked(ClockId::Realtime, LogicalTick(800)),
        Ok(-1_700)
    );
    assert_eq!(wheel.realtime_offset_ns(), -200);

    // Monotonic rejects backward step and excessive drift.
    assert_eq!(
        wheel.check_clock_drift(ClockId::Monotonic, LogicalTick(999), 500),
        Err(Errno::Einval)
    );
    assert_eq!(
        wheel.check_clock_drift(ClockId::Monotonic, LogicalTick(1_600), 500),
        Err(Errno::Erange)
    );
    let report = wheel.check_clock_drift(ClockId::Monotonic, LogicalTick(1_250), 500);
    assert!(report.is_ok());
    if let Ok(r) = report {
        assert_eq!(r.delta_ns, 250);
    }

    // Checked advance rejects u64 overflow.
    assert_eq!(
        wheel.advance_clock(ClockId::Monotonic, u64::MAX),
        Err(Errno::Eoverflow)
    );
    assert_eq!(wheel.verify_invariants(), Ok(()));
}

#[test]
fn peek_next_matches_canonical_fire_order() {
    let mut wheel = TimerWheel::new();
    let id_late = wheel.arm(ClockId::Monotonic, Pid(1), LogicalTick(50), 0, 14, 10);
    let id_first = wheel.arm(ClockId::Monotonic, Pid(2), LogicalTick(20), 0, 14, 20);
    let id_second = wheel.arm(ClockId::Monotonic, Pid(3), LogicalTick(20), 0, 14, 30);
    assert!(id_late.is_ok() && id_first.is_ok() && id_second.is_ok());

    let peeked = wheel.peek_next(ClockId::Monotonic);
    assert_eq!(peeked.map(|(id, _)| id), id_first.ok());
    assert_eq!(peeked.map(|(_, e)| e.tag), Some(20));

    // Peeking does not mutate the wheel.
    assert_eq!(wheel.len(), 3);
    assert_eq!(wheel.verify_invariants(), Ok(()));
}
