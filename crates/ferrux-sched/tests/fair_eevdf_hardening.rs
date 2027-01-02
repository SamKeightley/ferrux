#![forbid(unsafe_code)]

use ferrux_mm::{AddressSpace, MemoryManager};
use ferrux_sched::{
    DEFAULT_BASE_SLICE_NS, FairPolicy, FairSchedulerOps, NICE_0_LOAD, NICE_LEVELS, NICE_MAX,
    NICE_MIN, PreemptReason, RunqueueView, SCHED_PRIO_TO_WEIGHT, SCHED_PRIO_TO_WMULT, Scheduler,
    TaskLifecycleObserver, WakeupPreemptReason, calc_delta_fair, calc_weighted_avg_vruntime,
    clamp_nice, eevdf_deadline, is_eligible, nice_to_weight, nice_to_wmult, validate_nice,
};
use ferrux_types::{DeterministicHasher, Errno, GenId, Gid, Pid, Uid};
use ferrux_vfs::{FdTable, VfsState};

fn make_handles() -> Result<(GenId<AddressSpace>, GenId<FdTable>), Errno> {
    let mut mm = MemoryManager::new();
    let mut vfs = VfsState::new();
    let space = mm.create_space(Pid(0))?;
    let fd_table = vfs.create_fd_table()?;
    Ok((space, fd_table))
}

#[derive(Default)]
struct RecordingObserver {
    enqueued: Vec<(Pid, u64)>,
    switches: Vec<(Option<Pid>, Option<Pid>, PreemptReason)>,
    preempts: Vec<(Pid, Pid, WakeupPreemptReason)>,
}

impl TaskLifecycleObserver for RecordingObserver {
    fn on_enqueue(&mut self, pid: Pid, vruntime_ns: u64) {
        self.enqueued.push((pid, vruntime_ns));
    }

    fn on_switch(&mut self, prev: Option<Pid>, next: Option<Pid>, reason: PreemptReason) {
        self.switches.push((prev, next, reason));
    }

    fn on_wakeup_preempt(
        &mut self,
        woken: Pid,
        preempted: Pid,
        reason: WakeupPreemptReason,
    ) {
        self.preempts.push((woken, preempted, reason));
    }
}

#[test]
fn nice_weight_and_wmult_tables_are_strictly_monotonic() {
    assert_eq!(SCHED_PRIO_TO_WEIGHT.len(), NICE_LEVELS);
    assert_eq!(SCHED_PRIO_TO_WMULT.len(), NICE_LEVELS);
    assert_eq!(nice_to_weight(0), NICE_0_LOAD);
    assert_eq!(nice_to_wmult(0), 4_194_304);
    assert_eq!(nice_to_weight(NICE_MIN), 88_761);
    assert_eq!(nice_to_weight(NICE_MAX), 15);

    for nice in NICE_MIN..NICE_MAX {
        assert!(nice_to_weight(nice) > nice_to_weight(nice + 1));
        assert!(nice_to_wmult(nice) < nice_to_wmult(nice + 1));
    }

    // Out-of-range values clamp safely for weight/wmult and fail validate_nice.
    assert_eq!(clamp_nice(-100), NICE_MIN);
    assert_eq!(clamp_nice(100), NICE_MAX);
    assert_eq!(nice_to_weight(-100), nice_to_weight(NICE_MIN));
    assert_eq!(nice_to_weight(100), nice_to_weight(NICE_MAX));
    assert_eq!(validate_nice(-21), Err(Errno::Einval));
    assert_eq!(validate_nice(20), Err(Errno::Einval));
    assert_eq!(validate_nice(0), Ok(0));
}

#[test]
fn calc_delta_fair_scaling_and_saturation_edge_cases() {
    assert_eq!(calc_delta_fair(0, -20), 0);
    assert_eq!(calc_delta_fair(0, 19), 0);
    assert_eq!(calc_delta_fair(1_000_000, 0), 1_000_000);

    // Higher priority (nice -5, weight 3121) accrues ~1/3 the vruntime of nice 0.
    let d_high = calc_delta_fair(1_000_000, -5);
    let d_norm = calc_delta_fair(1_000_000, 0);
    let d_low = calc_delta_fair(1_000_000, 5);
    assert!(d_high < d_norm);
    assert!(d_norm < d_low);
    assert_eq!(d_high, 1_000_000u64 * NICE_0_LOAD / 3_121);
    assert_eq!(d_low, 1_000_000u64 * NICE_0_LOAD / 335);

    // Saturates cleanly to u64::MAX without overflow for low priority tasks.
    assert_eq!(calc_delta_fair(u64::MAX, 19), u64::MAX);
    // High priority task at u64::MAX produces a finite scaled value.
    let scaled_max_high = calc_delta_fair(u64::MAX, -20);
    assert!(scaled_max_high < u64::MAX);

    // Deadline calculation saturates cleanly.
    assert_eq!(eevdf_deadline(u64::MAX - 10, 1_000, 0), u64::MAX);
}

#[test]
fn weighted_avg_vruntime_and_eligibility_edge_cases() {
    assert_eq!(calc_weighted_avg_vruntime(&[]), 0);
    assert_eq!(calc_weighted_avg_vruntime(&[(100, 0), (200, 0)]), 0);

    // Single task is always eligible against itself.
    let avg_single = calc_weighted_avg_vruntime(&[(500, NICE_0_LOAD)]);
    assert_eq!(avg_single, 500);
    assert!(is_eligible(500, avg_single));

    // Heavily weighted task pulls the weighted average toward its vruntime.
    let avg = calc_weighted_avg_vruntime(&[(100, 3_121), (1_000, 335)]);
    assert!(avg < 200);
    assert!(is_eligible(100, avg));
    assert!(!is_eligible(1_000, avg));
}

#[test]
fn weighted_fairness_gives_nice_minus_5_more_cpu_than_nice_0() -> Result<(), Errno> {
    let (space, fd_table) = make_handles()?;
    let mut sched = Scheduler::new();
    let (p_high, _) = sched.spawn_task_with_nice(Uid(1000), Gid(1000), -5, space, fd_table)?;
    let (p_norm, _) = sched.spawn_task_with_nice(Uid(1000), Gid(1000), 0, space, fd_table)?;
    sched.verify_invariants()?;

    assert_eq!(
        sched.total_runnable_weight(),
        nice_to_weight(-5) + nice_to_weight(0)
    );

    let mut high_runs: usize = 0;
    let mut norm_runs: usize = 0;
    for _ in 0..80 {
        let curr = sched.current_task().ok_or(Errno::Esrch)?.pid;
        if curr == p_high {
            high_runs = high_runs.saturating_add(1);
        } else if curr == p_norm {
            norm_runs = norm_runs.saturating_add(1);
        }
        let _ = sched.account_weighted_and_reschedule(10_000);
        sched.verify_invariants()?;
    }

    // Weight ratio is 3121 / 1024 ~= 3.05, so p_high should receive ~3x as many slices.
    assert!(high_runs > norm_runs * 2);
    assert!(norm_runs > 0);
    Ok(())
}

#[test]
fn set_nice_updates_runnable_weight_and_rejects_invalid() -> Result<(), Errno> {
    let (space, fd_table) = make_handles()?;
    let mut sched = Scheduler::new();
    let (p1, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
    assert_eq!(sched.task_nice(p1)?, 0);
    assert_eq!(sched.task_weight(p1)?, NICE_0_LOAD);
    assert_eq!(sched.total_runnable_weight(), NICE_0_LOAD);

    assert_eq!(sched.set_nice(p1, -21), Err(Errno::Einval));
    assert_eq!(sched.set_nice(p1, 20), Err(Errno::Einval));
    assert_eq!(sched.set_nice(Pid(999), 0), Err(Errno::Esrch));

    sched.set_nice(p1, -10)?;
    assert_eq!(sched.task_nice(p1)?, -10);
    assert_eq!(sched.task_weight(p1)?, nice_to_weight(-10));
    assert_eq!(sched.total_runnable_weight(), nice_to_weight(-10));
    sched.verify_invariants()?;

    // Sleeping removes task weight from total_runnable_weight.
    let _ = sched.sleep_until(p1, 100)?;
    assert_eq!(sched.total_runnable_weight(), 0);
    sched.verify_invariants()?;

    // Changing nice while sleeping does not inflate total_runnable_weight.
    sched.set_nice(p1, 5)?;
    assert_eq!(sched.total_runnable_weight(), 0);
    sched.verify_invariants()?;

    // Waking restores the new weight.
    assert_eq!(sched.wake_due_tasks(100), 1);
    assert_eq!(sched.total_runnable_weight(), nice_to_weight(5));
    sched.verify_invariants()?;

    // Exited tasks cannot change nice.
    let _ = sched.sys_exit(0)?;
    assert_eq!(sched.total_runnable_weight(), 0);
    assert_eq!(sched.set_nice(p1, 0), Err(Errno::Einval));
    Ok(())
}

#[test]
fn eevdf_pick_next_prefers_eligible_earlier_deadline() -> Result<(), Errno> {
    let (space, fd_table) = make_handles()?;
    let mut sched = Scheduler::new();
    let (p_norm, _) = sched.spawn_task_with_nice(Uid(1000), Gid(1000), 0, space, fd_table)?;
    let (p_high, _) = sched.spawn_task_with_nice(Uid(1000), Gid(1000), -10, space, fd_table)?;
    assert_eq!(p_norm, Pid(1));
    assert_eq!(p_high, Pid(2));

    // Both tasks are at vruntime 0, so both are eligible; p_high has a much shorter
    // virtual deadline because calc_delta_fair(3ms, -10) << calc_delta_fair(3ms, 0).
    let d_norm = eevdf_deadline(0, DEFAULT_BASE_SLICE_NS, 0);
    let d_high = eevdf_deadline(0, DEFAULT_BASE_SLICE_NS, -10);
    assert!(d_high < d_norm);
    assert_eq!(sched.pick_next_eevdf(), Some(p_high));
    assert_eq!(sched.schedule_eevdf(), Some(p_high));
    assert_eq!(sched.current_task().map(|t| t.pid), Some(p_high));
    sched.verify_eevdf_invariants()?;
    Ok(())
}

#[test]
fn wakeup_preemption_respects_granularity_and_fires_observer() -> Result<(), Errno> {
    let (space, fd_table) = make_handles()?;
    let policy = FairPolicy {
        base_slice_ns: 3_000_000,
        wakeup_granularity_ns: 1_000_000,
        eevdf_enabled: false,
    };
    let mut sched = Scheduler::with_policy(policy);
    let (p1, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
    let (p2, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
    let (p3, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;

    // Invalid policy (zero base slice) is rejected.
    assert_eq!(
        sched.set_policy(FairPolicy {
            base_slice_ns: 0,
            ..policy
        }),
        Err(Errno::Einval)
    );

    // Waking a non-sleeping task returns Einval; unknown PID returns Esrch.
    assert_eq!(sched.wake_task_with_preempt(p1, 0), Err(Errno::Einval));
    assert_eq!(sched.wake_task_with_preempt(Pid(999), 0), Err(Errno::Esrch));

    // Put p3 to sleep while p1 runs only 500us (below 1ms wakeup granularity).
    let _ = sched.sleep_until(p3, 1_000)?;
    let _ = sched.account_and_reschedule(500_000);
    // p2 is now current at vruntime 0, p1 is runnable at vruntime 500_000.
    assert_eq!(sched.current_task().map(|t| t.pid), Some(p2));

    let mut obs = RecordingObserver::default();
    // Waking p3 clamps p3 to min_vruntime (0). Tied with p2 (0), p3 has higher PID so no preempt.
    let res_no_preempt = sched.wake_task_with_preempt_observed(p3, &mut obs)?;
    assert_eq!(res_no_preempt, None);
    assert_eq!(obs.enqueued.len(), 1);
    assert!(obs.preempts.is_empty());

    // Now sleep p1 (whose vruntime is 500_000) and wake p2/p3? Better: advance p2 and p3 far ahead,
    // keep p2 runnable at 10_000_000 so current has high vruntime, sleep p1, then wake p1 via idle.
    let _ = sched.sleep_until(p1, 100)?;
    let _ = sched.sleep_until(p2, 100)?;
    let _ = sched.sleep_until(p3, 100)?;
    assert_eq!(sched.current_pid(), None);

    let res_idle = sched.wake_task_with_preempt_observed(p2, &mut obs)?;
    assert_eq!(res_idle, Some((p2, WakeupPreemptReason::IdleCpu)));
    assert_eq!(sched.current_pid(), Some(p2));
    assert_eq!(
        obs.switches.last().copied(),
        Some((None, Some(p2), PreemptReason::Initial))
    );
    sched.verify_eevdf_invariants()?;
    Ok(())
}

#[test]
fn trait_surface_and_hash_determinism() -> Result<(), Errno> {
    let run_once = || -> Result<u64, Errno> {
        let (space, fd_table) = make_handles()?;
        let mut sched = Scheduler::new();
        let (p1, _) = sched.spawn_task_with_nice(Uid(1000), Gid(1000), -5, space, fd_table)?;
        let (p2, _) = sched.spawn_task_with_nice(Uid(1000), Gid(1000), 5, space, fd_table)?;

        let ops: &mut dyn FairSchedulerOps = &mut sched;
        assert_eq!(ops.task_count(), 2);
        assert_eq!(ops.runnable_count(), 2);
        assert_eq!(ops.sleeping_count(), 0);
        assert_eq!(ops.task_nice(p1)?, -5);
        assert_eq!(ops.task_nice(p2)?, 5);
        assert_eq!(ops.task_weight(p1)?, nice_to_weight(-5));
        assert_eq!(ops.total_runnable_weight(), nice_to_weight(-5) + nice_to_weight(5));
        let _ = ops.schedule_eevdf();
        ops.verify_runqueue_invariants()?;
        let _ = ops.account_weighted_and_reschedule(50_000);
        ops.set_task_nice(p2, 0)?;
        ops.verify_runqueue_invariants()?;

        let mut h = DeterministicHasher::new();
        sched.hash_state(&mut h);
        Ok(h.finish())
    };

    assert_eq!(run_once()?, run_once()?);
    Ok(())
}
