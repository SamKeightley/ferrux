#![forbid(unsafe_code)]

use ferrux_mm::{AddressSpace, MemoryManager};
use ferrux_sched::{MAX_TASKS, SYSCALL_FUEL_COST_NS, Scheduler, TaskState, YIELD_PENALTY_NS};
use ferrux_types::{DeterministicHasher, Errno, GenId, Gid, Pid, Uid};
use ferrux_vfs::{FdTable, VfsState};

fn make_handles() -> Result<(GenId<AddressSpace>, GenId<FdTable>), Errno> {
    let mut mm = MemoryManager::new();
    let mut vfs = VfsState::new();
    let space = mm.create_space(Pid(0))?;
    let fd_table = vfs.create_fd_table()?;
    Ok((space, fd_table))
}

fn spawn_n(
    sched: &mut Scheduler,
    count: usize,
    space: GenId<AddressSpace>,
    fd_table: GenId<FdTable>,
) -> Result<Vec<Pid>, Errno> {
    let mut pids = Vec::with_capacity(count);
    for _ in 0..count {
        let (pid, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
        pids.push(pid);
    }
    Ok(pids)
}

fn state_hash(sched: &Scheduler) -> u64 {
    let mut hasher = DeterministicHasher::new();
    sched.hash_state(&mut hasher);
    hasher.finish()
}

fn active_vruntime_spread(sched: &Scheduler, pids: &[Pid]) -> Option<(u64, u64)> {
    let mut min_v: Option<u64> = None;
    let mut max_v: Option<u64> = None;
    for &pid in pids {
        if let Some((_, task)) = sched.lookup_by_pid(pid)
            && matches!(task.state, TaskState::Runnable | TaskState::Running)
        {
            min_v = Some(min_v.map_or(task.vruntime_ns, |m| m.min(task.vruntime_ns)));
            max_v = Some(max_v.map_or(task.vruntime_ns, |m| m.max(task.vruntime_ns)));
        }
    }
    match (min_v, max_v) {
        (Some(lo), Some(hi)) => Some((lo, hi)),
        _ => None,
    }
}

#[test]
fn equal_cost_multi_task_virtual_runtime_fairness() -> Result<(), Errno> {
    let (space, fd_table) = make_handles()?;
    let mut sched = Scheduler::new();
    sched.verify_invariants()?;

    let pids = spawn_n(&mut sched, MAX_TASKS, space, fd_table)?;
    assert_eq!(sched.task_count(), MAX_TASKS);
    assert_eq!(sched.runnable_count(), MAX_TASKS);
    assert_eq!(sched.sleeping_count(), 0);
    sched.verify_invariants()?;

    let mut runs = vec![0usize; MAX_TASKS];
    let rounds: usize = 8;
    let total_steps = MAX_TASKS.saturating_mul(rounds);

    for _ in 0..total_steps {
        let curr_pid = sched.current_task().ok_or(Errno::Esrch)?.pid;
        let idx = pids
            .iter()
            .position(|&p| p == curr_pid)
            .ok_or(Errno::Esrch)?;
        if let Some(slot) = runs.get_mut(idx) {
            *slot = slot.saturating_add(1);
        }
        let _ = sched.account_and_reschedule(SYSCALL_FUEL_COST_NS);
        sched.verify_invariants()?;

        if let Some((lo, hi)) = active_vruntime_spread(&sched, &pids) {
            assert!(hi.saturating_sub(lo) <= SYSCALL_FUEL_COST_NS);
        }
    }

    for &count in &runs {
        assert_eq!(count, rounds);
    }

    let expected_vruntime = SYSCALL_FUEL_COST_NS.saturating_mul(u64::try_from(rounds).unwrap_or(0));
    for &pid in &pids {
        let (_, task) = sched.lookup_by_pid(pid).ok_or(Errno::Esrch)?;
        assert_eq!(task.vruntime_ns, expected_vruntime);
    }
    Ok(())
}

#[test]
fn unequal_cost_fairness_and_late_joiner_starts_at_min_vruntime() -> Result<(), Errno> {
    let (space, fd_table) = make_handles()?;
    let mut sched = Scheduler::new();
    let initial_pids = spawn_n(&mut sched, 4, space, fd_table)?;
    let heavy_pid = *initial_pids.first().ok_or(Errno::Esrch)?;
    let mut run_counts = [0usize; 4];

    let steps: usize = 60;
    for _ in 0..steps {
        let curr_pid = sched.current_task().ok_or(Errno::Esrch)?.pid;
        let idx = initial_pids
            .iter()
            .position(|&p| p == curr_pid)
            .ok_or(Errno::Esrch)?;
        if let Some(slot) = run_counts.get_mut(idx) {
            *slot = slot.saturating_add(1);
        }

        let cost = if curr_pid == heavy_pid {
            YIELD_PENALTY_NS
        } else {
            SYSCALL_FUEL_COST_NS
        };
        let _ = sched.account_and_reschedule(cost);
        sched.verify_invariants()?;

        if let Some((lo, hi)) = active_vruntime_spread(&sched, &initial_pids) {
            assert!(hi.saturating_sub(lo) <= YIELD_PENALTY_NS);
        }
    }

    let heavy_runs = *run_counts.first().ok_or(Errno::Esrch)?;
    for light_runs in run_counts.iter().skip(1) {
        // Light tasks (10us) receive strictly more dispatches than the heavy task (50us).
        assert!(*light_runs > heavy_runs);
    }

    // Spawn a late joiner: it must inherit the current minimum runnable vruntime (not 0).
    let (pre_min, _) = active_vruntime_spread(&sched, &initial_pids).ok_or(Errno::Esrch)?;
    assert!(pre_min > 0);

    let (late_pid, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
    let (_, late_task) = sched.lookup_by_pid(late_pid).ok_or(Errno::Esrch)?;
    assert_eq!(late_task.vruntime_ns, pre_min);
    sched.verify_invariants()?;

    // Late joiner must not starve existing tasks on the very next dispatch.
    let mut late_runs: usize = 0;
    let mut existing_runs: usize = 0;
    for _ in 0..10 {
        let curr = sched.current_task().ok_or(Errno::Esrch)?.pid;
        if curr == late_pid {
            late_runs = late_runs.saturating_add(1);
        } else {
            existing_runs = existing_runs.saturating_add(1);
        }
        let _ = sched.account_and_reschedule(SYSCALL_FUEL_COST_NS);
        sched.verify_invariants()?;
    }
    assert!(existing_runs > 0);
    assert!(late_runs > 0);
    assert!(late_runs <= 3);
    Ok(())
}

#[test]
fn sleep_wake_starvation_clamp_prevents_cpu_monopolization() -> Result<(), Errno> {
    let (space, fd_table) = make_handles()?;
    let mut sched = Scheduler::new();
    let pids = spawn_n(&mut sched, 3, space, fd_table)?;
    let p1 = *pids.first().ok_or(Errno::Esrch)?;
    let p2 = *pids.get(1).ok_or(Errno::Esrch)?;
    let p3 = *pids.get(2).ok_or(Errno::Esrch)?;

    // Put p1 to sleep at vruntime 0 while p2 and p3 advance far ahead.
    let next = sched.sleep_until(p1, 500)?;
    assert_eq!(next, Some(p2));
    assert_eq!(sched.sleeping_count(), 1);
    assert_eq!(sched.runnable_count(), 2);
    sched.verify_invariants()?;

    for _ in 0..40 {
        let _ = sched.sys_sched_yield();
        sched.verify_invariants()?;
    }

    let (min_active_before_wake, _) =
        active_vruntime_spread(&sched, &[p2, p3]).ok_or(Errno::Esrch)?;
    assert!(min_active_before_wake >= YIELD_PENALTY_NS.saturating_mul(20));

    // Before deadline, p1 remains asleep.
    assert_eq!(sched.wake_due_tasks(499), 0);
    assert_eq!(sched.sleeping_count(), 1);
    sched.verify_invariants()?;

    // At deadline, p1 wakes and its vruntime must be clamped up to min_active_before_wake.
    assert_eq!(sched.wake_due_tasks(500), 1);
    assert_eq!(sched.sleeping_count(), 0);
    assert_eq!(sched.runnable_count(), 3);
    let (_, p1_after) = sched.lookup_by_pid(p1).ok_or(Errno::Esrch)?;
    assert_eq!(p1_after.vruntime_ns, min_active_before_wake);
    // Equal vruntime tie-breaks to lowest PID (p1), proving clamp preserved fairness without starvation.
    assert_eq!(sched.current_task().map(|t| t.pid), Some(p1));
    sched.verify_invariants()?;

    // After p1 yields once, p2 and p3 must run before p1 runs again (no catch-up monopoly).
    let mut seq = Vec::new();
    for _ in 0..3 {
        seq.push(sched.current_task().ok_or(Errno::Esrch)?.pid);
        let _ = sched.sys_sched_yield();
        sched.verify_invariants()?;
    }
    assert_eq!(seq, vec![p1, p2, p3]);
    Ok(())
}

#[test]
fn sleep_wake_clamp_never_lowers_vruntime_and_handles_all_sleeping() -> Result<(), Errno> {
    let (space, fd_table) = make_handles()?;
    let mut sched = Scheduler::new();
    let pids = spawn_n(&mut sched, 3, space, fd_table)?;
    let p1 = *pids.first().ok_or(Errno::Esrch)?;
    let p2 = *pids.get(1).ok_or(Errno::Esrch)?;
    let p3 = *pids.get(2).ok_or(Errno::Esrch)?;

    // Push p1 ahead of p2 and p3, then put p1 to sleep.
    let _ = sched.account_and_reschedule(YIELD_PENALTY_NS.saturating_mul(5));
    let p1_vruntime_before = sched.lookup_by_pid(p1).ok_or(Errno::Esrch)?.1.vruntime_ns;
    assert_eq!(p1_vruntime_before, YIELD_PENALTY_NS.saturating_mul(5));
    let _ = sched.sleep_until(p1, 200)?;
    sched.verify_invariants()?;

    // Advance p2 and p3 only slightly so min runnable vruntime stays below p1's vruntime.
    let _ = sched.account_and_reschedule(SYSCALL_FUEL_COST_NS);
    let _ = sched.account_and_reschedule(SYSCALL_FUEL_COST_NS);
    let (min_active, _) = active_vruntime_spread(&sched, &[p2, p3]).ok_or(Errno::Esrch)?;
    assert!(min_active < p1_vruntime_before);

    // Waking p1 must preserve its higher vruntime rather than lowering it to min_active.
    assert_eq!(sched.wake_due_tasks(200), 1);
    let p1_vruntime_after = sched.lookup_by_pid(p1).ok_or(Errno::Esrch)?.1.vruntime_ns;
    assert_eq!(p1_vruntime_after, p1_vruntime_before);
    assert_eq!(sched.current_task().map(|t| t.pid), Some(p2));
    sched.verify_invariants()?;

    // Put all three tasks to sleep with overlapping and distinct deadlines.
    let _ = sched.sleep_until(p1, 400)?;
    let _ = sched.sleep_until(p2, 400)?;
    let _ = sched.sleep_until(p3, 300)?;
    assert_eq!(sched.sleeping_count(), 3);
    assert_eq!(sched.runnable_count(), 0);
    assert_eq!(sched.current_task().map(|t| t.pid), None);
    sched.verify_invariants()?;

    let hash_a = state_hash(&sched);
    let _ = sched.sleep_until(p3, 350)?;
    assert_ne!(hash_a, state_hash(&sched));
    assert_eq!(sched.sleep_until(Pid(999), 10), Err(Errno::Esrch));
    sched.verify_invariants()?;

    // Wake p3 first while no other task is runnable; its vruntime must be preserved.
    let p3_before = sched.lookup_by_pid(p3).ok_or(Errno::Esrch)?.1.vruntime_ns;
    assert_eq!(sched.wake_due_tasks(350), 1);
    assert_eq!(
        sched.lookup_by_pid(p3).ok_or(Errno::Esrch)?.1.vruntime_ns,
        p3_before
    );
    assert_eq!(sched.current_task().map(|t| t.pid), Some(p3));
    sched.verify_invariants()?;

    // Wake remaining two tasks simultaneously; p2 has lower vruntime than p1 so p2 wins.
    assert_eq!(sched.wake_due_tasks(400), 2);
    assert_eq!(sched.sleeping_count(), 0);
    assert_eq!(sched.current_task().map(|t| t.pid), Some(p2));
    sched.verify_invariants()?;

    // Sleeping an exited task must return Einval.
    let _ = sched.sys_exit(0)?;
    assert_eq!(sched.sleep_until(p2, 999), Err(Errno::Einval));
    sched.verify_invariants()?;
    Ok(())
}

#[test]
fn reap_exited_four_full_max_tasks_churn_cycles() -> Result<(), Errno> {
    let (space, fd_table) = make_handles()?;
    let mut sched = Scheduler::new();
    let mut highest_seen_pid: u32 = 0;

    let cycles: usize = 4;
    for cycle in 0..cycles {
        let pids = spawn_n(&mut sched, MAX_TASKS, space, fd_table)?;
        assert_eq!(sched.task_count(), MAX_TASKS);
        assert_eq!(
            sched.spawn_task(Uid(1000), Gid(1000), space, fd_table),
            Err(Errno::Enomem)
        );
        sched.verify_invariants()?;

        // Verify strictly monotonic PIDs across every cycle.
        for &pid in &pids {
            assert!(pid.0 > highest_seen_pid);
            highest_seen_pid = pid.0;
        }

        // Reaping a live task returns Ok(None); unknown PID returns Err(Echild).
        let first_pid = *pids.first().ok_or(Errno::Esrch)?;
        assert_eq!(sched.reap_exited(Some(first_pid)), Ok(None));
        assert_eq!(sched.reap_exited(Some(Pid(99_999))), Err(Errno::Echild));

        // Exit all tasks with deterministic status codes derived from PID.
        let mut exited_pairs: Vec<(Pid, i32)> = Vec::with_capacity(MAX_TASKS);
        while sched.current_task().is_some() {
            let status = i32::try_from(
                sched
                    .current_task()
                    .ok_or(Errno::Esrch)?
                    .pid
                    .0
                    .saturating_add(u32::try_from(cycle).unwrap_or(0)),
            )
            .unwrap_or(0);
            let (exited_pid, mm_id, fd_id, _) = sched.sys_exit(status)?;
            assert_eq!(mm_id, space);
            assert_eq!(fd_id, fd_table);
            exited_pairs.push((exited_pid, status));
            sched.verify_invariants()?;
        }
        assert_eq!(exited_pairs.len(), MAX_TASKS);
        assert_eq!(sched.runnable_count(), 0);
        assert_eq!(sched.task_count(), MAX_TASKS);

        // Alternate targeted reaping (even cycles) and canonical lowest-PID reaping (odd cycles).
        if cycle.is_multiple_of(2) {
            for (pid, status) in exited_pairs.iter().rev() {
                assert_eq!(sched.reap_exited(Some(*pid)), Ok(Some((*pid, *status))));
                assert_eq!(sched.reap_exited(Some(*pid)), Err(Errno::Echild));
                sched.verify_invariants()?;
            }
        } else {
            exited_pairs.sort_by_key(|(pid, _)| pid.0);
            for (expected_pid, expected_status) in &exited_pairs {
                assert_eq!(
                    sched.reap_exited(None),
                    Ok(Some((*expected_pid, *expected_status)))
                );
                sched.verify_invariants()?;
            }
        }

        assert_eq!(sched.task_count(), 0);
        assert_eq!(sched.reap_exited(None), Err(Errno::Echild));
        sched.verify_invariants()?;
    }

    // Each cycle also performs one overflowing spawn_task probe (returning Enomem)
    // which still advances next_pid_num before arena insertion fails, so the
    // final spawned PID accounts for (cycles - 1) prior failed probes.
    let expected_highest_pid = u32::try_from(
        MAX_TASKS
            .saturating_mul(cycles)
            .saturating_add(cycles.saturating_sub(1)),
    )
    .unwrap_or(0);
    assert_eq!(highest_seen_pid, expected_highest_pid);
    Ok(())
}

#[test]
fn canonical_tie_breaking_and_replay_determinism() -> Result<(), Errno> {
    let run_trace = || -> Result<(Vec<Option<Pid>>, Vec<u64>), Errno> {
        let (space, fd_table) = make_handles()?;
        let mut sched = Scheduler::new();
        let pids = spawn_n(&mut sched, 5, space, fd_table)?;
        let p2 = *pids.get(1).ok_or(Errno::Esrch)?;
        let p4 = *pids.get(3).ok_or(Errno::Esrch)?;

        let mut dispatch_log: Vec<Option<Pid>> = Vec::new();
        let mut hash_log: Vec<u64> = Vec::new();

        // Phase 1: exact ties on vruntime must always dispatch lowest PID first.
        dispatch_log.push(sched.current_task().map(|t| t.pid));
        hash_log.push(state_hash(&sched));
        for _ in 0..5 {
            dispatch_log.push(sched.sys_sched_yield());
            hash_log.push(state_hash(&sched));
            sched.verify_invariants()?;
        }

        // Phase 2: sleep two tasks, advance the others, then wake simultaneously.
        dispatch_log.push(sched.sleep_until(p2, 200)?);
        dispatch_log.push(sched.sleep_until(p4, 200)?);
        hash_log.push(state_hash(&sched));
        for _ in 0..6 {
            dispatch_log.push(sched.account_and_reschedule(SYSCALL_FUEL_COST_NS));
            sched.verify_invariants()?;
        }
        let woken = sched.wake_due_tasks(200);
        assert_eq!(woken, 2);
        dispatch_log.push(sched.current_task().map(|t| t.pid));
        hash_log.push(state_hash(&sched));
        sched.verify_invariants()?;

        // Phase 3: exit two tasks and reap in canonical order.
        let (_, _, _, next_a) = sched.sys_exit(11)?;
        dispatch_log.push(next_a);
        let (_, _, _, next_b) = sched.sys_exit(22)?;
        dispatch_log.push(next_b);
        let _ = sched.reap_exited(None)?;
        let _ = sched.reap_exited(None)?;
        hash_log.push(state_hash(&sched));
        sched.verify_invariants()?;

        Ok((dispatch_log, hash_log))
    };

    let (dispatch_a, hash_a) = run_trace()?;
    let (dispatch_b, hash_b) = run_trace()?;
    assert_eq!(dispatch_a, dispatch_b);
    assert_eq!(hash_a, hash_b);

    // At the start, lowest PID must win the tie; after 5 equal yields all 5 return to PID 1.
    assert_eq!(dispatch_a.first().copied().flatten(), Some(Pid(1)));
    assert_eq!(dispatch_a.get(1).copied().flatten(), Some(Pid(2)));
    assert_eq!(dispatch_a.get(2).copied().flatten(), Some(Pid(3)));
    assert_eq!(dispatch_a.get(3).copied().flatten(), Some(Pid(4)));
    assert_eq!(dispatch_a.get(4).copied().flatten(), Some(Pid(5)));
    assert_eq!(dispatch_a.get(5).copied().flatten(), Some(Pid(1)));
    Ok(())
}

#[test]
fn vruntime_saturation_preserves_invariants() -> Result<(), Errno> {
    let (space, fd_table) = make_handles()?;
    let mut sched = Scheduler::new();
    let pids = spawn_n(&mut sched, 3, space, fd_table)?;
    let p1 = *pids.first().ok_or(Errno::Esrch)?;
    let p2 = *pids.get(1).ok_or(Errno::Esrch)?;
    let p3 = *pids.get(2).ok_or(Errno::Esrch)?;

    // Push all three tasks to u64::MAX without overflow.
    for _ in 0..3 {
        let _ = sched.account_and_reschedule(u64::MAX);
        sched.verify_invariants()?;
    }

    for &pid in &pids {
        let (_, task) = sched.lookup_by_pid(pid).ok_or(Errno::Esrch)?;
        assert_eq!(task.vruntime_ns, u64::MAX);
    }

    // With all three saturated at u64::MAX, canonical tie-break keeps selecting p1.
    assert_eq!(sched.current_task().map(|t| t.pid), Some(p1));
    assert_eq!(sched.account_and_reschedule(SYSCALL_FUEL_COST_NS), Some(p1));
    sched.verify_invariants()?;

    // Sleeping p1 lets p2 run; sleeping p2 lets p3 run.
    assert_eq!(sched.sleep_until(p1, 10)?, Some(p2));
    assert_eq!(sched.sleep_until(p2, 10)?, Some(p3));
    sched.verify_invariants()?;

    assert_eq!(sched.wake_due_tasks(10), 2);
    assert_eq!(sched.current_task().map(|t| t.pid), Some(p1));
    sched.verify_invariants()?;
    Ok(())
}
