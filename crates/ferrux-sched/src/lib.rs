#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod fair;
pub mod traits;

use ferrux_mm::AddressSpace;
use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, Gid, Pid, Uid};
use ferrux_vfs::FdTable;

pub use fair::{
    DEFAULT_BASE_SLICE_NS, DEFAULT_WAKEUP_GRANULARITY_NS, FairPolicy, NICE_0_LOAD, NICE_LEVELS,
    NICE_MAX, NICE_MIN, PreemptReason, SCHED_PRIO_TO_WEIGHT, SCHED_PRIO_TO_WMULT, WakeupCandidate,
    WakeupPreemptReason, calc_delta_fair, calc_weighted_avg_vruntime, check_wakeup_preempt,
    clamp_nice, eevdf_deadline, is_eligible, nice_to_weight, nice_to_wmult, validate_nice,
};
pub use traits::{
    ClockSource, FairSchedulerOps, NoopObserver, RunqueueView, TaskLifecycleObserver,
};

pub const MAX_TASKS: usize = 16;
pub const SYSCALL_FUEL_COST_NS: u64 = 10_000;
pub const YIELD_PENALTY_NS: u64 = 50_000;

/// Resources released when an active task exits: `(exited_pid, address_space, fd_table, next_pid)`.
pub type ExitOutcome = (Pid, GenId<AddressSpace>, GenId<FdTable>, Option<Pid>);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TaskState {
    Runnable,
    Running,
    Sleeping { wake_at_ns: u64 },
    Exited(i32),
}

/// Process / Thread Control Block (`struct task_struct` safe replacement).
#[derive(Debug)]
pub struct Task {
    pub pid: Pid,
    pub uid: Uid,
    pub gid: Gid,
    pub state: TaskState,
    pub vruntime_ns: u64,
    pub nice: i8,
    pub weight: u64,
    pub slice_ns: u64,
    pub deadline_ns: u64,
    pub sum_exec_runtime_ns: u64,
    pub address_space: GenId<AddressSpace>,
    pub fd_table: GenId<FdTable>,
}

/// Deterministic Virtual-Runtime Scheduler (`kernel/sched/core.c`, `fair.c`).
///
/// Supports both classic strict `(vruntime_ns, pid.0)` CFS dispatch (`schedule`,
/// `account_and_reschedule`) and weighted EEVDF eligibility + virtual deadline selection
/// (`schedule_eevdf`, `pick_next_eevdf`, `wake_task_with_preempt`).
#[derive(Debug)]
pub struct Scheduler {
    tasks: Arena<Task, MAX_TASKS>,
    next_pid_num: u32,
    current: Option<GenId<Task>>,
    policy: FairPolicy,
    total_runnable_weight: u64,
    switch_count: u64,
    preempt_count: u64,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl Scheduler {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tasks: Arena::new(),
            next_pid_num: 1,
            current: None,
            policy: FairPolicy::new(),
            total_runnable_weight: 0,
            switch_count: 0,
            preempt_count: 0,
        }
    }

    #[must_use]
    pub const fn with_policy(policy: FairPolicy) -> Self {
        Self {
            tasks: Arena::new(),
            next_pid_num: 1,
            current: None,
            policy,
            total_runnable_weight: 0,
            switch_count: 0,
            preempt_count: 0,
        }
    }

    #[must_use]
    pub const fn policy(&self) -> FairPolicy {
        self.policy
    }

    pub fn set_policy(&mut self, policy: FairPolicy) -> Result<(), Errno> {
        policy.validate()?;
        self.policy = policy;
        Ok(())
    }

    pub fn spawn_task(
        &mut self,
        uid: Uid,
        gid: Gid,
        address_space: GenId<AddressSpace>,
        fd_table: GenId<FdTable>,
    ) -> Result<(Pid, GenId<Task>), Errno> {
        self.spawn_task_with_nice(uid, gid, 0, address_space, fd_table)
    }

    pub fn spawn_task_with_nice(
        &mut self,
        uid: Uid,
        gid: Gid,
        nice: i8,
        address_space: GenId<AddressSpace>,
        fd_table: GenId<FdTable>,
    ) -> Result<(Pid, GenId<Task>), Errno> {
        let valid_nice = validate_nice(nice)?;
        let weight = nice_to_weight(valid_nice);
        let pid = Pid(self.next_pid_num);
        let next_pid = self.next_pid_num.checked_add(1).ok_or(Errno::Eoverflow)?;
        let min_vruntime = self.min_vruntime_ns();
        let slice_ns = self.policy.base_slice_ns;
        let deadline_ns = eevdf_deadline(min_vruntime, slice_ns, valid_nice);

        let task_id = self.tasks.insert(Task {
            pid,
            uid,
            gid,
            state: TaskState::Runnable,
            vruntime_ns: min_vruntime,
            nice: valid_nice,
            weight,
            slice_ns,
            deadline_ns,
            sum_exec_runtime_ns: 0,
            address_space,
            fd_table,
        })?;
        self.next_pid_num = next_pid;
        self.total_runnable_weight = self.total_runnable_weight.saturating_add(weight);

        if self.current.is_none() {
            self.schedule();
        }
        Ok((pid, task_id))
    }

    /// Removes a task directly from the scheduler arena (used for rollback or cleanup),
    /// maintaining `total_runnable_weight` and rescheduling if the removed task was current.
    pub fn remove_task(&mut self, task_id: GenId<Task>) -> Result<Task, Errno> {
        let task = self.tasks.remove(task_id).ok_or(Errno::Esrch)?;
        if matches!(task.state, TaskState::Runnable | TaskState::Running) {
            self.total_runnable_weight = self.total_runnable_weight.saturating_sub(task.weight);
        }
        if self.current == Some(task_id) {
            self.current = None;
            let _ = self.schedule();
        }
        Ok(task)
    }

    /// Replaces the currently running task's `AddressSpace` handle (used by `execve`) and
    /// returns the previous handle so the caller can reclaim it.
    pub fn replace_current_address_space(
        &mut self,
        new_space: GenId<AddressSpace>,
    ) -> Result<GenId<AddressSpace>, Errno> {
        let curr_id = self.current.ok_or(Errno::Esrch)?;
        let task = self.tasks.get_mut(curr_id).ok_or(Errno::Esrch)?;
        let old = task.address_space;
        task.address_space = new_space;
        Ok(old)
    }

    /// Updates a task's nice level (`-20..=19`), recalculates its CFS weight and EEVDF deadline,
    /// and keeps `total_runnable_weight` synchronized if the task is runnable or running.
    pub fn set_nice(&mut self, pid: Pid, nice: i8) -> Result<(), Errno> {
        let valid_nice = validate_nice(nice)?;
        let new_weight = nice_to_weight(valid_nice);
        let (task_id, _) = self.lookup_by_pid(pid).ok_or(Errno::Esrch)?;
        let Some(task) = self.tasks.get_mut(task_id) else {
            return Err(Errno::Esrch);
        };
        if matches!(task.state, TaskState::Exited(_)) {
            return Err(Errno::Einval);
        }
        let old_weight = task.weight;
        let is_active = matches!(task.state, TaskState::Runnable | TaskState::Running);
        task.nice = valid_nice;
        task.weight = new_weight;
        task.deadline_ns = eevdf_deadline(task.vruntime_ns, task.slice_ns, valid_nice);
        if is_active {
            self.total_runnable_weight = self
                .total_runnable_weight
                .saturating_sub(old_weight)
                .saturating_add(new_weight);
        }
        Ok(())
    }

    pub fn task_nice(&self, pid: Pid) -> Result<i8, Errno> {
        let (_, task) = self.lookup_by_pid(pid).ok_or(Errno::Esrch)?;
        Ok(task.nice)
    }

    pub fn task_weight(&self, pid: Pid) -> Result<u64, Errno> {
        let (_, task) = self.lookup_by_pid(pid).ok_or(Errno::Esrch)?;
        Ok(task.weight)
    }

    #[must_use]
    pub fn current_task(&self) -> Option<&Task> {
        let id = self.current?;
        self.tasks.get(id)
    }

    #[must_use]
    pub fn lookup_by_pid(&self, pid: Pid) -> Option<(GenId<Task>, &Task)> {
        self.tasks.iter().find(|(_, t)| t.pid == pid)
    }

    #[must_use]
    pub fn min_vruntime_ns(&self) -> u64 {
        self.tasks
            .iter()
            .filter(|(_, t)| matches!(t.state, TaskState::Runnable | TaskState::Running))
            .map(|(_, t)| t.vruntime_ns)
            .min()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn weighted_avg_vruntime_ns(&self) -> u64 {
        let mut entries = [(0u64, 0u64); MAX_TASKS];
        let mut count: usize = 0;
        for (_, task) in self.tasks.iter() {
            if matches!(task.state, TaskState::Runnable | TaskState::Running)
                && let Some(slot) = entries.get_mut(count)
            {
                *slot = (task.vruntime_ns, task.weight);
                count = count.saturating_add(1);
            }
        }
        calc_weighted_avg_vruntime(entries.get(..count).unwrap_or(&[]))
    }

    #[must_use]
    pub const fn total_runnable_weight(&self) -> u64 {
        self.total_runnable_weight
    }

    #[must_use]
    pub const fn switch_count(&self) -> u64 {
        self.switch_count
    }

    #[must_use]
    pub const fn preempt_count(&self) -> u64 {
        self.preempt_count
    }

    /// Charges deterministic execution cost directly to the active task and re-evaluates
    /// strict `(vruntime_ns, pid.0)` priority.
    pub fn account_and_reschedule(&mut self, delta_ns: u64) -> Option<Pid> {
        if let Some(curr_id) = self.current
            && let Some(task) = self.tasks.get_mut(curr_id)
        {
            task.sum_exec_runtime_ns = task.sum_exec_runtime_ns.saturating_add(delta_ns);
            task.vruntime_ns = task.vruntime_ns.saturating_add(delta_ns);
            task.deadline_ns = eevdf_deadline(task.vruntime_ns, task.slice_ns, task.nice);
            if task.state == TaskState::Running {
                task.state = TaskState::Runnable;
            }
        }
        self.schedule()
    }

    /// Charges nice-weighted CFS/EEVDF cost (`calc_delta_fair(delta_exec_ns, nice)`) to the
    /// active task, updates its virtual deadline, and reschedules using strict `(vruntime_ns, pid.0)`.
    pub fn account_weighted_and_reschedule(&mut self, delta_exec_ns: u64) -> Option<Pid> {
        if let Some(curr_id) = self.current
            && let Some(task) = self.tasks.get_mut(curr_id)
        {
            let fair_delta = calc_delta_fair(delta_exec_ns, task.nice);
            task.sum_exec_runtime_ns = task.sum_exec_runtime_ns.saturating_add(delta_exec_ns);
            task.vruntime_ns = task.vruntime_ns.saturating_add(fair_delta);
            task.deadline_ns = eevdf_deadline(task.vruntime_ns, task.slice_ns, task.nice);
            if task.state == TaskState::Running {
                task.state = TaskState::Runnable;
            }
        }
        self.schedule()
    }

    pub fn sys_sched_yield(&mut self) -> Option<Pid> {
        self.account_and_reschedule(YIELD_PENALTY_NS)
    }

    pub fn sys_exit(&mut self, status: i32) -> Result<ExitOutcome, Errno> {
        let curr_id = self.current.ok_or(Errno::Esrch)?;
        let (exited_pid, mm_id, fd_id, weight) = {
            let task = self.tasks.get_mut(curr_id).ok_or(Errno::Esrch)?;
            let was_active = matches!(task.state, TaskState::Runnable | TaskState::Running);
            task.state = TaskState::Exited(status);
            let w = if was_active { task.weight } else { 0 };
            (task.pid, task.address_space, task.fd_table, w)
        };
        self.total_runnable_weight = self.total_runnable_weight.saturating_sub(weight);
        self.current = None;
        let next_pid = self.schedule();
        Ok((exited_pid, mm_id, fd_id, next_pid))
    }

    /// Deterministic zombie reaping helper (`wait4` semantics).
    /// - `target = Some(pid)`: reaps `pid` if exited, returning `Ok(Some((pid, status)))`;
    ///   returns `Ok(None)` if still live, or `Err(Errno::Echild)` if not present.
    /// - `target = None`: reaps the exited task with the lowest `pid.0`, returning
    ///   `Ok(Some((pid, status)))`; returns `Ok(None)` if live tasks remain with no zombies,
    ///   or `Err(Errno::Echild)` if no tasks exist.
    ///
    /// Frees the arena slot cleanly so `MAX_TASKS` never leaks permanently.
    pub fn reap_exited(&mut self, target: Option<Pid>) -> Result<Option<(Pid, i32)>, Errno> {
        let candidate = match target {
            Some(pid) => {
                let (id, task) = self.lookup_by_pid(pid).ok_or(Errno::Echild)?;
                match task.state {
                    TaskState::Exited(status) => Some((id, task.pid, status)),
                    TaskState::Runnable | TaskState::Running | TaskState::Sleeping { .. } => {
                        return Ok(None);
                    }
                }
            }
            None => {
                if self.tasks.is_empty() {
                    return Err(Errno::Echild);
                }
                self.tasks
                    .iter()
                    .filter_map(|(id, t)| match t.state {
                        TaskState::Exited(status) => Some((id, t.pid, status)),
                        TaskState::Runnable | TaskState::Running | TaskState::Sleeping { .. } => {
                            None
                        }
                    })
                    .min_by_key(|(_, pid, _)| pid.0)
            }
        };

        let Some((task_id, pid, status)) = candidate else {
            return Ok(None);
        };

        let _ = self.tasks.remove(task_id).ok_or(Errno::Echild)?;
        if self.current == Some(task_id) {
            self.current = None;
            let _ = self.schedule();
        }
        Ok(Some((pid, status)))
    }

    /// Places `pid` into `TaskState::Sleeping { wake_at_ns }` and reschedules if it was running.
    pub fn sleep_until(&mut self, pid: Pid, wake_at_ns: u64) -> Result<Option<Pid>, Errno> {
        let (task_id, was_current) = {
            let (id, task) = self.lookup_by_pid(pid).ok_or(Errno::Esrch)?;
            if matches!(task.state, TaskState::Exited(_)) {
                return Err(Errno::Einval);
            }
            (id, self.current == Some(id))
        };
        let mut subtracted_weight: u64 = 0;
        if let Some(task) = self.tasks.get_mut(task_id) {
            if matches!(task.state, TaskState::Runnable | TaskState::Running) {
                subtracted_weight = task.weight;
            }
            task.state = TaskState::Sleeping { wake_at_ns };
        }
        self.total_runnable_weight = self.total_runnable_weight.saturating_sub(subtracted_weight);
        if was_current {
            self.current = None;
            Ok(self.schedule())
        } else {
            Ok(self.current_task().map(|t| t.pid))
        }
    }

    /// Wakes a single sleeping task, clamps its `vruntime_ns` up to the current minimum runnable
    /// virtual runtime to prevent catch-up monopolization, recalculates its EEVDF deadline, and
    /// checks wakeup preemption against the current task using `self.policy`.
    ///
    /// Returns `Ok(Some((pid, reason)))` if the woken task preempted the CPU, or `Ok(None)` if the
    /// currently running task retained the CPU.
    pub fn wake_task_with_preempt(
        &mut self,
        pid: Pid,
        _now_ns: u64,
    ) -> Result<Option<(Pid, WakeupPreemptReason)>, Errno> {
        self.wake_task_with_preempt_observed(pid, &mut NoopObserver)
    }

    /// Observed variant of [`Self::wake_task_with_preempt`] invoking `TaskLifecycleObserver` hooks.
    pub fn wake_task_with_preempt_observed<O: TaskLifecycleObserver>(
        &mut self,
        pid: Pid,
        observer: &mut O,
    ) -> Result<Option<(Pid, WakeupPreemptReason)>, Errno> {
        let (task_id, is_sleeping) = {
            let (id, task) = self.lookup_by_pid(pid).ok_or(Errno::Esrch)?;
            (id, matches!(task.state, TaskState::Sleeping { .. }))
        };
        if !is_sleeping {
            return Err(Errno::Einval);
        }

        let min_vruntime = self.min_vruntime_ns();
        let woken_candidate = {
            let Some(task) = self.tasks.get_mut(task_id) else {
                return Err(Errno::Esrch);
            };
            task.state = TaskState::Runnable;
            if task.vruntime_ns < min_vruntime {
                task.vruntime_ns = min_vruntime;
            }
            task.deadline_ns = eevdf_deadline(task.vruntime_ns, task.slice_ns, task.nice);
            self.total_runnable_weight = self.total_runnable_weight.saturating_add(task.weight);
            observer.on_enqueue(task.pid, task.vruntime_ns);
            WakeupCandidate {
                pid: task.pid,
                vruntime_ns: task.vruntime_ns,
                deadline_ns: task.deadline_ns,
                nice: task.nice,
            }
        };

        let avg_vruntime = self.weighted_avg_vruntime_ns();
        let curr_candidate = self.current_task().map(|t| WakeupCandidate {
            pid: t.pid,
            vruntime_ns: t.vruntime_ns,
            deadline_ns: t.deadline_ns,
            nice: t.nice,
        });

        let (should_preempt, reason) =
            check_wakeup_preempt(curr_candidate, woken_candidate, avg_vruntime, self.policy);

        if should_preempt {
            let prev_id = self.current;
            let prev_pid = curr_candidate.map(|c| c.pid);
            if let Some(pid_prev) = prev_id
                && let Some(prev_task) = self.tasks.get_mut(pid_prev)
                && prev_task.state == TaskState::Running
            {
                prev_task.state = TaskState::Runnable;
            }
            if let Some(woken_task) = self.tasks.get_mut(task_id) {
                woken_task.state = TaskState::Running;
            }
            self.current = Some(task_id);
            self.switch_count = self.switch_count.saturating_add(1);
            if let Some(preempted_pid) = prev_pid {
                self.preempt_count = self.preempt_count.saturating_add(1);
                observer.on_wakeup_preempt(woken_candidate.pid, preempted_pid, reason);
            }
            let switch_reason = if prev_pid.is_some() {
                PreemptReason::WakeupPreempt
            } else {
                PreemptReason::Initial
            };
            observer.on_switch(prev_pid, Some(woken_candidate.pid), switch_reason);
            Ok(Some((woken_candidate.pid, reason)))
        } else {
            Ok(None)
        }
    }

    /// Wakes all sleeping tasks with `wake_at_ns <= now_ns` in canonical `(wake_at_ns, pid.0)` order,
    /// clamping each woken task's `vruntime_ns` up to the current minimum runnable virtual runtime to
    /// prevent starvation, then rescheduling so strict `(vruntime_ns, pid.0)` minimality holds.
    pub fn wake_due_tasks(&mut self, now_ns: u64) -> usize {
        self.wake_due_tasks_with_observer(now_ns, &mut NoopObserver)
    }

    /// Observed variant of [`Self::wake_due_tasks`].
    pub fn wake_due_tasks_with_observer<O: TaskLifecycleObserver>(
        &mut self,
        now_ns: u64,
        observer: &mut O,
    ) -> usize {
        let mut due: [Option<(u64, u32, GenId<Task>)>; MAX_TASKS] = [None; MAX_TASKS];
        let mut count: usize = 0;

        for (id, task) in self.tasks.iter() {
            if let TaskState::Sleeping { wake_at_ns } = task.state
                && wake_at_ns <= now_ns
                && let Some(slot) = due.get_mut(count)
            {
                *slot = Some((wake_at_ns, task.pid.0, id));
                count = count.saturating_add(1);
            }
        }

        let min_vruntime = self.min_vruntime_ns();

        let mut woken: usize = 0;
        let mut remaining = count;
        while remaining > 0 {
            let mut best_entry: Option<(usize, u64, u32, GenId<Task>)> = None;
            for (idx, entry) in due.iter().enumerate() {
                if let Some((wake_at, pid_num, id)) = *entry {
                    let is_better = match best_entry {
                        None => true,
                        Some((_, best_wake, best_pid, _)) => {
                            (wake_at, pid_num) < (best_wake, best_pid)
                        }
                    };
                    if is_better {
                        best_entry = Some((idx, wake_at, pid_num, id));
                    }
                }
            }
            let Some((best_idx, _wake_at, _pid_num, task_id)) = best_entry else {
                break;
            };
            if let Some(slot) = due.get_mut(best_idx) {
                *slot = None;
            }
            if let Some(task) = self.tasks.get_mut(task_id) {
                task.state = TaskState::Runnable;
                if task.vruntime_ns < min_vruntime {
                    task.vruntime_ns = min_vruntime;
                }
                task.deadline_ns = eevdf_deadline(task.vruntime_ns, task.slice_ns, task.nice);
                self.total_runnable_weight = self.total_runnable_weight.saturating_add(task.weight);
                observer.on_enqueue(task.pid, task.vruntime_ns);
                woken = woken.saturating_add(1);
            }
            remaining = remaining.saturating_sub(1);
        }

        if woken > 0 {
            let _ = self.schedule();
        }
        woken
    }

    /// Selects the next runnable task according to EEVDF eligibility and earliest virtual deadline
    /// `(deadline_ns, vruntime_ns, pid.0)`, without mutating scheduler state.
    #[must_use]
    pub fn pick_next_eevdf(&self) -> Option<Pid> {
        self.pick_next_eevdf_id().map(|(_, pid)| pid)
    }

    fn pick_next_eevdf_id(&self) -> Option<(GenId<Task>, Pid)> {
        let avg_vruntime = self.weighted_avg_vruntime_ns();
        let eligible_best = self
            .tasks
            .iter()
            .filter(|(_, t)| {
                matches!(t.state, TaskState::Runnable | TaskState::Running)
                    && is_eligible(t.vruntime_ns, avg_vruntime)
            })
            .min_by_key(|(_, t)| (t.deadline_ns, t.vruntime_ns, t.pid.0))
            .map(|(id, t)| (id, t.pid));

        if eligible_best.is_some() {
            return eligible_best;
        }

        self.tasks
            .iter()
            .filter(|(_, t)| matches!(t.state, TaskState::Runnable | TaskState::Running))
            .min_by_key(|(_, t)| (t.vruntime_ns, t.pid.0))
            .map(|(id, t)| (id, t.pid))
    }

    /// Dispatches the best runnable task using EEVDF eligibility + earliest virtual deadline.
    pub fn schedule_eevdf(&mut self) -> Option<Pid> {
        let prev_id = self.current;
        if let Some(curr_id) = prev_id
            && let Some(curr) = self.tasks.get_mut(curr_id)
            && curr.state == TaskState::Running
        {
            curr.state = TaskState::Runnable;
        }

        if let Some((best_id, best_pid)) = self.pick_next_eevdf_id() {
            if let Some(task) = self.tasks.get_mut(best_id) {
                task.state = TaskState::Running;
            }
            if prev_id != Some(best_id) {
                self.switch_count = self.switch_count.saturating_add(1);
            }
            self.current = Some(best_id);
            Some(best_pid)
        } else {
            self.current = None;
            None
        }
    }

    /// Selects the runnable task minimizing `(vruntime_ns, pid.0)`.
    pub fn schedule(&mut self) -> Option<Pid> {
        let prev_id = self.current;
        if let Some(curr_id) = prev_id
            && let Some(curr) = self.tasks.get_mut(curr_id)
            && curr.state == TaskState::Running
        {
            curr.state = TaskState::Runnable;
        }

        let best = self
            .tasks
            .iter()
            .filter(|(_, t)| t.state == TaskState::Runnable)
            .min_by_key(|(_, t)| (t.vruntime_ns, t.pid.0))
            .map(|(id, t)| (id, t.pid));

        if let Some((best_id, best_pid)) = best {
            if let Some(task) = self.tasks.get_mut(best_id) {
                task.state = TaskState::Running;
            }
            if prev_id != Some(best_id) {
                self.switch_count = self.switch_count.saturating_add(1);
            }
            self.current = Some(best_id);
            Some(best_pid)
        } else {
            self.current = None;
            None
        }
    }

    #[must_use]
    pub fn runnable_count(&self) -> usize {
        self.tasks
            .iter()
            .filter(|(_, t)| matches!(t.state, TaskState::Runnable | TaskState::Running))
            .count()
    }

    #[must_use]
    pub fn sleeping_count(&self) -> usize {
        self.tasks
            .iter()
            .filter(|(_, t)| matches!(t.state, TaskState::Sleeping { .. }))
            .count()
    }

    #[must_use]
    pub const fn task_count(&self) -> usize {
        self.tasks.len()
    }

    /// Shared structural runqueue invariant check independent of dispatch order (CFS vs EEVDF):
    /// 1. `next_pid_num` is strictly positive and greater than every task's `pid.0`.
    /// 2. Every task's `nice` is in `[NICE_MIN, NICE_MAX]` and `weight == nice_to_weight(nice)`.
    /// 3. `total_runnable_weight` equals the exact sum of weights of all `Runnable | Running` tasks.
    /// 4. At most one `Running` task exists, and `self.current` matches it.
    /// 5. If `self.current` is `None`, no `Running` or `Runnable` task exists.
    pub fn verify_eevdf_invariants(&self) -> Result<(), Errno> {
        if self.next_pid_num == 0 {
            return Err(Errno::Einval);
        }

        let mut running_count: usize = 0;
        let mut runnable_count: usize = 0;
        let mut computed_weight: u64 = 0;
        for (_, t) in self.tasks.iter() {
            if t.pid.0 == 0 || t.pid.0 >= self.next_pid_num {
                return Err(Errno::Einval);
            }
            if validate_nice(t.nice).is_err() || t.weight != nice_to_weight(t.nice) {
                return Err(Errno::Einval);
            }
            match t.state {
                TaskState::Running => {
                    running_count = running_count.saturating_add(1);
                    computed_weight = computed_weight.saturating_add(t.weight);
                }
                TaskState::Runnable => {
                    runnable_count = runnable_count.saturating_add(1);
                    computed_weight = computed_weight.saturating_add(t.weight);
                }
                TaskState::Sleeping { .. } | TaskState::Exited(_) => {}
            }
        }

        if computed_weight != self.total_runnable_weight {
            return Err(Errno::Einval);
        }
        if running_count > 1 {
            return Err(Errno::Einval);
        }

        if let Some(curr_id) = self.current {
            let curr = self.tasks.get(curr_id).ok_or(Errno::Esrch)?;
            if curr.state != TaskState::Running {
                return Err(Errno::Einval);
            }
        } else if running_count != 0 || runnable_count != 0 {
            return Err(Errno::Einval);
        }

        Ok(())
    }

    /// Formal strict-CFS invariant check:
    /// All checks from [`Self::verify_eevdf_invariants`] plus strict `(vruntime_ns, pid.0)`
    /// minimality of `self.current` among all `Runnable | Running` tasks.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.verify_eevdf_invariants()?;

        if let Some(curr_id) = self.current {
            let curr = self.tasks.get(curr_id).ok_or(Errno::Esrch)?;
            let curr_key = (curr.vruntime_ns, curr.pid.0);
            for (other_id, other) in self.tasks.iter() {
                if other_id != curr_id
                    && matches!(other.state, TaskState::Runnable | TaskState::Running)
                    && (other.vruntime_ns, other.pid.0) <= curr_key
                {
                    return Err(Errno::Einval);
                }
            }
        }

        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.next_pid_num);
        hasher.write_u64(self.total_runnable_weight);
        if let Some(curr) = self.current {
            hasher.write_u32(1);
            hasher.write_u32(curr.index());
            hasher.write_u32(curr.generation());
        } else {
            hasher.write_u32(0);
        }
        hasher.write_u32(u32::try_from(self.tasks.len()).unwrap_or(0));
        for (_id, task) in self.tasks.iter() {
            hasher.write_u32(task.pid.0);
            hasher.write_u32(task.uid.0);
            hasher.write_u32(task.gid.0);
            hasher.write_u64(task.vruntime_ns);
            hasher.write_bytes(&[task.nice as u8]);
            hasher.write_u64(task.weight);
            hasher.write_u64(task.slice_ns);
            hasher.write_u64(task.deadline_ns);
            hasher.write_u32(task.address_space.index());
            hasher.write_u32(task.address_space.generation());
            hasher.write_u32(task.fd_table.index());
            hasher.write_u32(task.fd_table.generation());
            match task.state {
                TaskState::Runnable => hasher.write_u32(1),
                TaskState::Running => hasher.write_u32(2),
                TaskState::Exited(status) => {
                    hasher.write_u32(3);
                    hasher.write_bytes(&status.to_le_bytes());
                }
                TaskState::Sleeping { wake_at_ns } => {
                    hasher.write_u32(4);
                    hasher.write_u64(wake_at_ns);
                }
            }
        }
    }
}

impl RunqueueView for Scheduler {
    fn current_pid(&self) -> Option<Pid> {
        self.current_task().map(|t| t.pid)
    }

    fn runnable_count(&self) -> usize {
        Scheduler::runnable_count(self)
    }

    fn sleeping_count(&self) -> usize {
        Scheduler::sleeping_count(self)
    }

    fn task_count(&self) -> usize {
        Scheduler::task_count(self)
    }

    fn min_vruntime_ns(&self) -> u64 {
        Scheduler::min_vruntime_ns(self)
    }

    fn weighted_avg_vruntime_ns(&self) -> u64 {
        Scheduler::weighted_avg_vruntime_ns(self)
    }

    fn total_runnable_weight(&self) -> u64 {
        Scheduler::total_runnable_weight(self)
    }

    fn switch_count(&self) -> u64 {
        Scheduler::switch_count(self)
    }

    fn preempt_count(&self) -> u64 {
        Scheduler::preempt_count(self)
    }

    fn verify_runqueue_invariants(&self) -> Result<(), Errno> {
        self.verify_eevdf_invariants()
    }
}

impl FairSchedulerOps for Scheduler {
    fn policy(&self) -> FairPolicy {
        Scheduler::policy(self)
    }

    fn set_policy(&mut self, policy: FairPolicy) -> Result<(), Errno> {
        Scheduler::set_policy(self, policy)
    }

    fn set_task_nice(&mut self, pid: Pid, nice: i8) -> Result<(), Errno> {
        self.set_nice(pid, nice)
    }

    fn task_nice(&self, pid: Pid) -> Result<i8, Errno> {
        Scheduler::task_nice(self, pid)
    }

    fn task_weight(&self, pid: Pid) -> Result<u64, Errno> {
        Scheduler::task_weight(self, pid)
    }

    fn wake_task_with_preempt(
        &mut self,
        pid: Pid,
        now_ns: u64,
    ) -> Result<Option<(Pid, WakeupPreemptReason)>, Errno> {
        Scheduler::wake_task_with_preempt(self, pid, now_ns)
    }

    fn pick_next_eevdf(&self) -> Option<Pid> {
        Scheduler::pick_next_eevdf(self)
    }

    fn schedule_eevdf(&mut self) -> Option<Pid> {
        Scheduler::schedule_eevdf(self)
    }

    fn account_weighted_and_reschedule(&mut self, delta_exec_ns: u64) -> Option<Pid> {
        Scheduler::account_weighted_and_reschedule(self, delta_exec_ns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrux_mm::MemoryManager;
    use ferrux_vfs::VfsState;

    fn make_handles() -> Result<(GenId<AddressSpace>, GenId<FdTable>), Errno> {
        let mut mm = MemoryManager::new();
        let mut vfs = VfsState::new();
        let space = mm.create_space(Pid(0))?;
        let fd_table = vfs.create_fd_table()?;
        Ok((space, fd_table))
    }

    #[test]
    fn reap_exited_target_and_any_child_reuses_slots() -> Result<(), Errno> {
        let (space, fd_table) = make_handles()?;
        let mut sched = Scheduler::new();

        for _ in 0..MAX_TASKS {
            let _ = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
        }
        assert_eq!(sched.task_count(), MAX_TASKS);
        assert_eq!(
            sched.spawn_task(Uid(1000), Gid(1000), space, fd_table),
            Err(Errno::Enomem)
        );
        sched.verify_invariants()?;

        let p1 = Pid(1);
        assert_eq!(sched.reap_exited(Some(p1)), Ok(None));
        assert_eq!(sched.reap_exited(Some(Pid(999))), Err(Errno::Echild));

        let (exited, _, _, _) = sched.sys_exit(7)?;
        assert_eq!(exited, p1);
        assert_eq!(sched.reap_exited(Some(p1)), Ok(Some((p1, 7))));
        assert_eq!(sched.reap_exited(Some(p1)), Err(Errno::Echild));
        assert_eq!(sched.task_count(), MAX_TASKS.saturating_sub(1));

        // Slot is freed and reusable.
        let (new_pid, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
        assert!(new_pid.0 > p1.0);
        assert_eq!(sched.task_count(), MAX_TASKS);
        sched.verify_invariants()?;

        // Exit p2 (status 2) and p3 (status 3), then reap any child in canonical PID order.
        let (exited_a, _, _, _) = sched.sys_exit(2)?;
        let (exited_b, _, _, _) = sched.sys_exit(3)?;
        let first = exited_a.0.min(exited_b.0);
        let second = exited_a.0.max(exited_b.0);
        assert_eq!(sched.reap_exited(None), Ok(Some((Pid(first), 2))));
        assert_eq!(sched.reap_exited(None), Ok(Some((Pid(second), 3))));
        assert_eq!(sched.reap_exited(None), Ok(None));
        sched.verify_invariants()?;

        // Drain all remaining tasks and confirm Echild on empty scheduler.
        while sched.current_task().is_some() {
            let _ = sched.sys_exit(0)?;
        }
        while let Ok(Some(_)) = sched.reap_exited(None) {}
        assert_eq!(sched.task_count(), 0);
        assert_eq!(sched.reap_exited(None), Err(Errno::Echild));
        Ok(())
    }

    #[test]
    fn nanosleep_deadline_wakeup_ordering_and_hash() -> Result<(), Errno> {
        let (space, fd_table) = make_handles()?;
        let mut sched = Scheduler::new();
        let (p1, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
        let (p2, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
        let (p3, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;

        assert_eq!(sched.sleep_until(Pid(999), 100), Err(Errno::Esrch));
        assert_eq!(sched.sleep_until(p1, 300)?, Some(p2));
        assert_eq!(sched.sleep_until(p2, 100)?, Some(p3));
        assert_eq!(sched.sleep_until(p3, 200)?, None);
        assert_eq!(sched.sleeping_count(), 3);
        assert_eq!(sched.runnable_count(), 0);
        sched.verify_invariants()?;

        let mut h1 = DeterministicHasher::new();
        sched.hash_state(&mut h1);
        let hash_before = h1.finish();

        // Changing a sleeping deadline must change hash_state output.
        let _ = sched.sleep_until(p1, 350)?;
        let mut h2 = DeterministicHasher::new();
        sched.hash_state(&mut h2);
        assert_ne!(hash_before, h2.finish());

        assert_eq!(sched.wake_due_tasks(50), 0);
        assert_eq!(sched.current_task().map(|t| t.pid), None);

        assert_eq!(sched.wake_due_tasks(150), 1);
        assert_eq!(sched.current_task().map(|t| t.pid), Some(p2));
        sched.verify_invariants()?;

        assert_eq!(sched.wake_due_tasks(250), 1);
        assert_eq!(sched.sleeping_count(), 1);
        sched.verify_invariants()?;

        assert_eq!(sched.wake_due_tasks(350), 1);
        assert_eq!(sched.sleeping_count(), 0);
        // Tie-break at equal vruntime selects p1.
        assert_eq!(sched.current_task().map(|t| t.pid), Some(p1));
        sched.verify_invariants()?;

        // Sleeping an exited task is rejected.
        let _ = sched.sys_exit(0)?;
        assert_eq!(sched.sleep_until(p1, 500), Err(Errno::Einval));
        Ok(())
    }

    #[test]
    fn verify_invariants_tie_breaking_and_monotonic_pid() -> Result<(), Errno> {
        let (space, fd_table) = make_handles()?;
        let mut sched = Scheduler::new();
        let (p1, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
        let (p2, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;
        let (p3, _) = sched.spawn_task(Uid(1000), Gid(1000), space, fd_table)?;

        assert_eq!(sched.current_task().map(|t| t.pid), Some(p1));
        sched.verify_invariants()?;

        assert_eq!(sched.sys_sched_yield(), Some(p2));
        assert_eq!(sched.sys_sched_yield(), Some(p3));
        // After all three yield equally, tie-break returns to p1.
        assert_eq!(sched.sys_sched_yield(), Some(p1));
        sched.verify_invariants()?;

        // Non-monotonic next_pid_num must fail invariant check.
        let saved_next = sched.next_pid_num;
        sched.next_pid_num = p3.0;
        assert_eq!(sched.verify_invariants(), Err(Errno::Einval));
        sched.next_pid_num = saved_next;
        sched.verify_invariants()?;

        // Violating (vruntime_ns, pid.0) minimality without rescheduling must fail.
        if let Some(curr_id) = sched.current
            && let Some(task) = sched.tasks.get_mut(curr_id)
        {
            task.vruntime_ns = task.vruntime_ns.saturating_add(YIELD_PENALTY_NS);
        }
        assert_eq!(sched.verify_invariants(), Err(Errno::Einval));

        // Re-scheduling restores strict minimality.
        let _ = sched.schedule();
        sched.verify_invariants()?;

        // Corrupted total_runnable_weight must fail invariant check.
        let saved_weight = sched.total_runnable_weight;
        sched.total_runnable_weight = saved_weight.saturating_add(1);
        assert_eq!(sched.verify_invariants(), Err(Errno::Einval));
        sched.total_runnable_weight = saved_weight;
        sched.verify_invariants()?;

        // Corrupted nice/weight mismatch must fail invariant check.
        if let Some(curr_id) = sched.current
            && let Some(task) = sched.tasks.get_mut(curr_id)
        {
            task.weight = 9999;
        }
        assert_eq!(sched.verify_invariants(), Err(Errno::Einval));
        if let Some(curr_id) = sched.current
            && let Some(task) = sched.tasks.get_mut(curr_id)
        {
            task.weight = nice_to_weight(task.nice);
        }
        sched.verify_invariants()?;

        // Stranded runnable task with current == None must fail.
        if let Some(curr_id) = sched.current
            && let Some(task) = sched.tasks.get_mut(curr_id)
        {
            task.state = TaskState::Runnable;
        }
        sched.current = None;
        assert_eq!(sched.verify_invariants(), Err(Errno::Einval));
        Ok(())
    }

    #[test]
    fn remove_task_cleans_up_and_full_arena_does_not_leak_pids() -> Result<(), Errno> {
        let mut mm = MemoryManager::new();
        let mut vfs = VfsState::new();
        let space_a = mm.create_space(Pid(1))?;
        let space_b = mm.create_space(Pid(2))?;
        let fd_a = vfs.create_fd_table()?;
        let fd_b = vfs.create_fd_table()?;

        let mut sched = Scheduler::new();
        let mut last_tid = None;
        for i in 0..MAX_TASKS {
            let (pid, tid) = sched.spawn_task(Uid(1000), Gid(1000), space_a, fd_a)?;
            assert_eq!(pid.0, u32::try_from(i).unwrap_or(0).saturating_add(1));
            last_tid = Some(tid);
        }
        let expected_next_pid = u32::try_from(MAX_TASKS).unwrap_or(0).saturating_add(1);

        // Full arena failure must NOT increment next_pid_num.
        assert_eq!(
            sched.spawn_task(Uid(1000), Gid(1000), space_a, fd_a),
            Err(Errno::Enomem)
        );
        assert_eq!(
            sched.spawn_task(Uid(1000), Gid(1000), space_a, fd_a),
            Err(Errno::Enomem)
        );

        // Removing a task frees the slot cleanly and updates runnable weight.
        let removed_tid = last_tid.ok_or(Errno::Esrch)?;
        let removed = sched.remove_task(removed_tid)?;
        assert_eq!(removed.pid.0, u32::try_from(MAX_TASKS).unwrap_or(0));
        assert_eq!(sched.remove_task(removed_tid).err(), Some(Errno::Esrch));
        sched.verify_invariants()?;

        // Next spawned task gets exact expected_next_pid (no PID gap from failed spawns).
        let (new_pid, new_tid) = sched.spawn_task(Uid(1000), Gid(1000), space_a, fd_a)?;
        assert_eq!(new_pid.0, expected_next_pid);

        // Changing address_space or fd_table must alter hash_state.
        let mut h1 = DeterministicHasher::new();
        sched.hash_state(&mut h1);
        let d1 = h1.finish();

        let _ = sched.remove_task(new_tid)?;
        let (_, new_tid2) = sched.spawn_task(Uid(1000), Gid(1000), space_b, fd_a)?;
        let mut h2 = DeterministicHasher::new();
        sched.hash_state(&mut h2);
        assert_ne!(d1, h2.finish());

        let _ = sched.remove_task(new_tid2)?;
        let _ = sched.spawn_task(Uid(1000), Gid(1000), space_b, fd_b)?;
        let mut h3 = DeterministicHasher::new();
        sched.hash_state(&mut h3);
        assert_ne!(h2.finish(), h3.finish());
        sched.verify_invariants()
    }
}
