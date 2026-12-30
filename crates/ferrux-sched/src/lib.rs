#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_mm::AddressSpace;
use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, Gid, Pid, Uid};
use ferrux_vfs::FdTable;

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
    pub address_space: GenId<AddressSpace>,
    pub fd_table: GenId<FdTable>,
}

/// Deterministic Virtual-Runtime Scheduler (`kernel/sched/`).
/// Always selects the runnable task with minimum `(vruntime_ns, pid.0)` — 100% deterministic.
#[derive(Debug)]
pub struct Scheduler {
    tasks: Arena<Task, MAX_TASKS>,
    next_pid_num: u32,
    current: Option<GenId<Task>>,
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
        }
    }

    pub fn spawn_task(
        &mut self,
        uid: Uid,
        gid: Gid,
        address_space: GenId<AddressSpace>,
        fd_table: GenId<FdTable>,
    ) -> Result<(Pid, GenId<Task>), Errno> {
        let pid = Pid(self.next_pid_num);
        self.next_pid_num = self.next_pid_num.checked_add(1).ok_or(Errno::Eoverflow)?;
        let min_vruntime = self
            .tasks
            .iter()
            .filter(|(_, t)| matches!(t.state, TaskState::Runnable | TaskState::Running))
            .map(|(_, t)| t.vruntime_ns)
            .min()
            .unwrap_or(0);

        let task_id = self.tasks.insert(Task {
            pid,
            uid,
            gid,
            state: TaskState::Runnable,
            vruntime_ns: min_vruntime,
            address_space,
            fd_table,
        })?;

        if self.current.is_none() {
            self.schedule();
        }
        Ok((pid, task_id))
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

    /// Charges deterministic execution cost to the active task and re-evaluates canonical priority.
    pub fn account_and_reschedule(&mut self, delta_ns: u64) -> Option<Pid> {
        if let Some(curr_id) = self.current
            && let Some(task) = self.tasks.get_mut(curr_id)
        {
            task.vruntime_ns = task.vruntime_ns.saturating_add(delta_ns);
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
        let (exited_pid, mm_id, fd_id) = {
            let task = self.tasks.get_mut(curr_id).ok_or(Errno::Esrch)?;
            task.state = TaskState::Exited(status);
            (task.pid, task.address_space, task.fd_table)
        };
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
                        TaskState::Runnable | TaskState::Running | TaskState::Sleeping { .. } => None,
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
        if let Some(task) = self.tasks.get_mut(task_id) {
            task.state = TaskState::Sleeping { wake_at_ns };
        }
        if was_current {
            self.current = None;
            Ok(self.schedule())
        } else {
            Ok(self.current_task().map(|t| t.pid))
        }
    }

    /// Wakes all sleeping tasks with `wake_at_ns <= now_ns` in canonical `(wake_at_ns, pid.0)` order,
    /// clamping each woken task's `vruntime_ns` up to the current minimum runnable virtual runtime to
    /// prevent starvation, then rescheduling so strict `(vruntime_ns, pid.0)` minimality holds.
    pub fn wake_due_tasks(&mut self, now_ns: u64) -> usize {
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

        let min_vruntime = self
            .tasks
            .iter()
            .filter(|(_, t)| matches!(t.state, TaskState::Runnable | TaskState::Running))
            .map(|(_, t)| t.vruntime_ns)
            .min()
            .unwrap_or(0);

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
                woken = woken.saturating_add(1);
            }
            remaining = remaining.saturating_sub(1);
        }

        if woken > 0 {
            let _ = self.schedule();
        }
        woken
    }

    /// Selects the runnable task minimizing `(vruntime_ns, pid.0)`.
    pub fn schedule(&mut self) -> Option<Pid> {
        if let Some(curr_id) = self.current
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

    /// Formal invariant check:
    /// 1. `next_pid_num` is strictly positive and greater than every task's `pid.0`.
    /// 2. At most one `Running` task exists, and `self.current` matches it.
    /// 3. If `self.current` is `Some`, its `(vruntime_ns, pid.0)` is strictly minimal among all
    ///    `Runnable` / `Running` tasks.
    /// 4. If `self.current` is `None`, no `Running` or `Runnable` task exists.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.next_pid_num == 0 {
            return Err(Errno::Einval);
        }

        let mut running_count: usize = 0;
        let mut runnable_count: usize = 0;
        for (_, t) in self.tasks.iter() {
            if t.pid.0 == 0 || t.pid.0 >= self.next_pid_num {
                return Err(Errno::Einval);
            }
            match t.state {
                TaskState::Running => running_count = running_count.saturating_add(1),
                TaskState::Runnable => runnable_count = runnable_count.saturating_add(1),
                TaskState::Sleeping { .. } | TaskState::Exited(_) => {}
            }
        }

        if running_count > 1 {
            return Err(Errno::Einval);
        }

        if let Some(curr_id) = self.current {
            let curr = self.tasks.get(curr_id).ok_or(Errno::Esrch)?;
            if curr.state != TaskState::Running {
                return Err(Errno::Einval);
            }
            let curr_key = (curr.vruntime_ns, curr.pid.0);
            for (other_id, other) in self.tasks.iter() {
                if other_id != curr_id
                    && matches!(other.state, TaskState::Runnable | TaskState::Running)
                    && (other.vruntime_ns, other.pid.0) <= curr_key
                {
                    return Err(Errno::Einval);
                }
            }
        } else if running_count != 0 || runnable_count != 0 {
            return Err(Errno::Einval);
        }

        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.next_pid_num);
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
}
