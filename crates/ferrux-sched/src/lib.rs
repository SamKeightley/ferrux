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

    /// Formal invariant check: at most one `Running` task exists, and `self.current` matches it.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let running_count = self
            .tasks
            .iter()
            .filter(|(_, t)| t.state == TaskState::Running)
            .count();
        if running_count > 1 {
            return Err(Errno::Einval);
        }
        if let Some(curr_id) = self.current {
            let task = self.tasks.get(curr_id).ok_or(Errno::Esrch)?;
            if task.state != TaskState::Running {
                return Err(Errno::Einval);
            }
        } else if running_count != 0 {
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
            }
        }
    }
}
