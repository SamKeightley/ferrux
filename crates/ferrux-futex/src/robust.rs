use ferrux_types::{Errno, Pid, VirtAddr};

use crate::{FUTEX_ALIGN_MASK, FutexKey, FutexTable, is_valid_user_futex_addr};

/// Linux robust futex flag indicating that a waiter is sleeping on this futex word.
pub const FUTEX_WAITERS: u32 = 0x8000_0000;

/// Linux robust futex flag set by the kernel when the owning thread exits without unlocking.
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;

/// Mask extracting the owning TID/PID from a robust futex word.
pub const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

/// Linux upper bound on robust list entries walked during task exit (`ROBUST_LIST_LIMIT`).
pub const ROBUST_LIST_LIMIT: usize = 2048;

/// Maximum number of per-task robust list heads tracked by [`RobustListRegistry`].
pub const MAX_ROBUST_OWNERS: usize = 64;

/// Safe Rust representation of Linux `struct robust_list_head`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RobustListHead {
    pub head_addr: VirtAddr,
    pub futex_offset: i64,
    pub pending_addr: Option<VirtAddr>,
}

impl RobustListHead {
    pub const fn new(
        head_addr: VirtAddr,
        futex_offset: i64,
        pending_addr: Option<VirtAddr>,
    ) -> Result<Self, Errno> {
        if (head_addr.0 & FUTEX_ALIGN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if !is_valid_user_futex_addr(head_addr) {
            return Err(Errno::Efault);
        }
        if let Some(pending) = pending_addr {
            if (pending.0 & FUTEX_ALIGN_MASK) != 0 {
                return Err(Errno::Einval);
            }
            if !is_valid_user_futex_addr(pending) {
                return Err(Errno::Efault);
            }
        }
        Ok(Self {
            head_addr,
            futex_offset,
            pending_addr,
        })
    }
}

/// Snapshot of a held robust futex word walked on owner exit.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RobustListEntry {
    pub key: FutexKey,
    pub word: u32,
}

/// Deterministic summary produced by [`RobustListRegistry::exit_robust_list`].
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct RobustExitReport {
    pub entries_processed: usize,
    pub owner_died_marked: usize,
    pub waiters_woken: usize,
    pub truncated: bool,
}

/// Fixed-capacity registry of per-process robust futex list heads (`set_robust_list` / `get_robust_list`).
#[derive(Debug, Clone)]
pub struct RobustListRegistry {
    slots: [Option<(Pid, RobustListHead)>; MAX_ROBUST_OWNERS],
    len: usize,
}

impl Default for RobustListRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl RobustListRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_ROBUST_OWNERS],
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Registers or updates the robust list head for `pid` (`sys_set_robust_list`).
    pub fn set_robust_list(&mut self, pid: Pid, head: RobustListHead) -> Result<(), Errno> {
        let _ = RobustListHead::new(head.head_addr, head.futex_offset, head.pending_addr)?;
        for slot in &mut self.slots {
            if let Some((existing_pid, existing_head)) = slot
                && *existing_pid == pid
            {
                *existing_head = head;
                return Ok(());
            }
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enomem)?;
        *slot = Some((pid, head));
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Looks up the registered robust list head for `pid` (`sys_get_robust_list`).
    #[must_use]
    pub fn get_robust_list(&self, pid: Pid) -> Option<RobustListHead> {
        self.slots
            .iter()
            .flatten()
            .find_map(|&(p, h)| (p == pid).then_some(h))
    }

    /// Removes `pid`'s robust list registration without walking entries.
    pub fn clear(&mut self, pid: Pid) -> bool {
        for slot in &mut self.slots {
            if slot.is_some_and(|(p, _)| p == pid) {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return true;
            }
        }
        false
    }

    /// Handles Linux `exit_robust_list()` semantics for exiting task `owner`:
    /// - Walks up to [`ROBUST_LIST_LIMIT`] entries owned by `owner`.
    /// - For each entry whose `word & FUTEX_TID_MASK == owner.0`, clears the TID, sets
    ///   [`FUTEX_OWNER_DIED`], and wakes one waiter from `futex_table` if [`FUTEX_WAITERS`] is set
    ///   or waiters are queued on that key.
    /// - Clears `owner`'s registration from the registry.
    pub fn exit_robust_list(
        &mut self,
        owner: Pid,
        entries: &mut [RobustListEntry],
        futex_table: &mut FutexTable,
        woken_out: &mut [Pid],
    ) -> Result<RobustExitReport, Errno> {
        let _ = self.clear(owner);
        let mut report = RobustExitReport::default();

        for entry in entries.iter_mut() {
            if report.entries_processed >= ROBUST_LIST_LIMIT {
                report.truncated = true;
                break;
            }
            entry.key.validate()?;
            report.entries_processed = report.entries_processed.saturating_add(1);

            let word_tid = entry.word & FUTEX_TID_MASK;
            if word_tid != (owner.0 & FUTEX_TID_MASK) {
                continue;
            }

            let had_waiters_flag = (entry.word & FUTEX_WAITERS) != 0;
            let has_queued_waiters = futex_table.waiter_count(entry.key) > 0;
            let remaining_flag = if had_waiters_flag && has_queued_waiters {
                FUTEX_WAITERS
            } else {
                0
            };
            entry.word = FUTEX_OWNER_DIED | remaining_flag;
            report.owner_died_marked = report.owner_died_marked.saturating_add(1);

            if (had_waiters_flag || has_queued_waiters)
                && let Some(dst) = woken_out.get_mut(report.waiters_woken..)
                && !dst.is_empty()
            {
                let woken = futex_table.wake(entry.key, 1, dst)?;
                report.waiters_woken = report.waiters_woken.saturating_add(woken);
            }
        }

        Ok(report)
    }

    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut live: usize = 0;
        for (i, entry) in self.slots.iter().enumerate() {
            let Some((pid, head)) = entry else {
                continue;
            };
            live = live.saturating_add(1);
            if !is_valid_user_futex_addr(head.head_addr) {
                return Err(Errno::Einval);
            }
            if let Some(pending) = head.pending_addr
                && !is_valid_user_futex_addr(pending)
            {
                return Err(Errno::Einval);
            }
            for (other_pid, _) in self.slots.iter().skip(i.saturating_add(1)).flatten() {
                if *other_pid == *pid {
                    return Err(Errno::Einval);
                }
            }
        }
        if live != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}
