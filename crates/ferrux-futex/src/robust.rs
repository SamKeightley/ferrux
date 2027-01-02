//! Linux robust futex lists (`set_robust_list` / `get_robust_list` / `exit_robust_list`).

use ferrux_types::{DeterministicHasher, Errno, Pid, VirtAddr};

use crate::{FutexKey, FutexTable};

/// Bit set in a futex word when waiters are blocked on it.
pub const FUTEX_WAITERS: u32 = 0x8000_0000;

/// Bit set in a futex word when its owning task died holding the lock.
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;

/// Mask extracting the owning thread ID from a futex word.
pub const FUTEX_TID_MASK: u32 = 0x3FFF_FFFF;

/// Maximum number of per-task robust list heads tracked.
pub const MAX_ROBUST_LISTS: usize = 32;

/// Maximum number of robust futex entries processed on task exit (`ROBUST_LIST_LIMIT`).
pub const ROBUST_LIST_LIMIT: usize = 2048;

/// Safe Rust representation of Linux `struct robust_list_head`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct RobustListHead {
    /// Pointer to first entry in the task's held robust futex list.
    pub list: VirtAddr,
    /// Byte offset from list entry address to the futex word.
    pub futex_offset: i64,
    /// Pointer to a futex being acquired/released during crash recovery.
    pub list_op_pending: VirtAddr,
}

/// Entry descriptor processed during deterministic `exit_robust_list` recovery.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct RobustFutexEntry {
    pub key: FutexKey,
    pub word: u32,
}

/// Outcome of handling a single held robust futex on task exit.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct RobustRecovery {
    pub key: FutexKey,
    pub new_word: u32,
    pub woken: usize,
}

/// Fixed-capacity table tracking per-PID `robust_list_head` registrations.
#[derive(Debug, Clone)]
pub struct RobustListTable {
    entries: [Option<(Pid, RobustListHead)>; MAX_ROBUST_LISTS],
    len: usize,
}

impl Default for RobustListTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RobustListTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_ROBUST_LISTS],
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

    /// Registers or updates the robust list head for `pid` (`set_robust_list(2)`).
    pub fn set_robust_list(&mut self, pid: Pid, head: RobustListHead) -> Result<(), Errno> {
        for slot in &mut self.entries {
            if let Some((owner, existing)) = slot
                && *owner == pid
            {
                *existing = head;
                return Ok(());
            }
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enomem)?;
        *slot = Some((pid, head));
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Queries the registered robust list head for `pid` (`get_robust_list(2)`).
    pub fn get_robust_list(&self, pid: Pid) -> Result<RobustListHead, Errno> {
        self.entries
            .iter()
            .flatten()
            .find(|(owner, _)| *owner == pid)
            .map(|(_, head)| *head)
            .ok_or(Errno::Esrch)
    }

    /// Removes the robust list registration for `pid`.
    pub fn remove(&mut self, pid: Pid) -> bool {
        for slot in &mut self.entries {
            if slot.is_some_and(|(owner, _)| owner == pid) {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return true;
            }
        }
        false
    }

    /// Executes Linux `exit_robust_list` recovery for `dying_pid`.
    ///
    /// For each entry held by `dying_pid` (up to `ROBUST_LIST_LIMIT`), clears the TID bits,
    /// sets `FUTEX_OWNER_DIED`, wakes one waiter in `futex_table` if `FUTEX_WAITERS` is set
    /// (or any waiter is blocked on the key), and writes recovery records into `out`.
    pub fn exit_robust_list(
        &mut self,
        dying_pid: Pid,
        held: &mut [RobustFutexEntry],
        futex_table: &mut FutexTable,
        out: &mut [RobustRecovery],
    ) -> Result<usize, Errno> {
        let _ = self.remove(dying_pid);
        let limit = held.len().min(ROBUST_LIST_LIMIT).min(out.len());
        let mut recovered = 0usize;

        for entry in held.iter_mut().take(limit) {
            if !entry.key.is_aligned() {
                return Err(Errno::Einval);
            }
            if (entry.word & FUTEX_TID_MASK) != dying_pid.0 {
                continue;
            }
            let waiters_flag = entry.word & FUTEX_WAITERS;
            let new_word = FUTEX_OWNER_DIED | waiters_flag;
            entry.word = new_word;

            let woken = if waiters_flag != 0 || futex_table.waiter_count(entry.key) > 0 {
                let mut pid_buf = [Pid(0); 1];
                futex_table.wake(entry.key, 1, &mut pid_buf)?
            } else {
                0
            };

            if let Some(dst) = out.get_mut(recovered) {
                *dst = RobustRecovery {
                    key: entry.key,
                    new_word,
                    woken,
                };
            }
            recovered = recovered.saturating_add(1);
        }

        Ok(recovered)
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::try_from(self.len).unwrap_or(0));
        let mut last_pid: Option<u32> = None;
        for _ in 0..self.len {
            let next = self
                .entries
                .iter()
                .flatten()
                .filter(|(p, _)| last_pid.is_none_or(|prev| p.0 > prev))
                .min_by_key(|(p, _)| p.0);
            let Some((pid, head)) = next else {
                break;
            };
            hasher.write_u32(pid.0);
            hasher.write_u64(head.list.0);
            hasher.write_u64(head.futex_offset as u64);
            hasher.write_u64(head.list_op_pending.0);
            last_pid = Some(pid.0);
        }
    }
}
