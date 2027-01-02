//! Priority-Inheritance (PI) futex state (`FUTEX_LOCK_PI`, `FUTEX_UNLOCK_PI`, `FUTEX_TRYLOCK_PI`).

use ferrux_types::{DeterministicHasher, Errno, Pid};

use crate::FutexKey;

/// Maximum number of distinct PI futexes tracked concurrently.
pub const MAX_PI_FUTEXES: usize = 32;

/// Maximum number of waiters tracked per PI futex.
pub const MAX_PI_WAITERS: usize = 16;

/// Single waiter blocked on a PI futex. Lower numeric `prio` represents higher urgency.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PiWaiter {
    pub pid: Pid,
    pub prio: i32,
    pub seq: u64,
}

/// Ownership and priority-inheritance state for a single PI futex key.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PiFutex {
    pub key: FutexKey,
    pub owner: Pid,
    pub owner_base_prio: i32,
    pub owner_effective_prio: i32,
    waiters: [Option<PiWaiter>; MAX_PI_WAITERS],
    waiter_len: usize,
}

impl PiFutex {
    #[must_use]
    pub const fn new(key: FutexKey, owner: Pid, owner_base_prio: i32) -> Self {
        Self {
            key,
            owner,
            owner_base_prio,
            owner_effective_prio: owner_base_prio,
            waiters: [None; MAX_PI_WAITERS],
            waiter_len: 0,
        }
    }

    #[must_use]
    pub const fn waiter_count(&self) -> usize {
        self.waiter_len
    }

    fn recompute_effective_prio(&mut self) {
        let mut best = self.owner_base_prio;
        for w in self.waiters.iter().flatten() {
            if w.prio < best {
                best = w.prio;
            }
        }
        self.owner_effective_prio = best;
    }

    fn pop_highest_priority_waiter(&mut self) -> Option<PiWaiter> {
        let (best_idx, _) = self
            .waiters
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| (*slot).map(|w| (i, w)))
            .min_by_key(|&(_, w)| (w.prio, w.seq))?;
        let removed = self.waiters.get_mut(best_idx)?.take()?;
        self.waiter_len = self.waiter_len.saturating_sub(1);
        Some(removed)
    }
}

/// Deterministic table implementing Linux PI futex ownership and priority boosting.
#[derive(Debug, Clone)]
pub struct PiFutexTable {
    entries: [Option<PiFutex>; MAX_PI_FUTEXES],
    next_seq: u64,
    len: usize,
}

impl Default for PiFutexTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PiFutexTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_PI_FUTEXES],
            next_seq: 1,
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

    #[must_use]
    pub fn get(&self, key: FutexKey) -> Option<&PiFutex> {
        self.entries.iter().flatten().find(|p| p.key == key)
    }

    /// Implements `FUTEX_TRYLOCK_PI`: acquires immediately if unowned, else returns `Errno::Eagain`.
    /// Rejects unaligned keys (`Einval`) and self-deadlock (`Ebusy`).
    pub fn trylock_pi(&mut self, key: FutexKey, pid: Pid, prio: i32) -> Result<(), Errno> {
        if !key.is_aligned() {
            return Err(Errno::Einval);
        }
        if let Some(pi) = self.entries.iter().flatten().find(|p| p.key == key) {
            if pi.owner == pid {
                return Err(Errno::Ebusy);
            }
            return Err(Errno::Eagain);
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enomem)?;
        *slot = Some(PiFutex::new(key, pid, prio));
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Implements `FUTEX_LOCK_PI`:
    /// - Returns `Ok(None)` if acquired immediately.
    /// - Returns `Ok(Some(boosted_owner_prio))` if queued as a waiter and owner's effective
    ///   priority was updated.
    /// - Rejects self-deadlock with `Errno::Ebusy`.
    pub fn lock_pi(&mut self, key: FutexKey, pid: Pid, prio: i32) -> Result<Option<i32>, Errno> {
        if !key.is_aligned() {
            return Err(Errno::Einval);
        }
        if let Some(pi) = self.entries.iter_mut().flatten().find(|p| p.key == key) {
            if pi.owner == pid {
                return Err(Errno::Ebusy);
            }
            if pi.waiters.iter().flatten().any(|w| w.pid == pid) {
                return Err(Errno::Einval);
            }
            let seq = self.next_seq;
            let next = self.next_seq.checked_add(1).ok_or(Errno::Eoverflow)?;
            let w_slot = pi
                .waiters
                .iter_mut()
                .find(|s| s.is_none())
                .ok_or(Errno::Enomem)?;
            *w_slot = Some(PiWaiter { pid, prio, seq });
            pi.waiter_len = pi.waiter_len.saturating_add(1);
            self.next_seq = next;
            pi.recompute_effective_prio();
            return Ok(Some(pi.owner_effective_prio));
        }

        let slot = self
            .entries
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enomem)?;
        *slot = Some(PiFutex::new(key, pid, prio));
        self.len = self.len.saturating_add(1);
        Ok(None)
    }

    /// Implements `FUTEX_UNLOCK_PI`: transfers ownership to the highest-priority (tie-break FIFO)
    /// waiter if any exist, returning `Ok(Some(new_owner_pid))`. Otherwise releases the lock and
    /// returns `Ok(None)`. Rejects non-owner unlock with `Errno::Eperm`.
    pub fn unlock_pi(&mut self, key: FutexKey, caller: Pid) -> Result<Option<Pid>, Errno> {
        if !key.is_aligned() {
            return Err(Errno::Einval);
        }
        let idx = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|p| p.key == key))
            .ok_or(Errno::Eperm)?;
        let pi = self
            .entries
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Eperm)?;
        if pi.owner != caller {
            return Err(Errno::Eperm);
        }

        if let Some(next_owner) = pi.pop_highest_priority_waiter() {
            pi.owner = next_owner.pid;
            pi.owner_base_prio = next_owner.prio;
            pi.recompute_effective_prio();
            Ok(Some(next_owner.pid))
        } else {
            if let Some(slot) = self.entries.get_mut(idx) {
                *slot = None;
            }
            self.len = self.len.saturating_sub(1);
            Ok(None)
        }
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.next_seq);
        hasher.write_u32(u32::try_from(self.len).unwrap_or(0));
        for pi in self.entries.iter().flatten() {
            hasher.write_u32(pi.owner.0);
            hasher.write_u32(pi.owner_base_prio as u32);
            hasher.write_u32(pi.owner_effective_prio as u32);
            hasher.write_u32(u32::try_from(pi.waiter_len).unwrap_or(0));
        }
    }
}
