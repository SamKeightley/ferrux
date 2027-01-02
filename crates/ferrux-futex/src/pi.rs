use ferrux_types::{Errno, Pid};

use crate::FutexKey;

/// Maximum number of concurrently tracked priority-inheritance futex locks.
pub const MAX_PI_FUTEXES: usize = 16;

/// Maximum number of waiters blocked across all PI futex locks.
pub const MAX_PI_WAITERS: usize = 64;

/// State of a single priority-inheritance futex word (`kernel/futex/pi.c`).
///
/// Priority ordering follows Linux scheduling convention: numerically lower `prio` means higher
/// urgency (e.g. `0` is highest priority, `255` is lowest).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PiFutexLock {
    pub key: FutexKey,
    pub owner: Pid,
    pub owner_base_prio: u8,
    pub boosted_prio: u8,
}

/// A waiter blocked on a PI futex lock.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PiWaiter {
    pub key: FutexKey,
    pub pid: Pid,
    pub prio: u8,
    pub seq: u64,
}

/// Outcome of `FUTEX_LOCK_PI`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PiLockOutcome {
    /// Lock was uncontended and is now owned by the caller.
    Acquired,
    /// Lock is held by `owner`; caller is queued and owner's effective priority is `boosted_owner_prio`.
    Blocked {
        owner: Pid,
        boosted_owner_prio: u8,
    },
}

/// Deterministic `#![no_std]` Priority-Inheritance futex manager (`kernel/futex/pi.c`).
#[derive(Debug, Clone)]
pub struct PiFutexTable {
    locks: [Option<PiFutexLock>; MAX_PI_FUTEXES],
    waiters: [Option<PiWaiter>; MAX_PI_WAITERS],
    next_seq: u64,
    lock_len: usize,
    waiter_len: usize,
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
            locks: [None; MAX_PI_FUTEXES],
            waiters: [None; MAX_PI_WAITERS],
            next_seq: 1,
            lock_len: 0,
            waiter_len: 0,
        }
    }

    #[must_use]
    pub const fn lock_count(&self) -> usize {
        self.lock_len
    }

    #[must_use]
    pub const fn waiter_count(&self) -> usize {
        self.waiter_len
    }

    #[must_use]
    pub fn owner_of(&self, key: FutexKey) -> Option<Pid> {
        self.locks
            .iter()
            .flatten()
            .find_map(|l| (l.key == key).then_some(l.owner))
    }

    #[must_use]
    pub fn effective_owner_prio(&self, key: FutexKey) -> Option<u8> {
        self.locks
            .iter()
            .flatten()
            .find_map(|l| (l.key == key).then_some(l.boosted_prio))
    }

    /// Implements `FUTEX_LOCK_PI` with deterministic priority inheritance.
    ///
    /// - Returns `Err(Errno::Einval)` for unaligned keys or duplicate waiters.
    /// - Returns `Err(Errno::Ebusy)` if `pid` already owns `key`.
    /// - Boosts the current owner's `boosted_prio` if `prio < owner.boosted_prio`.
    pub fn lock_pi(
        &mut self,
        key: FutexKey,
        pid: Pid,
        prio: u8,
    ) -> Result<PiLockOutcome, Errno> {
        if !key.is_aligned() {
            return Err(Errno::Einval);
        }
        if self.waiters.iter().flatten().any(|w| w.pid == pid) {
            return Err(Errno::Einval);
        }

        if let Some(lock_idx) = self.find_lock_idx(key) {
            let (owner, current_boosted) = {
                let lock = self.locks.get(lock_idx).and_then(|s| *s).ok_or(Errno::Esrch)?;
                if lock.owner == pid {
                    return Err(Errno::Ebusy);
                }
                (lock.owner, lock.boosted_prio)
            };

            let seq = self.next_seq;
            let next = self.next_seq.checked_add(1).ok_or(Errno::Eoverflow)?;
            let slot = self
                .waiters
                .iter_mut()
                .find(|s| s.is_none())
                .ok_or(Errno::Enomem)?;
            *slot = Some(PiWaiter {
                key,
                pid,
                prio,
                seq,
            });
            self.next_seq = next;
            self.waiter_len = self.waiter_len.saturating_add(1);

            let new_boosted = current_boosted.min(prio);
            if let Some(Some(lock)) = self.locks.get_mut(lock_idx) {
                lock.boosted_prio = new_boosted;
            }
            return Ok(PiLockOutcome::Blocked {
                owner,
                boosted_owner_prio: new_boosted,
            });
        }

        let slot = self
            .locks
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enomem)?;
        *slot = Some(PiFutexLock {
            key,
            owner: pid,
            owner_base_prio: prio,
            boosted_prio: prio,
        });
        self.lock_len = self.lock_len.saturating_add(1);
        Ok(PiLockOutcome::Acquired)
    }

    /// Implements `FUTEX_UNLOCK_PI`: releases `key` if held by `owner`, transferring ownership
    /// to the highest-priority waiter (minimizing `(prio, seq)`) and recomputing its boosted
    /// priority from any remaining waiters.
    ///
    /// Returns `Ok(Some((new_owner, effective_prio)))` if ownership transferred, or `Ok(None)`
    /// if no waiters remained and the lock is now free.
    pub fn unlock_pi(
        &mut self,
        key: FutexKey,
        owner: Pid,
    ) -> Result<Option<(Pid, u8)>, Errno> {
        if !key.is_aligned() {
            return Err(Errno::Einval);
        }
        let lock_idx = self.find_lock_idx(key).ok_or(Errno::Eperm)?;
        let lock_owner = self
            .locks
            .get(lock_idx)
            .and_then(|s| *s)
            .ok_or(Errno::Eperm)?
            .owner;
        if lock_owner != owner {
            return Err(Errno::Eperm);
        }

        let best_waiter_idx = self.find_highest_prio_waiter_idx(key);
        let Some(waiter_idx) = best_waiter_idx else {
            if let Some(slot) = self.locks.get_mut(lock_idx) {
                *slot = None;
                self.lock_len = self.lock_len.saturating_sub(1);
            }
            return Ok(None);
        };

        let next_owner = {
            let slot = self.waiters.get_mut(waiter_idx).ok_or(Errno::Esrch)?;
            let waiter = slot.take().ok_or(Errno::Esrch)?;
            self.waiter_len = self.waiter_len.saturating_sub(1);
            waiter
        };

        let min_remaining_prio = self
            .waiters
            .iter()
            .flatten()
            .filter(|w| w.key == key)
            .map(|w| w.prio)
            .min()
            .unwrap_or(next_owner.prio);
        let effective_prio = next_owner.prio.min(min_remaining_prio);

        if let Some(Some(lock)) = self.locks.get_mut(lock_idx) {
            lock.owner = next_owner.pid;
            lock.owner_base_prio = next_owner.prio;
            lock.boosted_prio = effective_prio;
        }
        Ok(Some((next_owner.pid, effective_prio)))
    }

    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut live_locks: usize = 0;
        for (i, lock_opt) in self.locks.iter().enumerate() {
            let Some(lock) = lock_opt else {
                continue;
            };
            live_locks = live_locks.saturating_add(1);
            if !lock.key.is_aligned() || lock.boosted_prio > lock.owner_base_prio {
                return Err(Errno::Einval);
            }
            let min_waiter = self
                .waiters
                .iter()
                .flatten()
                .filter(|w| w.key == lock.key)
                .map(|w| w.prio)
                .min()
                .unwrap_or(lock.owner_base_prio);
            if lock.boosted_prio != lock.owner_base_prio.min(min_waiter) {
                return Err(Errno::Einval);
            }
            for other in self.locks.iter().skip(i.saturating_add(1)).flatten() {
                if other.key == lock.key {
                    return Err(Errno::Einval);
                }
            }
        }
        if live_locks != self.lock_len {
            return Err(Errno::Einval);
        }

        let mut live_waiters: usize = 0;
        for (i, w_opt) in self.waiters.iter().enumerate() {
            let Some(w) = w_opt else {
                continue;
            };
            live_waiters = live_waiters.saturating_add(1);
            if !w.key.is_aligned() || w.seq == 0 || w.seq >= self.next_seq {
                return Err(Errno::Einval);
            }
            if self.find_lock_idx(w.key).is_none() {
                return Err(Errno::Einval);
            }
            for other in self.waiters.iter().skip(i.saturating_add(1)).flatten() {
                if other.pid == w.pid || other.seq == w.seq {
                    return Err(Errno::Einval);
                }
            }
        }
        if live_waiters != self.waiter_len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    fn find_lock_idx(&self, key: FutexKey) -> Option<usize> {
        self.locks
            .iter()
            .enumerate()
            .find_map(|(idx, slot)| slot.is_some_and(|l| l.key == key).then_some(idx))
    }

    fn find_highest_prio_waiter_idx(&self, key: FutexKey) -> Option<usize> {
        self.waiters
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                let w = (*slot)?;
                (w.key == key).then_some((idx, (w.prio, w.seq)))
            })
            .min_by_key(|&(_, order)| order)
            .map(|(idx, _)| idx)
    }
}
