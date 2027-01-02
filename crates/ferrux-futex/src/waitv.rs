use ferrux_types::{Errno, Pid};

use crate::FutexKey;

/// Maximum number of futex words accepted in a single `futex_waitv` call.
pub const FUTEX_WAITV_MAX: usize = 16;

/// Maximum concurrent multi-futex waiters tracked by [`WaitvTable`].
pub const MAX_WAITV_GROUPS: usize = 32;

/// Descriptor for a single futex word passed to `futex_waitv`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct FutexWaitvEntry {
    pub key: FutexKey,
    pub current_val: u32,
    pub expected_val: u32,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct WaitvGroup {
    pid: Pid,
    seq: u64,
    keys: [Option<FutexKey>; FUTEX_WAITV_MAX],
    key_count: usize,
}

/// Deterministic `#![no_std]` multi-futex wait table (`kernel/futex/syscalls.c` `futex_waitv`).
///
/// Allows a single task to block on up to [`FUTEX_WAITV_MAX`] futex keys simultaneously and wake
/// exactly once when any watched key is signalled, tearing down all sibling subscriptions atomically.
#[derive(Debug, Clone)]
pub struct WaitvTable {
    groups: [Option<WaitvGroup>; MAX_WAITV_GROUPS],
    next_seq: u64,
    len: usize,
}

impl Default for WaitvTable {
    fn default() -> Self {
        Self::new()
    }
}

impl WaitvTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            groups: [None; MAX_WAITV_GROUPS],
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

    /// Registers `pid` as waiting on all entries in `entries`.
    ///
    /// - Returns `Err(Errno::Einval)` if `entries` is empty, exceeds [`FUTEX_WAITV_MAX`], contains
    ///   an unaligned key, or `pid` is already waiting.
    /// - Returns `Err(Errno::Eagain)` if any entry has `current_val != expected_val`, without
    ///   enqueueing `pid`.
    pub fn waitv(&mut self, pid: Pid, entries: &[FutexWaitvEntry]) -> Result<(), Errno> {
        if entries.is_empty() || entries.len() > FUTEX_WAITV_MAX {
            return Err(Errno::Einval);
        }
        if self.groups.iter().flatten().any(|g| g.pid == pid) {
            return Err(Errno::Einval);
        }
        for entry in entries {
            if !entry.key.is_aligned() {
                return Err(Errno::Einval);
            }
            if entry.current_val != entry.expected_val {
                return Err(Errno::Eagain);
            }
        }

        let seq = self.next_seq;
        let next = self.next_seq.checked_add(1).ok_or(Errno::Eoverflow)?;
        let slot = self
            .groups
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enomem)?;

        let mut keys = [None; FUTEX_WAITV_MAX];
        for (dst, entry) in keys.iter_mut().zip(entries.iter()) {
            *dst = Some(entry.key);
        }

        *slot = Some(WaitvGroup {
            pid,
            seq,
            keys,
            key_count: entries.len(),
        });
        self.next_seq = next;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Wakes up to `max_wake` tasks waiting on `key` (in FIFO sequence order), atomically removing
    /// all other key subscriptions belonging to each woken task.
    pub fn wake_key(
        &mut self,
        key: FutexKey,
        max_wake: usize,
        out: &mut [Pid],
    ) -> Result<usize, Errno> {
        if !key.is_aligned() {
            return Err(Errno::Einval);
        }
        let limit = max_wake.min(out.len());
        let mut woken = 0usize;

        while woken < limit {
            let best_idx = self
                .groups
                .iter()
                .enumerate()
                .filter_map(|(idx, slot)| {
                    let g = slot.as_ref()?;
                    let matches = g.keys.iter().flatten().any(|k| *k == key);
                    matches.then_some((idx, g.seq))
                })
                .min_by_key(|&(_, seq)| seq)
                .map(|(idx, _)| idx);

            let Some(idx) = best_idx else {
                break;
            };
            let Some(slot) = self.groups.get_mut(idx) else {
                break;
            };
            let Some(group) = slot.take() else {
                break;
            };
            self.len = self.len.saturating_sub(1);
            if let Some(dst) = out.get_mut(woken) {
                *dst = group.pid;
            }
            woken = woken.saturating_add(1);
        }

        Ok(woken)
    }

    /// Cancels a multi-futex wait registered by `pid`.
    pub fn cancel(&mut self, pid: Pid) -> bool {
        for slot in &mut self.groups {
            if slot.as_ref().is_some_and(|g| g.pid == pid) {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return true;
            }
        }
        false
    }

    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut live: usize = 0;
        for (i, slot) in self.groups.iter().enumerate() {
            let Some(g) = slot.as_ref() else {
                continue;
            };
            live = live.saturating_add(1);
            if g.seq == 0
                || g.seq >= self.next_seq
                || g.key_count == 0
                || g.key_count > FUTEX_WAITV_MAX
            {
                return Err(Errno::Einval);
            }
            let actual_keys = g.keys.iter().flatten().count();
            if actual_keys != g.key_count {
                return Err(Errno::Einval);
            }
            for k in g.keys.iter().flatten() {
                if !k.is_aligned() {
                    return Err(Errno::Einval);
                }
            }
            for other in self.groups.iter().skip(i.saturating_add(1)).flatten() {
                if other.pid == g.pid || other.seq == g.seq {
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
