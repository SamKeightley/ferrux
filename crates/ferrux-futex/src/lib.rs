#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod pi;
pub mod robust;
pub mod waitv;

use ferrux_types::{DeterministicHasher, Errno, Pid, VirtAddr};

pub use pi::{MAX_PI_FUTEXES, MAX_PI_WAITERS, PiFutexLock, PiFutexTable, PiLockOutcome, PiWaiter};
pub use robust::{
    FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS, MAX_ROBUST_OWNERS, ROBUST_LIST_LIMIT,
    RobustExitReport, RobustListEntry, RobustListHead, RobustListRegistry,
};
pub use waitv::{FUTEX_WAITV_MAX, FutexWaitvEntry, MAX_WAITV_GROUPS, WaitvTable};

/// Fixed capacity of the deterministic futex wait-queue table.
pub const MAX_WAITERS: usize = 64;

/// Canonical alignment requirement for Linux 32-bit futex words (`u32`).
pub const FUTEX_ALIGN_MASK: u64 = 3;

/// Exclusive upper bound of canonical 4-level x86_64 user-space virtual addresses.
pub const USER_ADDR_LIMIT: u64 = 0x0000_8000_0000_0000;

/// Opaque identifier for a virtual address space (`mm_struct` identity).
///
/// Threads sharing an address space share the same [`AddressSpaceId`] so private
/// futexes synchronize across threads of the same process while remaining isolated
/// from other processes even at identical virtual addresses.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddressSpaceId(pub u64);

/// Returns `true` if `addr` is a non-null, 4-byte aligned, canonical user-space
/// address suitable for a 32-bit futex word.
#[must_use]
pub const fn is_valid_user_futex_addr(addr: VirtAddr) -> bool {
    if addr.0 == 0 || (addr.0 & FUTEX_ALIGN_MASK) != 0 {
        return false;
    }
    match addr.0.checked_add(4) {
        Some(end) => end <= USER_ADDR_LIMIT,
        None => false,
    }
}

/// Canonical identity of a Linux futex word (`union futex_key` safe replacement).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FutexKey {
    /// Process-private futex keyed by owning address space and virtual address.
    Private { mm: AddressSpaceId, addr: VirtAddr },
    /// Shared futex keyed by backing object/inode identifier and byte offset.
    Shared { object_id: u64, offset: u64 },
}

impl FutexKey {
    /// Constructs a process-private futex key scoped to an explicit [`AddressSpaceId`].
    #[must_use]
    pub const fn private_mm(mm: AddressSpaceId, addr: VirtAddr) -> Self {
        Self::Private { mm, addr }
    }

    /// Constructs a process-private futex key derived from `pid` (backwards-compatible
    /// single-address-space convenience wrapper around [`Self::private_mm`]).
    #[must_use]
    pub const fn private(pid: Pid, addr: VirtAddr) -> Self {
        Self::Private {
            mm: AddressSpaceId(pid.0 as u64),
            addr,
        }
    }

    /// Constructs a shared futex key.
    #[must_use]
    pub const fn shared(object_id: u64, offset: u64) -> Self {
        Self::Shared { object_id, offset }
    }

    /// Returns `true` if the futex address/offset is naturally aligned to 4 bytes.
    #[must_use]
    pub const fn is_aligned(self) -> bool {
        match self {
            Self::Private { addr, .. } => (addr.0 & FUTEX_ALIGN_MASK) == 0,
            Self::Shared { offset, .. } => (offset & FUTEX_ALIGN_MASK) == 0,
        }
    }

    /// Returns `true` if a private futex key's address is non-null and within canonical
    /// user-space bounds (always `true` for shared keys).
    #[must_use]
    pub const fn has_valid_user_addr(self) -> bool {
        match self {
            Self::Private { addr, .. } => {
                if addr.0 == 0 {
                    return false;
                }
                match addr.0.checked_add(4) {
                    Some(end) => end <= USER_ADDR_LIMIT,
                    None => false,
                }
            }
            Self::Shared { .. } => true,
        }
    }

    /// Validates both alignment (`Errno::Einval`) and non-null user-space bounds (`Errno::Efault`).
    pub const fn validate(self) -> Result<(), Errno> {
        if !self.is_aligned() {
            return Err(Errno::Einval);
        }
        if !self.has_valid_user_addr() {
            return Err(Errno::Efault);
        }
        Ok(())
    }

    fn hash_into(self, hasher: &mut DeterministicHasher) {
        match self {
            Self::Private { mm, addr } => {
                hasher.write_u32(1);
                hasher.write_u64(mm.0);
                hasher.write_u64(addr.0);
            }
            Self::Shared { object_id, offset } => {
                hasher.write_u32(2);
                hasher.write_u64(object_id);
                hasher.write_u64(offset);
            }
        }
    }
}

/// Entry representing a single blocked task in the deterministic futex table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct FutexWaiter {
    pub key: FutexKey,
    pub pid: Pid,
    pub seq: u64,
}

/// Deterministic, bounded, `#![no_std]` futex wait-queue table (`kernel/futex/`).
///
/// Waiters are served strictly in canonical FIFO order by monotonic sequence number (`seq`).
#[derive(Debug, Clone)]
pub struct FutexTable {
    slots: [Option<FutexWaiter>; MAX_WAITERS],
    next_seq: u64,
    len: usize,
}

impl Default for FutexTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FutexTable {
    /// Creates an empty futex wait-queue table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_WAITERS],
            next_seq: 1,
            len: 0,
        }
    }

    /// Returns the total number of tasks currently blocked on any futex key.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no tasks are currently blocked.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed maximum number of concurrent waiters.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_WAITERS
    }

    /// Returns the number of waiters currently blocked on `key`.
    #[must_use]
    pub fn waiter_count(&self, key: FutexKey) -> usize {
        self.slots.iter().flatten().filter(|w| w.key == key).count()
    }

    /// Implements `FUTEX_WAIT`: atomically compares `current_val` against `expected_val`
    /// and enqueues `pid` onto `key` in canonical FIFO order.
    ///
    /// Returns:
    /// - `Err(Errno::Einval)` if `key` is not 4-byte aligned or `pid` is already waiting.
    /// - `Err(Errno::Eagain)` if `current_val != expected_val`.
    /// - `Err(Errno::Enomem)` if the wait-queue table is full.
    /// - `Err(Errno::Eoverflow)` if the monotonic sequence counter would overflow.
    pub fn wait(
        &mut self,
        key: FutexKey,
        pid: Pid,
        current_val: u32,
        expected_val: u32,
    ) -> Result<(), Errno> {
        key.validate()?;
        if current_val != expected_val {
            return Err(Errno::Eagain);
        }
        if self.slots.iter().flatten().any(|w| w.pid == pid) {
            return Err(Errno::Einval);
        }

        let seq = self.next_seq;
        let next = self.next_seq.checked_add(1).ok_or(Errno::Eoverflow)?;
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enomem)?;

        *slot = Some(FutexWaiter { key, pid, seq });
        self.next_seq = next;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Implements `FUTEX_WAKE`: removes and returns up to `max_wake` waiters on `key`
    /// in strict FIFO order, writing their PIDs into `out`.
    ///
    /// The number of woken tasks is bounded by `max_wake.min(out.len())`.
    pub fn wake(
        &mut self,
        key: FutexKey,
        max_wake: usize,
        out: &mut [Pid],
    ) -> Result<usize, Errno> {
        key.validate()?;
        let limit = max_wake.min(out.len());
        let mut woken = 0usize;

        while woken < limit {
            let Some(slot_idx) = self.find_oldest_slot(key) else {
                break;
            };
            let Some(slot) = self.slots.get_mut(slot_idx) else {
                break;
            };
            let Some(waiter) = slot.take() else {
                break;
            };
            self.len = self.len.saturating_sub(1);
            if let Some(dst) = out.get_mut(woken) {
                *dst = waiter.pid;
            }
            woken = woken.saturating_add(1);
        }

        Ok(woken)
    }

    /// Implements `FUTEX_REQUEUE`: wakes up to `max_wake` waiters from `from_key` in FIFO order
    /// (writing their PIDs into `woken_out`), then moves up to `max_requeue` remaining waiters
    /// from `from_key` to the tail of `to_key` while preserving their relative FIFO order.
    ///
    /// Returns `Ok((woken_count, requeued_count))`.
    pub fn requeue(
        &mut self,
        from_key: FutexKey,
        to_key: FutexKey,
        max_wake: usize,
        max_requeue: usize,
        woken_out: &mut [Pid],
    ) -> Result<(usize, usize), Errno> {
        from_key.validate()?;
        to_key.validate()?;
        if max_wake > i32::MAX as usize || max_requeue > i32::MAX as usize {
            return Err(Errno::Einval);
        }

        let total_from = self.waiter_count(from_key);
        let wake_limit = max_wake.min(woken_out.len());
        let planned_wake = total_from.min(wake_limit);
        let remaining_after_wake = total_from.saturating_sub(planned_wake);
        // If `woken_out` could not fit all `max_wake` requested wakeups while waiters
        // still remain on `from_key`, do not misclassify those un-woken waiters as requeued.
        let planned_requeue = if from_key == to_key
            || max_requeue == 0
            || (planned_wake < max_wake && remaining_after_wake > 0)
        {
            0
        } else {
            remaining_after_wake.min(max_requeue)
        };
        if self.next_seq.checked_add(planned_requeue as u64).is_none() {
            return Err(Errno::Eoverflow);
        }

        let woken = self.wake(from_key, max_wake, woken_out)?;
        if planned_requeue == 0 {
            return Ok((woken, 0));
        }

        let mut requeued = 0usize;
        while requeued < planned_requeue {
            let Some(slot_idx) = self.find_oldest_slot(from_key) else {
                break;
            };
            let new_seq = self.next_seq;
            let next = self.next_seq.checked_add(1).ok_or(Errno::Eoverflow)?;
            let Some(slot) = self.slots.get_mut(slot_idx) else {
                break;
            };
            let Some(waiter) = slot.as_mut() else {
                break;
            };
            waiter.key = to_key;
            waiter.seq = new_seq;
            self.next_seq = next;
            requeued = requeued.saturating_add(1);
        }

        Ok((woken, requeued))
    }

    /// Removes a specific blocked task (e.g. on exit or signal interruption).
    /// Returns `true` if the task was present and removed.
    pub fn cancel_waiter(&mut self, pid: Pid) -> bool {
        for slot in &mut self.slots {
            if slot.is_some_and(|w| w.pid == pid) {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return true;
            }
        }
        false
    }

    /// Formal invariant audit: verifies table length matches live entries, all keys are
    /// 4-byte aligned, all sequence numbers are strictly bounded by `next_seq`, and both
    /// `pid` and `seq` values are unique across all live waiters.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut live = 0usize;
        for (i, w_opt) in self.slots.iter().enumerate() {
            let Some(w) = w_opt else {
                continue;
            };
            live = live.saturating_add(1);
            w.key.validate()?;
            if w.seq == 0 || w.seq >= self.next_seq {
                return Err(Errno::Einval);
            }
            for other in self.slots.iter().skip(i.saturating_add(1)).flatten() {
                if other.pid == w.pid || other.seq == w.seq {
                    return Err(Errno::Einval);
                }
            }
        }
        if live != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes a deterministic, slot-order-independent state hash by visiting waiters
    /// in strict canonical FIFO sequence order (`seq`).
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.next_seq);
        hasher.write_u32(u32::try_from(self.len).unwrap_or(0));

        let mut last_seq = 0u64;
        for _ in 0..self.len {
            let next = self
                .slots
                .iter()
                .flatten()
                .filter(|w| w.seq > last_seq)
                .min_by_key(|w| w.seq);
            let Some(w) = next else {
                break;
            };
            w.key.hash_into(hasher);
            hasher.write_u32(w.pid.0);
            hasher.write_u64(w.seq);
            last_seq = w.seq;
        }
    }

    fn find_oldest_slot(&self, key: FutexKey) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                let w = (*slot)?;
                (w.key == key).then_some((idx, w.seq))
            })
            .min_by_key(|&(_, seq)| seq)
            .map(|(idx, _)| idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(table: &FutexTable) -> u64 {
        let mut h = DeterministicHasher::new();
        table.hash_state(&mut h);
        h.finish()
    }

    #[test]
    fn wait_rejects_unaligned_key_and_value_mismatch() {
        let mut ft = FutexTable::new();
        let unaligned = FutexKey::private(Pid(1), VirtAddr(0x1002));
        assert_eq!(ft.wait(unaligned, Pid(1), 0, 0), Err(Errno::Einval));

        let unaligned_shared = FutexKey::shared(7, 1);
        assert_eq!(ft.wait(unaligned_shared, Pid(1), 0, 0), Err(Errno::Einval));

        let valid = FutexKey::private(Pid(1), VirtAddr(0x1000));
        assert_eq!(ft.wait(valid, Pid(1), 1, 0), Err(Errno::Eagain));
        assert!(ft.is_empty());
        assert_eq!(ft.verify_invariants(), Ok(()));
    }

    #[test]
    fn wake_preserves_canonical_fifo_order_and_rejects_duplicate_waiter() {
        let mut ft = FutexTable::new();
        let k = FutexKey::private(Pid(10), VirtAddr(0x2000));

        assert_eq!(ft.wait(k, Pid(10), 42, 42), Ok(()));
        assert_eq!(ft.wait(k, Pid(2), 42, 42), Ok(()));
        assert_eq!(ft.wait(k, Pid(7), 42, 42), Ok(()));
        assert_eq!(ft.wait(k, Pid(10), 42, 42), Err(Errno::Einval));
        assert_eq!(ft.len(), 3);
        assert_eq!(ft.waiter_count(k), 3);

        let mut woken = [Pid(0); 2];
        assert_eq!(ft.wake(k, 2, &mut woken), Ok(2));
        assert_eq!(woken, [Pid(10), Pid(2)]);
        assert_eq!(ft.len(), 1);

        let mut woken_last = [Pid(0); 4];
        assert_eq!(ft.wake(k, 4, &mut woken_last), Ok(1));
        assert_eq!(woken_last.first(), Some(&Pid(7)));
        assert!(ft.is_empty());
        assert_eq!(ft.verify_invariants(), Ok(()));
    }

    #[test]
    fn requeue_wakes_then_moves_remaining_in_fifo_order_behind_existing_waiters() {
        let mut ft = FutexTable::new();
        let k1 = FutexKey::shared(1, 0x00);
        let k2 = FutexKey::shared(1, 0x04);

        assert_eq!(ft.wait(k2, Pid(100), 0, 0), Ok(()));
        assert_eq!(ft.wait(k1, Pid(1), 0, 0), Ok(()));
        assert_eq!(ft.wait(k1, Pid(2), 0, 0), Ok(()));
        assert_eq!(ft.wait(k1, Pid(3), 0, 0), Ok(()));
        assert_eq!(ft.wait(k1, Pid(4), 0, 0), Ok(()));

        let mut woken = [Pid(0); 4];
        assert_eq!(ft.requeue(k1, k2, 1, 2, &mut woken), Ok((1, 2)));
        assert_eq!(woken.first(), Some(&Pid(1)));
        assert_eq!(ft.waiter_count(k1), 1);
        assert_eq!(ft.waiter_count(k2), 3);
        assert_eq!(ft.verify_invariants(), Ok(()));

        let mut k2_order = [Pid(0); 4];
        assert_eq!(ft.wake(k2, 4, &mut k2_order), Ok(3));
        assert_eq!(
            k2_order.get(..3),
            Some([Pid(100), Pid(2), Pid(3)].as_slice())
        );

        let mut k1_order = [Pid(0); 2];
        assert_eq!(ft.wake(k1, 2, &mut k1_order), Ok(1));
        assert_eq!(k1_order.first(), Some(&Pid(4)));
        assert!(ft.is_empty());
        assert_eq!(ft.verify_invariants(), Ok(()));
    }

    #[test]
    fn requeue_same_key_wakes_only_and_rejects_unaligned() {
        let mut ft = FutexTable::new();
        let k = FutexKey::private(Pid(1), VirtAddr(0x4000));
        let bad = FutexKey::private(Pid(1), VirtAddr(0x4001));
        let mut out = [Pid(0); 2];

        assert_eq!(ft.requeue(k, bad, 1, 1, &mut out), Err(Errno::Einval));
        assert_eq!(ft.requeue(bad, k, 1, 1, &mut out), Err(Errno::Einval));

        assert_eq!(ft.wait(k, Pid(1), 5, 5), Ok(()));
        assert_eq!(ft.wait(k, Pid(2), 5, 5), Ok(()));
        assert_eq!(ft.requeue(k, k, 1, 4, &mut out), Ok((1, 0)));
        assert_eq!(out.first(), Some(&Pid(1)));
        assert_eq!(ft.waiter_count(k), 1);
        assert_eq!(ft.verify_invariants(), Ok(()));
    }

    #[test]
    fn table_capacity_and_cancel_and_deterministic_digest() {
        let mut a = FutexTable::new();
        let mut b = FutexTable::new();
        let k = FutexKey::private(Pid(1), VirtAddr(0x8000));

        assert_eq!(digest(&a), digest(&b));
        for i in 0..u32::try_from(MAX_WAITERS).unwrap_or(0) {
            assert_eq!(a.wait(k, Pid(i), 0, 0), Ok(()));
            assert_eq!(b.wait(k, Pid(i), 0, 0), Ok(()));
        }
        assert_eq!(a.wait(k, Pid(999), 0, 0), Err(Errno::Enomem));
        assert_eq!(a.len(), MAX_WAITERS);
        assert_eq!(digest(&a), digest(&b));

        assert!(a.cancel_waiter(Pid(3)));
        assert!(!a.cancel_waiter(Pid(3)));
        assert_ne!(digest(&a), digest(&b));
        assert!(b.cancel_waiter(Pid(3)));
        assert_eq!(digest(&a), digest(&b));
        assert_eq!(a.verify_invariants(), Ok(()));
    }

    #[test]
    fn wake_rejects_unaligned_and_respects_zero_limit() {
        let mut ft = FutexTable::new();
        let bad = FutexKey::shared(0, 3);
        let mut out = [Pid(0); 2];
        assert_eq!(ft.wake(bad, 1, &mut out), Err(Errno::Einval));

        let k = FutexKey::shared(0, 8);
        assert_eq!(ft.wait(k, Pid(1), 0, 0), Ok(()));
        assert_eq!(ft.wake(k, 0, &mut out), Ok(0));
        assert_eq!(ft.len(), 1);
        assert_eq!(ft.verify_invariants(), Ok(()));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn symbolic_key() -> FutexKey {
        if kani::any() {
            FutexKey::private(Pid(kani::any()), VirtAddr(kani::any()))
        } else {
            FutexKey::shared(kani::any(), kani::any())
        }
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_wait_slot_conservation_and_alignment_bounds() {
        let mut ft = FutexTable::new();
        let key = symbolic_key();
        let pid = Pid(kani::any());
        let current_val: u32 = kani::any();
        let expected_val: u32 = kani::any();

        let seq_before = ft.next_seq;
        let res = ft.wait(key, pid, current_val, expected_val);

        if !key.is_aligned() {
            assert_eq!(res, Err(Errno::Einval));
            assert_eq!(ft.len(), 0);
            assert_eq!(ft.next_seq, seq_before);
        } else if !key.has_valid_user_addr() {
            assert_eq!(res, Err(Errno::Efault));
            assert_eq!(ft.len(), 0);
            assert_eq!(ft.next_seq, seq_before);
        } else if current_val != expected_val {
            assert_eq!(res, Err(Errno::Eagain));
            assert_eq!(ft.len(), 0);
            assert_eq!(ft.next_seq, seq_before);
        } else {
            assert_eq!(res, Ok(()));
            assert_eq!(ft.len(), 1);
            assert_eq!(ft.waiter_count(key), 1);
            assert!(ft.len() <= ft.capacity());
            assert_eq!(ft.next_seq, seq_before.saturating_add(1));

            // Duplicate PID must be rejected without consuming another slot.
            let dup = ft.wait(key, pid, current_val, expected_val);
            assert_eq!(dup, Err(Errno::Einval));
            assert_eq!(ft.len(), 1);
        }

        assert!(ft.verify_invariants().is_ok());
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_wake_fifo_order_and_bounds() {
        let mut ft = FutexTable::new();
        let raw_addr: u64 = kani::any();
        kani::assume(is_valid_user_futex_addr(VirtAddr(raw_addr)));
        let key = FutexKey::private(Pid(1), VirtAddr(raw_addr));

        let p1 = Pid(kani::any());
        let p2 = Pid(kani::any());
        let p3 = Pid(kani::any());
        kani::assume(p1 != p2 && p1 != p3 && p2 != p3);

        assert_eq!(ft.wait(key, p1, 0, 0), Ok(()));
        assert_eq!(ft.wait(key, p2, 0, 0), Ok(()));
        assert_eq!(ft.wait(key, p3, 0, 0), Ok(()));
        let len_before = ft.len();
        assert_eq!(len_before, 3);

        let max_wake: usize = kani::any();
        kani::assume(max_wake <= 4);
        let mut out = [Pid(0); 3];
        let woken = ft.wake(key, max_wake, &mut out);
        assert!(woken.is_ok());
        let n = match woken {
            Ok(n) => n,
            Err(_) => return,
        };

        let expected = max_wake.min(out.len()).min(len_before);
        assert_eq!(n, expected);
        assert_eq!(ft.len().saturating_add(n), len_before);
        assert_eq!(ft.waiter_count(key).saturating_add(n), len_before);

        if n >= 1 {
            assert_eq!(out.first(), Some(&p1));
        }
        if n >= 2 {
            assert_eq!(out.get(1), Some(&p2));
        }
        if n >= 3 {
            assert_eq!(out.get(2), Some(&p3));
        }

        assert!(ft.verify_invariants().is_ok());
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_requeue_slot_conservation_and_fifo_bounds() {
        let mut ft = FutexTable::new();
        let k1 = FutexKey::shared(1, 0x00);
        let k2 = FutexKey::shared(1, 0x04);

        let p_dst = Pid(kani::any());
        let p1 = Pid(kani::any());
        let p2 = Pid(kani::any());
        kani::assume(p_dst != p1 && p_dst != p2 && p1 != p2);

        assert_eq!(ft.wait(k2, p_dst, 0, 0), Ok(()));
        assert_eq!(ft.wait(k1, p1, 0, 0), Ok(()));
        assert_eq!(ft.wait(k1, p2, 0, 0), Ok(()));

        let len_before = ft.len();
        let k1_before = ft.waiter_count(k1);
        let k2_before = ft.waiter_count(k2);

        let max_wake: usize = kani::any();
        let max_requeue: usize = kani::any();
        kani::assume(max_wake <= 3 && max_requeue <= 3);

        let mut woken_out = [Pid(0); 2];
        let res = ft.requeue(k1, k2, max_wake, max_requeue, &mut woken_out);
        assert!(res.is_ok());
        let (woken, requeued) = match res {
            Ok(pair) => pair,
            Err(_) => return,
        };

        assert!(woken <= max_wake.min(woken_out.len()));
        assert!(requeued <= max_requeue);
        assert_eq!(ft.len().saturating_add(woken), len_before);
        assert_eq!(
            ft.waiter_count(k1)
                .saturating_add(woken)
                .saturating_add(requeued),
            k1_before
        );
        assert_eq!(ft.waiter_count(k2), k2_before.saturating_add(requeued));

        if woken >= 1 {
            assert_eq!(woken_out.first(), Some(&p1));
        }

        // Oldest waiter on destination key must stay at the head of k2's FIFO queue.
        let mut head = [Pid(0); 1];
        let head_res = ft.wake(k2, 1, &mut head);
        assert_eq!(head_res, Ok(1));
        assert_eq!(head.first(), Some(&p_dst));

        assert!(ft.verify_invariants().is_ok());
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_cancel_waiter_conservation_and_idempotence() {
        let mut ft = FutexTable::new();
        let key = FutexKey::shared(7, 0x10);
        let p_enqueued = Pid(kani::any());
        let p_target = Pid(kani::any());

        assert_eq!(ft.wait(key, p_enqueued, 0, 0), Ok(()));
        let removed = ft.cancel_waiter(p_target);

        if p_target == p_enqueued {
            assert!(removed);
            assert_eq!(ft.len(), 0);
            assert!(!ft.cancel_waiter(p_target));
            assert_eq!(ft.len(), 0);
        } else {
            assert!(!removed);
            assert_eq!(ft.len(), 1);
        }

        assert!(ft.verify_invariants().is_ok());
    }
}
