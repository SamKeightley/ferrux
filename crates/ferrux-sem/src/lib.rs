// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity SysV semaphore sets subsystem for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`SemTable`] / [`SemSet`]: bounded SysV semaphore sets backed by
//!   `Arena<SemSet, SEM_MAX_SETS>`.
//! - `semget`: `IPC_PRIVATE`, `IPC_CREAT`, and `IPC_EXCL` allocation/lookup.
//! - `semctl`: `GETVAL`, `SETVAL`, `GETALL`, `SETALL`, `IPC_RMID`, and
//!   `IPC_STAT`.
//! - `semop`: atomic multi-operation batch execution with full rollback on
//!   block or error (`IPC_NOWAIT` -> `EAGAIN`, `ERANGE` overflow checks),
//!   wait-for-zero semantics, and per-PID `SEM_UNDO` tracking with
//!   deterministic exit cleanup via [`SemTable::exit_process`].
//! - [`SemTable::hash_state`]: deterministic FNV-1a 64-bit state digest.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, LogicalTick, Pid};

/// Maximum number of concurrent semaphore sets in [`SemTable`].
pub const SEM_MAX_SETS: usize = 16;
/// Maximum number of semaphores in a single [`SemSet`].
pub const SEM_MAX_PER_SET: usize = 16;
/// Maximum number of distinct PIDs with `SEM_UNDO` records per [`SemSet`].
pub const SEM_MAX_UNDO_PIDS: usize = 16;
/// Maximum number of operations accepted in a single [`SemTable::semop`] call.
pub const SEM_MAX_OPS_PER_CALL: usize = 32;

/// Maximum inclusive value of a single SysV semaphore (`SEMVMX`).
pub const SEMVMX: i32 = 32_767;
/// Maximum inclusive magnitude of a per-PID `SEM_UNDO` adjustment (`SEMAEM`).
pub const SEMAEM: i32 = SEMVMX;

/// SysV `IPC_PRIVATE` sentinel key (always allocates a fresh semaphore set).
pub const IPC_PRIVATE: i32 = 0;
/// Create the semaphore set if it does not already exist.
pub const IPC_CREAT: u32 = 0o1000;
/// Fail with `EEXIST` if used with `IPC_CREAT` and the key already exists.
pub const IPC_EXCL: u32 = 0o2000;

/// Non-blocking operation flag for [`SemBuf::sem_flg`].
pub const IPC_NOWAIT: u16 = 0o4000;
/// Record adjustment for automatic reversal on process exit.
pub const SEM_UNDO: u16 = 0x1000;

const KNOWN_SEMGET_FLAGS: u32 = IPC_CREAT | IPC_EXCL | 0o777;
const KNOWN_SEMOP_FLAGS: u16 = IPC_NOWAIT | SEM_UNDO;

/// Generational handle identifying a semaphore set inside [`SemTable`].
pub type SemId = GenId<SemSet>;

/// Single operation descriptor matching SysV `struct sembuf`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SemBuf {
    /// Zero-based semaphore index within the set.
    pub sem_num: u16,
    /// Delta to apply (`0` waits for zero, `< 0` subtracts, `> 0` adds).
    pub sem_op: i16,
    /// Bitmask of [`IPC_NOWAIT`] and [`SEM_UNDO`].
    pub sem_flg: u16,
}

impl SemBuf {
    /// Creates a new [`SemBuf`] operation descriptor.
    #[must_use]
    pub const fn new(sem_num: u16, sem_op: i16, sem_flg: u16) -> Self {
        Self {
            sem_num,
            sem_op,
            sem_flg,
        }
    }
}

/// Outcome of a [`SemTable::semop`] batch execution.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SemOpOutcome {
    /// All operations in the batch committed atomically.
    Completed,
    /// At least one operation would block without `IPC_NOWAIT`; no state changed.
    WouldBlock,
}

/// Metadata snapshot returned by [`SemCmd::IpcStat`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SemStat {
    /// IPC key (`IPC_PRIVATE` for private sets).
    pub key: i32,
    /// Permission mode bits (`0..=0o777`).
    pub mode: u16,
    /// Number of semaphores in the set.
    pub nsems: usize,
    /// Logical timestamp of the last completed `semop`.
    pub otime: LogicalTick,
    /// Logical timestamp of creation or last `semctl` change.
    pub ctime: LogicalTick,
}

/// Control command for [`SemTable::semctl`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SemCmd<'a> {
    /// Return the value of semaphore `semnum`.
    GetVal { semnum: usize },
    /// Set semaphore `semnum` to `val` (clearing its `SEM_UNDO` adjustments).
    SetVal { semnum: usize, val: i32 },
    /// Return all semaphore values in the set.
    GetAll,
    /// Set all semaphore values from the slice (clearing all `SEM_UNDO` adjustments).
    SetAll(&'a [i32]),
    /// Remove the semaphore set immediately.
    IpcRmid,
    /// Return metadata for the semaphore set.
    IpcStat,
}

/// Result returned by [`SemTable::semctl`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SemCtlResult {
    /// Single semaphore value returned by [`SemCmd::GetVal`].
    Val(i32),
    /// All semaphore values returned by [`SemCmd::GetAll`].
    All {
        values: [i32; SEM_MAX_PER_SET],
        nsems: usize,
    },
    /// Metadata snapshot returned by [`SemCmd::IpcStat`].
    Stat(SemStat),
    /// Unit acknowledgment for mutating commands.
    Ok,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct PidUndo {
    pid: Pid,
    adj: [i32; SEM_MAX_PER_SET],
}

impl PidUndo {
    const fn new(pid: Pid) -> Self {
        Self {
            pid,
            adj: [0; SEM_MAX_PER_SET],
        }
    }
}

/// Fixed-capacity SysV semaphore set.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SemSet {
    key: i32,
    mode: u16,
    nsems: usize,
    values: [i32; SEM_MAX_PER_SET],
    last_pid: [Option<Pid>; SEM_MAX_PER_SET],
    undos: [Option<PidUndo>; SEM_MAX_UNDO_PIDS],
    otime: LogicalTick,
    ctime: LogicalTick,
}

impl SemSet {
    const fn new(key: i32, mode: u16, nsems: usize, now: LogicalTick) -> Self {
        Self {
            key,
            mode,
            nsems,
            values: [0; SEM_MAX_PER_SET],
            last_pid: [None; SEM_MAX_PER_SET],
            undos: [None; SEM_MAX_UNDO_PIDS],
            otime: LogicalTick(0),
            ctime: now,
        }
    }

    /// IPC key for this semaphore set.
    #[must_use]
    pub const fn key(&self) -> i32 {
        self.key
    }

    /// Permission mode bits (`0..=0o777`).
    #[must_use]
    pub const fn mode(&self) -> u16 {
        self.mode
    }

    /// Number of semaphores in this set.
    #[must_use]
    pub const fn nsems(&self) -> usize {
        self.nsems
    }

    fn find_undo_slot(&self, pid: Pid) -> Option<usize> {
        self.undos
            .iter()
            .position(|slot| matches!(slot, Some(u) if u.pid == pid))
    }

    fn ensure_undo_slot(&mut self, pid: Pid) -> Result<usize, Errno> {
        if let Some(idx) = self.find_undo_slot(pid) {
            return Ok(idx);
        }
        for (idx, slot) in self.undos.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(PidUndo::new(pid));
                return Ok(idx);
            }
        }
        Err(Errno::Enospc)
    }

    fn clear_undo_for_sem(&mut self, semnum: usize) {
        for slot in &mut self.undos {
            if let Some(entry) = slot
                && let Some(adj) = entry.adj.get_mut(semnum)
            {
                *adj = 0;
            }
        }
    }

    fn clear_all_undos(&mut self) {
        self.undos.fill(None);
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.key.cast_unsigned());
        hasher.write_u32(u32::from(self.mode));
        hasher.write_u64(self.nsems as u64);
        hasher.write_u64(self.otime.0);
        hasher.write_u64(self.ctime.0);

        for idx in 0..self.nsems {
            let val = self.values.get(idx).copied().unwrap_or(0);
            hasher.write_u32(val.cast_unsigned());
            match self.last_pid.get(idx).copied().flatten() {
                Some(pid) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_u32(pid.0);
                }
                None => hasher.write_bytes(&[0]),
            }
        }

        for slot in &self.undos {
            match slot {
                Some(entry) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_u32(entry.pid.0);
                    for idx in 0..self.nsems {
                        let adj = entry.adj.get(idx).copied().unwrap_or(0);
                        hasher.write_u32(adj.cast_unsigned());
                    }
                }
                None => hasher.write_bytes(&[0]),
            }
        }
    }

    fn verify_invariants(&self) -> Result<(), &'static str> {
        if self.nsems == 0 || self.nsems > SEM_MAX_PER_SET {
            return Err("nsems out of bounds");
        }
        for idx in 0..self.nsems {
            let val = self.values.get(idx).copied().unwrap_or(-1);
            if !(0..=SEMVMX).contains(&val) {
                return Err("semaphore value out of range");
            }
        }
        for entry in self.undos.iter().flatten() {
            for idx in 0..self.nsems {
                let adj = entry.adj.get(idx).copied().unwrap_or(i32::MAX);
                if !(-SEMAEM..=SEMAEM).contains(&adj) {
                    return Err("SEM_UNDO adjustment out of range");
                }
            }
        }
        Ok(())
    }
}

/// Apply a single `semop` entry to a scratch copy of a [`SemSet`].
fn apply_single_op(set: &mut SemSet, pid: Pid, op: SemBuf) -> Result<SemOpOutcome, Errno> {
    if (op.sem_flg & !KNOWN_SEMOP_FLAGS) != 0 {
        return Err(Errno::Einval);
    }
    let semnum = usize::from(op.sem_num);
    if semnum >= set.nsems {
        return Err(Errno::Einval);
    }

    let current = set.values.get(semnum).copied().ok_or(Errno::Einval)?;
    let delta = i32::from(op.sem_op);
    let nowait = (op.sem_flg & IPC_NOWAIT) != 0;
    let undo = (op.sem_flg & SEM_UNDO) != 0;

    if delta == 0 {
        if current != 0 {
            return if nowait {
                Err(Errno::Eagain)
            } else {
                Ok(SemOpOutcome::WouldBlock)
            };
        }
        if let Some(last) = set.last_pid.get_mut(semnum) {
            *last = Some(pid);
        }
        return Ok(SemOpOutcome::Completed);
    }

    let next = current.checked_add(delta).ok_or(Errno::Erange)?;
    if next > SEMVMX {
        return Err(Errno::Erange);
    }
    if next < 0 {
        return if nowait {
            Err(Errno::Eagain)
        } else {
            Ok(SemOpOutcome::WouldBlock)
        };
    }

    if undo {
        let slot_idx = set.ensure_undo_slot(pid)?;
        let entry = set
            .undos
            .get_mut(slot_idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Einval)?;
        let adj_slot = entry.adj.get_mut(semnum).ok_or(Errno::Einval)?;
        let next_adj = adj_slot.checked_sub(delta).ok_or(Errno::Erange)?;
        if !(-SEMAEM..=SEMAEM).contains(&next_adj) {
            return Err(Errno::Erange);
        }
        *adj_slot = next_adj;
    }

    if let Some(val_slot) = set.values.get_mut(semnum) {
        *val_slot = next;
    }
    if let Some(last) = set.last_pid.get_mut(semnum) {
        *last = Some(pid);
    }

    Ok(SemOpOutcome::Completed)
}

/// Deterministic, fixed-capacity table of SysV semaphore sets.
#[derive(Debug)]
pub struct SemTable {
    sets: Arena<SemSet, SEM_MAX_SETS>,
}

impl Default for SemTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SemTable {
    /// Creates an empty semaphore table.
    #[must_use]
    pub const fn new() -> Self {
        Self { sets: Arena::new() }
    }

    /// Returns the number of live semaphore sets.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.sets.len()
    }

    /// Returns `true` if no semaphore sets are currently allocated.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// Returns the maximum number of concurrent semaphore sets.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.sets.capacity()
    }

    /// Returns an immutable reference to the semaphore set identified by `id`.
    #[must_use]
    pub fn get(&self, id: SemId) -> Option<&SemSet> {
        self.sets.get(id)
    }

    /// Allocates or looks up a SysV semaphore set (`semget`).
    pub fn semget(
        &mut self,
        key: i32,
        nsems: usize,
        semflg: u32,
        now: LogicalTick,
    ) -> Result<SemId, Errno> {
        if (semflg & !KNOWN_SEMGET_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        let mode = u16::try_from(semflg & 0o777).map_err(|_| Errno::Einval)?;

        if key != IPC_PRIVATE {
            for (id, set) in self.sets.iter() {
                if set.key == key {
                    if (semflg & IPC_CREAT) != 0 && (semflg & IPC_EXCL) != 0 {
                        return Err(Errno::Eexist);
                    }
                    if nsems > set.nsems {
                        return Err(Errno::Einval);
                    }
                    return Ok(id);
                }
            }
            if (semflg & IPC_CREAT) == 0 {
                return Err(Errno::Enoent);
            }
        }

        if nsems == 0 || nsems > SEM_MAX_PER_SET {
            return Err(Errno::Einval);
        }

        let set = SemSet::new(key, mode, nsems, now);
        self.sets.insert(set).map_err(|_| Errno::Enospc)
    }

    /// Executes a control operation on an existing semaphore set (`semctl`).
    pub fn semctl(
        &mut self,
        id: SemId,
        cmd: SemCmd<'_>,
        now: LogicalTick,
    ) -> Result<SemCtlResult, Errno> {
        match cmd {
            SemCmd::IpcRmid => {
                if self.sets.remove(id).is_some() {
                    Ok(SemCtlResult::Ok)
                } else {
                    Err(Errno::Einval)
                }
            }
            SemCmd::GetVal { semnum } => {
                let set = self.sets.get(id).ok_or(Errno::Einval)?;
                if semnum >= set.nsems {
                    return Err(Errno::Einval);
                }
                let val = set.values.get(semnum).copied().ok_or(Errno::Einval)?;
                Ok(SemCtlResult::Val(val))
            }
            SemCmd::SetVal { semnum, val } => {
                if !(0..=SEMVMX).contains(&val) {
                    return Err(Errno::Erange);
                }
                let set = self.sets.get_mut(id).ok_or(Errno::Einval)?;
                if semnum >= set.nsems {
                    return Err(Errno::Einval);
                }
                if let Some(slot) = set.values.get_mut(semnum) {
                    *slot = val;
                }
                set.clear_undo_for_sem(semnum);
                set.ctime = now;
                Ok(SemCtlResult::Ok)
            }
            SemCmd::GetAll => {
                let set = self.sets.get(id).ok_or(Errno::Einval)?;
                Ok(SemCtlResult::All {
                    values: set.values,
                    nsems: set.nsems,
                })
            }
            SemCmd::SetAll(vals) => {
                let set = self.sets.get_mut(id).ok_or(Errno::Einval)?;
                if vals.len() != set.nsems {
                    return Err(Errno::Einval);
                }
                for &v in vals {
                    if !(0..=SEMVMX).contains(&v) {
                        return Err(Errno::Erange);
                    }
                }
                for (idx, &v) in vals.iter().enumerate() {
                    if let Some(slot) = set.values.get_mut(idx) {
                        *slot = v;
                    }
                }
                set.clear_all_undos();
                set.ctime = now;
                Ok(SemCtlResult::Ok)
            }
            SemCmd::IpcStat => {
                let set = self.sets.get(id).ok_or(Errno::Einval)?;
                Ok(SemCtlResult::Stat(SemStat {
                    key: set.key,
                    mode: set.mode,
                    nsems: set.nsems,
                    otime: set.otime,
                    ctime: set.ctime,
                }))
            }
        }
    }

    /// Executes an atomic batch of semaphore operations (`semop`).
    ///
    /// All operations run against a scratch copy of the target set. If any
    /// operation blocks (`WouldBlock` or `EAGAIN` with `IPC_NOWAIT`) or returns
    /// an error (`Erange`, `Einval`, `Enospc`), the scratch state is discarded
    /// and the original set remains untouched.
    pub fn semop(
        &mut self,
        id: SemId,
        pid: Pid,
        sops: &[SemBuf],
        now: LogicalTick,
    ) -> Result<SemOpOutcome, Errno> {
        if sops.is_empty() {
            return Err(Errno::Einval);
        }
        if sops.len() > SEM_MAX_OPS_PER_CALL {
            return Err(Errno::E2big);
        }

        let target = self.sets.get_mut(id).ok_or(Errno::Einval)?;
        let mut scratch = *target;

        for &op in sops {
            match apply_single_op(&mut scratch, pid, op)? {
                SemOpOutcome::Completed => {}
                SemOpOutcome::WouldBlock => return Ok(SemOpOutcome::WouldBlock),
            }
        }

        scratch.otime = now;
        *target = scratch;
        Ok(SemOpOutcome::Completed)
    }

    /// Applies and clears all pending `SEM_UNDO` adjustments for an exiting `pid`.
    ///
    /// Adjusted semaphore values are saturated to `[0, SEMVMX]` so process exit
    /// never fails.
    pub fn exit_process(&mut self, pid: Pid) {
        for (_id, set) in self.sets.iter_mut() {
            if let Some(slot_idx) = set.find_undo_slot(pid)
                && let Some(entry) = set.undos.get_mut(slot_idx).and_then(Option::take)
            {
                for idx in 0..set.nsems {
                    let adj = entry.adj.get(idx).copied().unwrap_or(0);
                    if adj != 0
                        && let Some(val) = set.values.get_mut(idx)
                    {
                        *val = val.saturating_add(adj).clamp(0, SEMVMX);
                    }
                }
            }
        }
    }

    /// Feeds the canonical state of all live semaphore sets into `hasher`.
    pub fn hash_state_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.sets.len() as u64);
        for (id, set) in self.sets.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            set.hash_into(hasher);
        }
    }

    /// Computes a deterministic 64-bit FNV-1a digest over all live semaphore sets.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state_into(&mut hasher);
        hasher.finish()
    }

    /// Checks structural invariants across all live semaphore sets.
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        if self.sets.len() > self.sets.capacity() {
            return Err("arena len exceeds capacity");
        }
        for (_id, set) in self.sets.iter() {
            set.verify_invariants()?;
        }
        Ok(())
    }

    /// Verifies invariants across all live sets, returning [`Errno::Einval`] on violation.
    pub fn check_invariants(&self) -> Result<(), Errno> {
        self.verify_invariants().map_err(|_| Errno::Einval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_accessors_and_check_invariants() {
        let mut tbl = SemTable::new();
        assert_eq!(tbl.capacity(), SEM_MAX_SETS);
        assert!(tbl.is_empty());

        let id = tbl
            .semget(0x1234, 3, IPC_CREAT | 0o640, LogicalTick(1))
            .unwrap();
        let set = tbl.get(id).expect("live sem set");
        assert_eq!(set.key(), 0x1234);
        assert_eq!(set.mode(), 0o640);
        assert_eq!(set.nsems(), 3);
        assert_eq!(tbl.check_invariants(), Ok(()));

        let mut hasher = DeterministicHasher::new();
        tbl.hash_state_into(&mut hasher);
        assert_eq!(hasher.finish(), tbl.hash_state());
    }

    #[test]
    fn semop_rejects_unknown_flags_and_out_of_range_bounds() {
        let mut tbl = SemTable::new();
        let id = tbl.semget(IPC_PRIVATE, 2, 0o600, LogicalTick(1)).unwrap();

        assert_eq!(
            tbl.semop(id, Pid(1), &[], LogicalTick(2)),
            Err(Errno::Einval)
        );
        assert_eq!(
            tbl.semop(id, Pid(1), &[SemBuf::new(0, 1, 0x0001)], LogicalTick(2)),
            Err(Errno::Einval)
        );
        assert_eq!(
            tbl.semop(id, Pid(1), &[SemBuf::new(2, 1, 0)], LogicalTick(2)),
            Err(Errno::Einval)
        );
        let too_many = [SemBuf::new(0, 0, IPC_NOWAIT); SEM_MAX_OPS_PER_CALL + 1];
        assert_eq!(
            tbl.semop(id, Pid(1), &too_many, LogicalTick(2)),
            Err(Errno::E2big)
        );
    }

    #[test]
    fn exit_process_saturates_undo_and_clears_slot() {
        let mut tbl = SemTable::new();
        let id = tbl.semget(IPC_PRIVATE, 1, 0o600, LogicalTick(1)).unwrap();
        tbl.semctl(id, SemCmd::SetVal { semnum: 0, val: 5 }, LogicalTick(2))
            .unwrap();
        tbl.semop(id, Pid(7), &[SemBuf::new(0, -3, SEM_UNDO)], LogicalTick(3))
            .unwrap();
        assert_eq!(
            tbl.semctl(id, SemCmd::GetVal { semnum: 0 }, LogicalTick(4)),
            Ok(SemCtlResult::Val(2))
        );
        tbl.exit_process(Pid(7));
        assert_eq!(
            tbl.semctl(id, SemCmd::GetVal { semnum: 0 }, LogicalTick(5)),
            Ok(SemCtlResult::Val(5))
        );
        // Second exit call is a no-op because undo slot was cleared.
        tbl.exit_process(Pid(7));
        assert_eq!(
            tbl.semctl(id, SemCmd::GetVal { semnum: 0 }, LogicalTick(6)),
            Ok(SemCtlResult::Val(5))
        );
    }
}
