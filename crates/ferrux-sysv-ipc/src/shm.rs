// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic POSIX/SysV shared memory segments for Ferrux (`no_std`, zero
//! `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`ShmTable`] / [`ShmSegment`]: bounded POSIX and SysV shared memory
//!   segments with explicit attach/detach tracking, reference counts, and
//!   deferred destroy (`IPC_RMID` / `shm_unlink`) semantics.

use core::cmp::Ordering;
use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, LogicalTick, Pid};

/// Maximum byte length of a POSIX shared memory object name.
pub const SHM_MAX_NAME_LEN: usize = 32;
/// Maximum byte capacity of a single shared memory segment.
pub const SHM_MAX_SEG_SIZE: usize = 4096;
/// Default maximum number of concurrent shared memory segments in [`ShmTable`].
pub const SHM_MAX_SEGMENTS: usize = 16;
/// Maximum number of concurrent process attachments per shared memory segment.
pub const SHM_MAX_ATTACHES: usize = 16;

/// SysV `IPC_PRIVATE` sentinel key (always allocates a fresh segment).
pub const IPC_PRIVATE: i32 = 0;

/// Fixed-capacity, validated IPC object name (non-empty, no NUL bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct IpcName {
    bytes: [u8; SHM_MAX_NAME_LEN],
    len: usize,
}

impl PartialOrd for IpcName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for IpcName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl IpcName {
    /// Validates and constructs an [`IpcName`] from raw bytes.
    pub fn new(name: &[u8]) -> Result<Self, Errno> {
        if name.is_empty() || name.len() > SHM_MAX_NAME_LEN {
            return Err(Errno::Einval);
        }
        let mut bytes = [0u8; SHM_MAX_NAME_LEN];
        for (idx, &b) in name.iter().enumerate() {
            if b == 0 {
                return Err(Errno::Einval);
            }
            let slot = bytes.get_mut(idx).ok_or(Errno::Einval)?;
            *slot = b;
        }
        Ok(Self {
            bytes,
            len: name.len(),
        })
    }

    /// Returns the valid name prefix as a byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    /// Returns `true` if `len` is within bounds and no trailing garbage is non-zero.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.len == 0 || self.len > SHM_MAX_NAME_LEN {
            return false;
        }
        for (idx, &b) in self.bytes.iter().enumerate() {
            if idx < self.len {
                if b == 0 {
                    return false;
                }
            } else if b != 0 {
                return false;
            }
        }
        true
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        let len_u64 = u64::try_from(self.len).unwrap_or(0);
        hasher.write_u64(len_u64);
        hasher.write_bytes(self.as_bytes());
    }
}

/// Identifies whether a shared memory segment uses a POSIX name or a SysV key.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ShmKey {
    /// POSIX named shared memory (`shm_open`).
    Posix(IpcName),
    /// SysV integer key (`shmget`), including [`IPC_PRIVATE`].
    SysV(i32),
}

impl ShmKey {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        match self {
            Self::Posix(name) => {
                hasher.write_u32(1);
                name.hash_into(hasher);
            }
            Self::SysV(k) => {
                hasher.write_u32(2);
                hasher.write_u32(
                    k.to_ne_bytes()
                        .iter()
                        .fold(0u32, |acc, &b| acc.wrapping_shl(8) | u32::from(b)),
                );
            }
        }
    }

    fn verify_invariants(&self) -> bool {
        match self {
            Self::Posix(name) => name.verify_invariants(),
            Self::SysV(_) => true,
        }
    }
}

/// Active attachment record binding a [`Pid`] to a [`ShmSegment`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ShmAttachment {
    /// Attached process identifier.
    pub pid: Pid,
    /// Whether the mapping permits writes.
    pub writable: bool,
    /// Logical tick at which the process attached.
    pub attach_tick: LogicalTick,
}

/// Bounded POSIX/SysV shared memory segment.
#[derive(Debug, Clone)]
pub struct ShmSegment {
    key: ShmKey,
    owner: Pid,
    size: usize,
    data: [u8; SHM_MAX_SEG_SIZE],
    attachments: [Option<ShmAttachment>; SHM_MAX_ATTACHES],
    nattch: usize,
    marked_for_destroy: bool,
    created_at: LogicalTick,
    last_attach_at: LogicalTick,
    last_detach_at: LogicalTick,
}

impl ShmSegment {
    fn new(key: ShmKey, size: usize, owner: Pid, tick: LogicalTick) -> Result<Self, Errno> {
        if size == 0 || size > SHM_MAX_SEG_SIZE {
            return Err(Errno::Einval);
        }
        Ok(Self {
            key,
            owner,
            size,
            data: [0u8; SHM_MAX_SEG_SIZE],
            attachments: [None; SHM_MAX_ATTACHES],
            nattch: 0,
            marked_for_destroy: false,
            created_at: tick,
            last_attach_at: LogicalTick(0),
            last_detach_at: LogicalTick(0),
        })
    }

    /// Segment key (POSIX name or SysV key).
    #[must_use]
    pub const fn key(&self) -> ShmKey {
        self.key
    }

    /// Creator process identifier.
    #[must_use]
    pub const fn owner(&self) -> Pid {
        self.owner
    }

    /// Logical segment size in bytes (`1..=SHM_MAX_SEG_SIZE`).
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Current number of active process attachments (`shm_nattch`).
    #[must_use]
    pub const fn nattch(&self) -> usize {
        self.nattch
    }

    /// Returns `true` if `IPC_RMID` / `shm_unlink` has been requested.
    #[must_use]
    pub const fn is_marked_for_destroy(&self) -> bool {
        self.marked_for_destroy
    }

    /// Logical tick when the segment was created.
    #[must_use]
    pub const fn created_at(&self) -> LogicalTick {
        self.created_at
    }

    /// Returns the attachment record for `pid`, if attached.
    #[must_use]
    pub fn attachment(&self, pid: Pid) -> Option<ShmAttachment> {
        self.attachments
            .iter()
            .flatten()
            .copied()
            .find(|att| att.pid == pid)
    }

    /// Returns `true` if `pid` is currently attached to this segment.
    #[must_use]
    pub fn is_attached(&self, pid: Pid) -> bool {
        self.attachment(pid).is_some()
    }

    fn attach(&mut self, pid: Pid, writable: bool, tick: LogicalTick) -> Result<(), Errno> {
        if self.marked_for_destroy {
            return Err(Errno::Enoent);
        }
        if self.is_attached(pid) {
            return Err(Errno::Eexist);
        }
        for slot in &mut self.attachments {
            if slot.is_none() {
                *slot = Some(ShmAttachment {
                    pid,
                    writable,
                    attach_tick: tick,
                });
                self.nattch = self.nattch.saturating_add(1);
                self.last_attach_at = tick;
                return Ok(());
            }
        }
        Err(Errno::Enomem)
    }

    fn detach(&mut self, pid: Pid, tick: LogicalTick) -> Result<(), Errno> {
        for slot in &mut self.attachments {
            if let Some(att) = slot
                && att.pid == pid
            {
                *slot = None;
                self.nattch = self.nattch.saturating_sub(1);
                self.last_detach_at = tick;
                return Ok(());
            }
        }
        Err(Errno::Einval)
    }

    /// Reads bytes from `[offset..]` into `out` if `pid` is attached.
    pub fn read(&self, pid: Pid, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        if !self.is_attached(pid) {
            return Err(Errno::Eacces);
        }
        if offset > self.size {
            return Err(Errno::Einval);
        }
        let avail = self.size.saturating_sub(offset);
        let to_copy = out.len().min(avail);
        let end = offset.checked_add(to_copy).ok_or(Errno::Eoverflow)?;
        let src = self.data.get(offset..end).ok_or(Errno::Einval)?;
        let dst = out.get_mut(..to_copy).ok_or(Errno::Einval)?;
        dst.copy_from_slice(src);
        Ok(to_copy)
    }

    /// Writes `data` at `offset` if `pid` is attached with write permission.
    pub fn write(&mut self, pid: Pid, offset: usize, data: &[u8]) -> Result<usize, Errno> {
        let att = self.attachment(pid).ok_or(Errno::Eacces)?;
        if !att.writable {
            return Err(Errno::Eacces);
        }
        if offset > self.size {
            return Err(Errno::Einval);
        }
        let avail = self.size.saturating_sub(offset);
        let to_copy = data.len().min(avail);
        let end = offset.checked_add(to_copy).ok_or(Errno::Eoverflow)?;
        let src = data.get(..to_copy).ok_or(Errno::Einval)?;
        let dst = self.data.get_mut(offset..end).ok_or(Errno::Einval)?;
        dst.copy_from_slice(src);
        Ok(to_copy)
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        self.key.hash_into(hasher);
        hasher.write_u32(self.owner.0);
        hasher.write_u64(u64::try_from(self.size).unwrap_or(0));
        let payload = self.data.get(..self.size).unwrap_or(&[]);
        hasher.write_bytes(payload);
        hasher.write_u64(u64::try_from(self.nattch).unwrap_or(0));
        hasher.write_u32(u32::from(self.marked_for_destroy));
        hasher.write_u64(self.created_at.0);
        hasher.write_u64(self.last_attach_at.0);
        hasher.write_u64(self.last_detach_at.0);
        for slot in &self.attachments {
            if let Some(att) = slot {
                hasher.write_u32(1);
                hasher.write_u32(att.pid.0);
                hasher.write_u32(u32::from(att.writable));
                hasher.write_u64(att.attach_tick.0);
            } else {
                hasher.write_u32(0);
            }
        }
    }

    /// Checks internal structural invariants of the segment.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if !self.key.verify_invariants() {
            return false;
        }
        if self.size == 0 || self.size > SHM_MAX_SEG_SIZE {
            return false;
        }
        let mut counted: usize = 0;
        for (i, slot) in self.attachments.iter().enumerate() {
            if let Some(att_i) = slot {
                counted = counted.saturating_add(1);
                // No duplicate PIDs attached to the same segment.
                for (j, other) in self.attachments.iter().enumerate() {
                    if j > i
                        && let Some(att_j) = other
                        && att_j.pid == att_i.pid
                    {
                        return false;
                    }
                }
            }
        }
        if counted != self.nattch || self.nattch > SHM_MAX_ATTACHES {
            return false;
        }
        // Bytes past logical segment size must remain zeroed.
        if let Some(tail) = self.data.get(self.size..) {
            for &b in tail {
                if b != 0 {
                    return false;
                }
            }
        }
        true
    }
}

/// Generational capability handle for a [`ShmSegment`].
pub type ShmId = GenId<ShmSegment>;

/// Fixed-capacity arena table managing POSIX and SysV shared memory segments.
#[derive(Debug)]
pub struct ShmTable<const N: usize = SHM_MAX_SEGMENTS> {
    arena: Arena<ShmSegment, N>,
}

impl<const N: usize> Default for ShmTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ShmTable<N> {
    /// Creates an empty shared memory table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            arena: Arena::new(),
        }
    }

    /// Number of live (including pending-destroy) shared memory segments.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.arena.len()
    }

    /// Returns `true` when no segments exist in the table.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.arena.is_empty()
    }

    /// Maximum number of concurrent shared memory segments supported.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.arena.capacity()
    }

    /// Returns an immutable reference to the segment identified by `id`.
    #[must_use]
    pub fn get(&self, id: ShmId) -> Option<&ShmSegment> {
        self.arena.get(id)
    }

    /// Looks up a live POSIX segment by name.
    pub fn open_posix(&self, name: &[u8]) -> Result<ShmId, Errno> {
        let parsed = IpcName::new(name)?;
        self.arena
            .iter()
            .find(|(_, seg)| !seg.marked_for_destroy && seg.key == ShmKey::Posix(parsed))
            .map(|(id, _)| id)
            .ok_or(Errno::Enoent)
    }

    /// Looks up a live SysV segment by non-private key.
    pub fn open_sysv(&self, key: i32) -> Result<ShmId, Errno> {
        if key == IPC_PRIVATE {
            return Err(Errno::Enoent);
        }
        self.arena
            .iter()
            .find(|(_, seg)| !seg.marked_for_destroy && seg.key == ShmKey::SysV(key))
            .map(|(id, _)| id)
            .ok_or(Errno::Enoent)
    }

    /// Creates or opens a POSIX named shared memory segment.
    pub fn create_posix(
        &mut self,
        name: &[u8],
        size: usize,
        owner: Pid,
        exclusive: bool,
        tick: LogicalTick,
    ) -> Result<ShmId, Errno> {
        let parsed = IpcName::new(name)?;
        if let Ok(existing) = self.open_posix(name) {
            if exclusive {
                return Err(Errno::Eexist);
            }
            return Ok(existing);
        }
        let seg = ShmSegment::new(ShmKey::Posix(parsed), size, owner, tick)?;
        self.arena.insert(seg)
    }

    /// Creates or opens a SysV shared memory segment (`IPC_PRIVATE` always creates fresh).
    pub fn create_sysv(
        &mut self,
        key: i32,
        size: usize,
        owner: Pid,
        exclusive: bool,
        tick: LogicalTick,
    ) -> Result<ShmId, Errno> {
        if key != IPC_PRIVATE
            && let Ok(existing) = self.open_sysv(key)
        {
            if exclusive {
                return Err(Errno::Eexist);
            }
            return Ok(existing);
        }
        let seg = ShmSegment::new(ShmKey::SysV(key), size, owner, tick)?;
        self.arena.insert(seg)
    }

    /// Attaches `pid` to segment `id`.
    pub fn attach(
        &mut self,
        id: ShmId,
        pid: Pid,
        writable: bool,
        tick: LogicalTick,
    ) -> Result<(), Errno> {
        let seg = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        seg.attach(pid, writable, tick)
    }

    /// Detaches `pid` from segment `id`.
    ///
    /// Returns `Ok(true)` if the segment was marked for destroy and is now reclaimed.
    pub fn detach(&mut self, id: ShmId, pid: Pid, tick: LogicalTick) -> Result<bool, Errno> {
        let should_remove = {
            let seg = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
            seg.detach(pid, tick)?;
            seg.marked_for_destroy && seg.nattch == 0
        };
        if should_remove {
            let _ = self.arena.remove(id);
            return Ok(true);
        }
        Ok(false)
    }

    /// Reads from segment `id` on behalf of attached process `pid`.
    pub fn read(&self, id: ShmId, pid: Pid, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let seg = self.arena.get(id).ok_or(Errno::Enoent)?;
        seg.read(pid, offset, out)
    }

    /// Writes to segment `id` on behalf of attached writable process `pid`.
    pub fn write(
        &mut self,
        id: ShmId,
        pid: Pid,
        offset: usize,
        data: &[u8],
    ) -> Result<usize, Errno> {
        let seg = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        seg.write(pid, offset, data)
    }

    /// Requests destruction of segment `id` (`IPC_RMID` / `shm_unlink`).
    ///
    /// If `nattch == 0`, removes the segment immediately and returns `Ok(true)`.
    /// Otherwise marks it for deferred destroy and returns `Ok(false)`.
    pub fn destroy(&mut self, id: ShmId) -> Result<bool, Errno> {
        let remove_now = {
            let seg = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
            seg.marked_for_destroy = true;
            seg.nattch == 0
        };
        if remove_now {
            let _ = self.arena.remove(id);
            return Ok(true);
        }
        Ok(false)
    }

    /// Detaches `pid` from every attached shared memory segment on process exit.
    ///
    /// Reclaims any segment that was marked for destroy and drops to `nattch == 0`.
    /// Returns the number of segments from which `pid` was detached.
    pub fn detach_all_for_pid(&mut self, pid: Pid, tick: LogicalTick) -> usize {
        let mut detached: usize = 0;
        loop {
            let target = self
                .arena
                .iter()
                .find(|(_, seg)| seg.is_attached(pid))
                .map(|(id, _)| id);
            match target {
                Some(id) => {
                    if self.detach(id, pid, tick).is_ok() {
                        detached = detached.saturating_add(1);
                    } else {
                        break;
                    }
                }
                None => break,
            }
        }
        detached
    }

    /// Feeds the canonical state of all live segments into `hasher`.
    pub fn hash_state_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.arena.len()).unwrap_or(0));
        for (id, seg) in self.arena.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            seg.hash_into(hasher);
        }
    }

    /// Computes a deterministic 64-bit FNV-1a hash of all live segments.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state_into(&mut hasher);
        hasher.finish()
    }

    /// Verifies invariants across all live segments, returning [`Errno::Einval`] on violation.
    pub fn check_invariants(&self) -> Result<(), Errno> {
        if self.verify_invariants() {
            Ok(())
        } else {
            Err(Errno::Einval)
        }
    }

    /// Verifies invariants across all live segments (no duplicate active keys).
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        let mut count: usize = 0;
        for (id_a, seg_a) in self.arena.iter() {
            count = count.saturating_add(1);
            if !seg_a.verify_invariants() {
                return false;
            }
            if !seg_a.marked_for_destroy && seg_a.key != ShmKey::SysV(IPC_PRIVATE) {
                for (id_b, seg_b) in self.arena.iter() {
                    if id_b.index() > id_a.index()
                        && !seg_b.marked_for_destroy
                        && seg_b.key == seg_a.key
                    {
                        return false;
                    }
                }
            }
        }
        count == self.arena.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_name_rejects_empty_nul_and_oversized() {
        assert_eq!(IpcName::new(b""), Err(Errno::Einval));
        assert_eq!(IpcName::new(b"bad\0name"), Err(Errno::Einval));
        let too_long = [b'a'; SHM_MAX_NAME_LEN + 1];
        assert_eq!(IpcName::new(&too_long), Err(Errno::Einval));
        let exact = [b'z'; SHM_MAX_NAME_LEN];
        assert!(IpcName::new(&exact).is_ok());
    }

    #[test]
    fn shm_detach_all_for_pid_reclaims_marked_segments() {
        let mut tbl: ShmTable<4> = ShmTable::new();
        assert_eq!(tbl.capacity(), 4);
        let pid_a = Pid(10);
        let pid_b = Pid(20);
        let s1 = tbl
            .create_posix(b"/seg1", 64, pid_a, true, LogicalTick(1))
            .unwrap();
        let s2 = tbl
            .create_posix(b"/seg2", 64, pid_a, true, LogicalTick(2))
            .unwrap();
        tbl.attach(s1, pid_a, true, LogicalTick(3)).unwrap();
        tbl.attach(s2, pid_a, true, LogicalTick(4)).unwrap();
        tbl.attach(s2, pid_b, false, LogicalTick(5)).unwrap();

        // Mark both for destroy while attached.
        assert_eq!(tbl.destroy(s1), Ok(false));
        assert_eq!(tbl.destroy(s2), Ok(false));

        // Exiting pid_a reclaims s1 immediately; s2 stays until pid_b exits.
        assert_eq!(tbl.detach_all_for_pid(pid_a, LogicalTick(6)), 2);
        assert!(tbl.get(s1).is_none());
        assert!(tbl.get(s2).is_some());
        assert_eq!(tbl.len(), 1);
        assert_eq!(tbl.check_invariants(), Ok(()));

        assert_eq!(tbl.detach_all_for_pid(pid_b, LogicalTick(7)), 1);
        assert!(tbl.is_empty());
        assert_eq!(tbl.check_invariants(), Ok(()));
    }

    #[test]
    fn shm_read_only_write_and_offset_bounds() {
        let mut tbl: ShmTable<2> = ShmTable::new();
        let pid = Pid(7);
        let id = tbl
            .create_sysv(IPC_PRIVATE, 16, pid, false, LogicalTick(1))
            .unwrap();
        tbl.attach(id, pid, false, LogicalTick(2)).unwrap();
        assert_eq!(tbl.write(id, pid, 0, b"hi"), Err(Errno::Eacces));
        let mut buf = [0u8; 8];
        assert_eq!(tbl.read(id, pid, 17, &mut buf), Err(Errno::Einval));
        assert_eq!(tbl.read(id, pid, 16, &mut buf), Ok(0));
        assert_eq!(tbl.read(id, Pid(99), 0, &mut buf), Err(Errno::Eacces));
    }

    #[test]
    fn shm_hash_state_into_matches_hash_state() {
        let mut tbl: ShmTable<2> = ShmTable::new();
        let id = tbl
            .create_posix(b"/h", 32, Pid(1), true, LogicalTick(1))
            .unwrap();
        tbl.attach(id, Pid(1), true, LogicalTick(2)).unwrap();
        let mut hasher = DeterministicHasher::new();
        tbl.hash_state_into(&mut hasher);
        assert_eq!(hasher.finish(), tbl.hash_state());
    }
}
