// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic POSIX/SysV shared memory, named FIFO rings, and priority
//! message queues for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`ShmTable`] / [`ShmSegment`]: bounded POSIX and SysV shared memory
//!   segments with explicit attach/detach tracking, reference counts, and
//!   deferred destroy (`IPC_RMID` / `shm_unlink`) semantics.
//! - [`FifoTable`] / [`FifoRing`]: named fixed-capacity byte ring buffers with
//!   explicit reader/writer reference counts and POSIX `EPIPE` / `EAGAIN` / EOF
//!   semantics.
//! - [`MqTable`] / [`MessageQueue`]: priority-ordered bounded message queues
//!   with `mq_send` / `mq_receive` and deterministic FIFO tie-breaking within
//!   equal priority levels.
//! - [`IpcExtrasState`]: unified container exposing `hash_state` and
//!   `verify_invariants` across all three subsystems.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, LogicalTick, Pid};

/// Maximum byte length of a POSIX shm, FIFO, or message queue name.
pub const SHM_MAX_NAME_LEN: usize = 32;
/// Maximum byte capacity of a single shared memory segment.
pub const SHM_MAX_SEG_SIZE: usize = 4096;
/// Default maximum number of concurrent shared memory segments in [`ShmTable`].
pub const SHM_MAX_SEGMENTS: usize = 16;
/// Maximum number of concurrent process attachments per shared memory segment.
pub const SHM_MAX_ATTACHES: usize = 16;

/// Fixed per-FIFO ring buffer capacity in bytes (must be a power of two).
pub const FIFO_BUF_SIZE: usize = 256;
const FIFO_BUF_MASK: usize = FIFO_BUF_SIZE.saturating_sub(1);
/// Default maximum number of concurrent named FIFOs in [`FifoTable`].
pub const FIFO_MAX_COUNT: usize = 16;

/// Maximum payload size in bytes for a single message queue entry.
pub const MQ_MAX_MSG_SIZE: usize = 128;
/// Maximum number of queued messages in a single [`MessageQueue`].
pub const MQ_MAX_MSGS: usize = 16;
/// Default maximum number of concurrent message queues in [`MqTable`].
pub const MQ_MAX_QUEUES: usize = 16;
/// Maximum inclusive POSIX message priority (`0..=MQ_MAX_PRIO`).
pub const MQ_MAX_PRIO: u32 = 31;

/// SysV `IPC_PRIVATE` sentinel key (always allocates a fresh segment).
pub const IPC_PRIVATE: i32 = 0;

const _: () = assert!(FIFO_BUF_SIZE.is_power_of_two());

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

/// Named fixed-capacity FIFO byte ring buffer.
#[derive(Debug, Clone)]
pub struct FifoRing {
    name: IpcName,
    data: [u8; FIFO_BUF_SIZE],
    read_pos: usize,
    write_pos: usize,
    len: usize,
    readers: u32,
    writers: u32,
    unlinked: bool,
}

impl FifoRing {
    fn new(name: IpcName) -> Self {
        Self {
            name,
            data: [0u8; FIFO_BUF_SIZE],
            read_pos: 0,
            write_pos: 0,
            len: 0,
            readers: 0,
            writers: 0,
            unlinked: false,
        }
    }

    /// FIFO name.
    #[must_use]
    pub const fn name(&self) -> IpcName {
        self.name
    }

    /// Number of unread buffered bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no unread bytes remain.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` when the ring buffer is completely full.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == FIFO_BUF_SIZE
    }

    /// Number of free bytes available for writing.
    #[must_use]
    pub const fn available(&self) -> usize {
        FIFO_BUF_SIZE.saturating_sub(self.len)
    }

    /// Active reader count.
    #[must_use]
    pub const fn readers(&self) -> u32 {
        self.readers
    }

    /// Active writer count.
    #[must_use]
    pub const fn writers(&self) -> u32 {
        self.writers
    }

    /// Returns `true` if `unlink` has been called on this FIFO.
    #[must_use]
    pub const fn is_unlinked(&self) -> bool {
        self.unlinked
    }

    /// Writes bytes into the ring buffer.
    ///
    /// Returns `Err(Errno::Epipe)` when no readers remain, or
    /// `Err(Errno::Eagain)` when full.
    pub fn write(&mut self, src: &[u8], nonblock: bool) -> Result<usize, Errno> {
        if src.is_empty() {
            return Ok(0);
        }
        if self.readers == 0 {
            return Err(Errno::Epipe);
        }
        let avail = self.available();
        if avail == 0 {
            let _ = nonblock;
            return Err(Errno::Eagain);
        }
        let to_write = src.len().min(avail);
        for &b in src.iter().take(to_write) {
            let slot = self.data.get_mut(self.write_pos).ok_or(Errno::Eio)?;
            *slot = b;
            self.write_pos = self.write_pos.wrapping_add(1) & FIFO_BUF_MASK;
            self.len = self.len.saturating_add(1);
        }
        Ok(to_write)
    }

    /// Reads bytes from the ring buffer.
    ///
    /// Returns `Ok(0)` on EOF when empty and no writers remain, or
    /// `Err(Errno::Eagain)` when empty with active writers.
    pub fn read(&mut self, dst: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.len == 0 {
            if self.writers == 0 {
                return Ok(0);
            }
            let _ = nonblock;
            return Err(Errno::Eagain);
        }
        let to_read = dst.len().min(self.len);
        for out in dst.iter_mut().take(to_read) {
            let &b = self.data.get(self.read_pos).ok_or(Errno::Eio)?;
            *out = b;
            self.read_pos = self.read_pos.wrapping_add(1) & FIFO_BUF_MASK;
            self.len = self.len.saturating_sub(1);
        }
        Ok(to_read)
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        self.name.hash_into(hasher);
        hasher.write_u64(u64::try_from(self.read_pos).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.write_pos).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_u32(self.readers);
        hasher.write_u32(self.writers);
        hasher.write_u32(u32::from(self.unlinked));
        // Hash unread bytes in canonical FIFO order.
        let mut idx = self.read_pos;
        for _ in 0..self.len {
            if let Some(&b) = self.data.get(idx) {
                hasher.write_bytes(&[b]);
            }
            idx = idx.wrapping_add(1) & FIFO_BUF_MASK;
        }
    }

    /// Checks structural invariants of the FIFO ring buffer.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if !self.name.verify_invariants() {
            return false;
        }
        if self.len > FIFO_BUF_SIZE
            || self.read_pos >= FIFO_BUF_SIZE
            || self.write_pos >= FIFO_BUF_SIZE
        {
            return false;
        }
        let expected_write = self.read_pos.wrapping_add(self.len) & FIFO_BUF_MASK;
        expected_write == self.write_pos
    }
}

/// Generational capability handle for a [`FifoRing`].
pub type FifoId = GenId<FifoRing>;

/// Fixed-capacity arena table managing named FIFO rings.
#[derive(Debug)]
pub struct FifoTable<const N: usize = FIFO_MAX_COUNT> {
    arena: Arena<FifoRing, N>,
}

impl<const N: usize> Default for FifoTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FifoTable<N> {
    /// Creates an empty named FIFO table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            arena: Arena::new(),
        }
    }

    /// Number of live (including unlinked-but-open) FIFOs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.arena.len()
    }

    /// Returns `true` when no FIFOs exist in the table.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.arena.is_empty()
    }

    /// Returns an immutable reference to the FIFO identified by `id`.
    #[must_use]
    pub fn get(&self, id: FifoId) -> Option<&FifoRing> {
        self.arena.get(id)
    }

    /// Looks up a live (not unlinked) FIFO by name.
    pub fn find(&self, name: &[u8]) -> Result<FifoId, Errno> {
        let parsed = IpcName::new(name)?;
        self.arena
            .iter()
            .find(|(_, fifo)| !fifo.unlinked && fifo.name == parsed)
            .map(|(id, _)| id)
            .ok_or(Errno::Enoent)
    }

    /// Creates a new named FIFO (`mkfifo`). Fails with `Eexist` if already present.
    pub fn mkfifo(&mut self, name: &[u8]) -> Result<FifoId, Errno> {
        let parsed = IpcName::new(name)?;
        if self.find(name).is_ok() {
            return Err(Errno::Eexist);
        }
        self.arena.insert(FifoRing::new(parsed))
    }

    /// Opens an existing named FIFO for reading, writing, or both.
    pub fn open(&mut self, name: &[u8], read: bool, write: bool) -> Result<FifoId, Errno> {
        if !read && !write {
            return Err(Errno::Einval);
        }
        let id = self.find(name)?;
        let fifo = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        if read {
            fifo.readers = fifo.readers.saturating_add(1);
        }
        if write {
            fifo.writers = fifo.writers.saturating_add(1);
        }
        Ok(id)
    }

    /// Closes reader and/or writer handles on `id`.
    ///
    /// Returns `Ok(true)` if the FIFO was unlinked and reclaimed.
    pub fn close(&mut self, id: FifoId, read: bool, write: bool) -> Result<bool, Errno> {
        let should_remove = {
            let fifo = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
            if read {
                fifo.readers = fifo.readers.saturating_sub(1);
            }
            if write {
                fifo.writers = fifo.writers.saturating_sub(1);
            }
            fifo.unlinked && fifo.readers == 0 && fifo.writers == 0
        };
        if should_remove {
            let _ = self.arena.remove(id);
            return Ok(true);
        }
        Ok(false)
    }

    /// Unlinks a named FIFO. Reclaims immediately if no readers or writers remain.
    pub fn unlink(&mut self, name: &[u8]) -> Result<bool, Errno> {
        let id = self.find(name)?;
        let remove_now = {
            let fifo = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
            fifo.unlinked = true;
            fifo.readers == 0 && fifo.writers == 0
        };
        if remove_now {
            let _ = self.arena.remove(id);
            return Ok(true);
        }
        Ok(false)
    }

    /// Writes bytes to the FIFO identified by `id`.
    pub fn write(&mut self, id: FifoId, src: &[u8], nonblock: bool) -> Result<usize, Errno> {
        let fifo = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        fifo.write(src, nonblock)
    }

    /// Reads bytes from the FIFO identified by `id`.
    pub fn read(&mut self, id: FifoId, dst: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        let fifo = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        fifo.read(dst, nonblock)
    }

    /// Computes a deterministic 64-bit FNV-1a hash of all live FIFOs.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(u64::try_from(self.arena.len()).unwrap_or(0));
        for (id, fifo) in self.arena.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            fifo.hash_into(&mut hasher);
        }
        hasher.finish()
    }

    /// Verifies invariants across all live FIFOs (no duplicate active names).
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        let mut count: usize = 0;
        for (id_a, fifo_a) in self.arena.iter() {
            count = count.saturating_add(1);
            if !fifo_a.verify_invariants() {
                return false;
            }
            if !fifo_a.unlinked {
                for (id_b, fifo_b) in self.arena.iter() {
                    if id_b.index() > id_a.index() && !fifo_b.unlinked && fifo_b.name == fifo_a.name
                    {
                        return false;
                    }
                }
            }
        }
        count == self.arena.len()
    }
}

/// Single entry inside a [`MessageQueue`].
#[derive(Debug, Copy, Clone)]
pub struct MqMessage {
    prio: u32,
    seq: u64,
    sender: Pid,
    sent_at: LogicalTick,
    len: usize,
    payload: [u8; MQ_MAX_MSG_SIZE],
}

impl MqMessage {
    /// Priority of this message (`0..=MQ_MAX_PRIO`).
    #[must_use]
    pub const fn prio(&self) -> u32 {
        self.prio
    }

    /// Monotonic enqueue sequence number for FIFO tie-breaking.
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.seq
    }

    /// Sender process identifier.
    #[must_use]
    pub const fn sender(&self) -> Pid {
        self.sender
    }

    /// Logical tick when the message was enqueued.
    #[must_use]
    pub const fn sent_at(&self) -> LogicalTick {
        self.sent_at
    }

    /// Payload length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the message payload is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.prio);
        hasher.write_u64(self.seq);
        hasher.write_u32(self.sender.0);
        hasher.write_u64(self.sent_at.0);
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        let data = self.payload.get(..self.len).unwrap_or(&[]);
        hasher.write_bytes(data);
    }

    fn verify_invariants(&self, max_msg_size: usize) -> bool {
        if self.prio > MQ_MAX_PRIO || self.len > max_msg_size || self.len > MQ_MAX_MSG_SIZE {
            return false;
        }
        if let Some(tail) = self.payload.get(self.len..) {
            for &b in tail {
                if b != 0 {
                    return false;
                }
            }
        }
        true
    }
}

/// Priority-ordered bounded POSIX message queue.
///
/// Higher `prio` values are dequeued first; ties are broken strictly by lowest
/// insertion sequence number (FIFO within equal priority).
#[derive(Debug, Clone)]
pub struct MessageQueue {
    name: IpcName,
    max_msgs: usize,
    max_msg_size: usize,
    slots: [Option<MqMessage>; MQ_MAX_MSGS],
    len: usize,
    next_seq: u64,
    open_count: u32,
    unlinked: bool,
}

impl MessageQueue {
    fn new(name: IpcName, max_msgs: usize, max_msg_size: usize) -> Result<Self, Errno> {
        if max_msgs == 0
            || max_msgs > MQ_MAX_MSGS
            || max_msg_size == 0
            || max_msg_size > MQ_MAX_MSG_SIZE
        {
            return Err(Errno::Einval);
        }
        Ok(Self {
            name,
            max_msgs,
            max_msg_size,
            slots: [None; MQ_MAX_MSGS],
            len: 0,
            next_seq: 1,
            open_count: 1,
            unlinked: false,
        })
    }

    /// Queue name.
    #[must_use]
    pub const fn name(&self) -> IpcName {
        self.name
    }

    /// Configured maximum number of queued messages.
    #[must_use]
    pub const fn max_msgs(&self) -> usize {
        self.max_msgs
    }

    /// Configured maximum payload size per message.
    #[must_use]
    pub const fn max_msg_size(&self) -> usize {
        self.max_msg_size
    }

    /// Current number of queued messages.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the queue contains no messages.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` when the queue is at `max_msgs`.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len >= self.max_msgs
    }

    /// Current number of open descriptors referencing this queue.
    #[must_use]
    pub const fn open_count(&self) -> u32 {
        self.open_count
    }

    /// Returns `true` if `mq_unlink` has been called.
    #[must_use]
    pub const fn is_unlinked(&self) -> bool {
        self.unlinked
    }

    /// Enqueues a message with priority `prio` (`0..=MQ_MAX_PRIO`).
    ///
    /// Returns `Errno::Einval` for invalid priority, `Errno::E2big` if `data`
    /// exceeds `max_msg_size`, or `Errno::Eagain` when full.
    pub fn mq_send(
        &mut self,
        sender: Pid,
        data: &[u8],
        prio: u32,
        tick: LogicalTick,
    ) -> Result<(), Errno> {
        if prio > MQ_MAX_PRIO {
            return Err(Errno::Einval);
        }
        if data.len() > self.max_msg_size {
            return Err(Errno::E2big);
        }
        if self.len >= self.max_msgs {
            return Err(Errno::Eagain);
        }
        let mut payload = [0u8; MQ_MAX_MSG_SIZE];
        let dst = payload.get_mut(..data.len()).ok_or(Errno::E2big)?;
        dst.copy_from_slice(data);

        for slot in &mut self.slots {
            if slot.is_none() {
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1).max(1);
                *slot = Some(MqMessage {
                    prio,
                    seq,
                    sender,
                    sent_at: tick,
                    len: data.len(),
                    payload,
                });
                self.len = self.len.saturating_add(1);
                return Ok(());
            }
        }
        Err(Errno::Eagain)
    }

    /// Dequeues the highest-priority message (FIFO within equal priority).
    ///
    /// Returns `(bytes_copied, prio, sender)`. Fails with `Errno::Eagain` if
    /// empty or `Errno::E2big` if `dst` is smaller than the message payload.
    pub fn mq_receive(&mut self, dst: &mut [u8]) -> Result<(usize, u32, Pid), Errno> {
        let mut best_idx: Option<usize> = None;
        let mut best_prio: u32 = 0;
        let mut best_seq: u64 = u64::MAX;

        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(msg) = slot {
                let better = match best_idx {
                    None => true,
                    Some(_) => {
                        msg.prio > best_prio || (msg.prio == best_prio && msg.seq < best_seq)
                    }
                };
                if better {
                    best_idx = Some(idx);
                    best_prio = msg.prio;
                    best_seq = msg.seq;
                }
            }
        }

        let target_idx = best_idx.ok_or(Errno::Eagain)?;
        let slot = self.slots.get_mut(target_idx).ok_or(Errno::Eagain)?;
        let msg = slot.as_ref().ok_or(Errno::Eagain)?;
        if dst.len() < msg.len {
            return Err(Errno::E2big);
        }
        let msg_len = msg.len;
        let msg_prio = msg.prio;
        let msg_sender = msg.sender;
        let src = msg.payload.get(..msg_len).ok_or(Errno::Eio)?;
        let out = dst.get_mut(..msg_len).ok_or(Errno::E2big)?;
        out.copy_from_slice(src);
        *slot = None;
        self.len = self.len.saturating_sub(1);
        Ok((msg_len, msg_prio, msg_sender))
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        self.name.hash_into(hasher);
        hasher.write_u64(u64::try_from(self.max_msgs).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.max_msg_size).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_u64(self.next_seq);
        hasher.write_u32(self.open_count);
        hasher.write_u32(u32::from(self.unlinked));
        for slot in &self.slots {
            if let Some(msg) = slot {
                hasher.write_u32(1);
                msg.hash_into(hasher);
            } else {
                hasher.write_u32(0);
            }
        }
    }

    /// Checks structural invariants of the message queue.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if !self.name.verify_invariants() {
            return false;
        }
        if self.max_msgs == 0
            || self.max_msgs > MQ_MAX_MSGS
            || self.max_msg_size == 0
            || self.max_msg_size > MQ_MAX_MSG_SIZE
        {
            return false;
        }
        if self.next_seq == 0 {
            return false;
        }
        let mut counted: usize = 0;
        for (i, slot) in self.slots.iter().enumerate() {
            if let Some(msg_i) = slot {
                counted = counted.saturating_add(1);
                if !msg_i.verify_invariants(self.max_msg_size) || msg_i.seq >= self.next_seq {
                    return false;
                }
                for (j, other) in self.slots.iter().enumerate() {
                    if j > i
                        && let Some(msg_j) = other
                        && msg_j.seq == msg_i.seq
                    {
                        return false;
                    }
                }
            }
        }
        counted == self.len && self.len <= self.max_msgs
    }
}

/// Generational capability handle for a [`MessageQueue`].
pub type MqId = GenId<MessageQueue>;

/// Fixed-capacity arena table managing priority-ordered POSIX message queues.
#[derive(Debug)]
pub struct MqTable<const N: usize = MQ_MAX_QUEUES> {
    arena: Arena<MessageQueue, N>,
}

impl<const N: usize> Default for MqTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> MqTable<N> {
    /// Creates an empty message queue table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            arena: Arena::new(),
        }
    }

    /// Number of live (including unlinked-but-open) message queues.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.arena.len()
    }

    /// Returns `true` when no message queues exist.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.arena.is_empty()
    }

    /// Returns an immutable reference to the queue identified by `id`.
    #[must_use]
    pub fn get(&self, id: MqId) -> Option<&MessageQueue> {
        self.arena.get(id)
    }

    /// Looks up a live (not unlinked) message queue by name.
    pub fn find(&self, name: &[u8]) -> Result<MqId, Errno> {
        let parsed = IpcName::new(name)?;
        self.arena
            .iter()
            .find(|(_, mq)| !mq.unlinked && mq.name == parsed)
            .map(|(id, _)| id)
            .ok_or(Errno::Enoent)
    }

    /// Creates (or opens if `!exclusive`) a named message queue.
    pub fn create(
        &mut self,
        name: &[u8],
        max_msgs: usize,
        max_msg_size: usize,
        exclusive: bool,
    ) -> Result<MqId, Errno> {
        let parsed = IpcName::new(name)?;
        if let Ok(existing) = self.find(name) {
            if exclusive {
                return Err(Errno::Eexist);
            }
            if let Some(mq) = self.arena.get_mut(existing) {
                mq.open_count = mq.open_count.saturating_add(1);
            }
            return Ok(existing);
        }
        let mq = MessageQueue::new(parsed, max_msgs, max_msg_size)?;
        self.arena.insert(mq)
    }

    /// Opens an existing named message queue and increments its open count.
    pub fn open(&mut self, name: &[u8]) -> Result<MqId, Errno> {
        let id = self.find(name)?;
        let mq = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        mq.open_count = mq.open_count.saturating_add(1);
        Ok(id)
    }

    /// Decrements open count on `id`, reclaiming if unlinked and count reaches zero.
    pub fn close(&mut self, id: MqId) -> Result<bool, Errno> {
        let should_remove = {
            let mq = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
            mq.open_count = mq.open_count.saturating_sub(1);
            mq.unlinked && mq.open_count == 0
        };
        if should_remove {
            let _ = self.arena.remove(id);
            return Ok(true);
        }
        Ok(false)
    }

    /// Unlinks a named message queue. Reclaims immediately if `open_count == 0`.
    pub fn unlink(&mut self, name: &[u8]) -> Result<bool, Errno> {
        let id = self.find(name)?;
        let remove_now = {
            let mq = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
            mq.unlinked = true;
            mq.open_count == 0
        };
        if remove_now {
            let _ = self.arena.remove(id);
            return Ok(true);
        }
        Ok(false)
    }

    /// Sends a message to the queue identified by `id`.
    pub fn mq_send(
        &mut self,
        id: MqId,
        sender: Pid,
        data: &[u8],
        prio: u32,
        tick: LogicalTick,
    ) -> Result<(), Errno> {
        let mq = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        mq.mq_send(sender, data, prio, tick)
    }

    /// Receives the highest-priority message from the queue identified by `id`.
    pub fn mq_receive(&mut self, id: MqId, dst: &mut [u8]) -> Result<(usize, u32, Pid), Errno> {
        let mq = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        mq.mq_receive(dst)
    }

    /// Computes a deterministic 64-bit FNV-1a hash of all live message queues.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(u64::try_from(self.arena.len()).unwrap_or(0));
        for (id, mq) in self.arena.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            mq.hash_into(&mut hasher);
        }
        hasher.finish()
    }

    /// Verifies invariants across all live message queues (no duplicate active names).
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        let mut count: usize = 0;
        for (id_a, mq_a) in self.arena.iter() {
            count = count.saturating_add(1);
            if !mq_a.verify_invariants() {
                return false;
            }
            if !mq_a.unlinked {
                for (id_b, mq_b) in self.arena.iter() {
                    if id_b.index() > id_a.index() && !mq_b.unlinked && mq_b.name == mq_a.name {
                        return false;
                    }
                }
            }
        }
        count == self.arena.len()
    }
}

/// Unified container combining shared memory, named FIFOs, and message queues.
#[derive(Debug)]
pub struct IpcExtrasState {
    /// POSIX/SysV shared memory table.
    pub shm: ShmTable,
    /// Named FIFO ring buffer table.
    pub fifos: FifoTable,
    /// Priority-ordered POSIX message queue table.
    pub mqs: MqTable,
}

impl Default for IpcExtrasState {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcExtrasState {
    /// Creates an empty [`IpcExtrasState`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            shm: ShmTable::new(),
            fifos: FifoTable::new(),
            mqs: MqTable::new(),
        }
    }

    /// Computes a combined deterministic 64-bit FNV-1a hash of all IPC extras state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.shm.hash_state());
        hasher.write_u64(self.fifos.hash_state());
        hasher.write_u64(self.mqs.hash_state());
        hasher.finish()
    }

    /// Verifies invariants across shared memory, FIFOs, and message queues.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        self.shm.verify_invariants()
            && self.fifos.verify_invariants()
            && self.mqs.verify_invariants()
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
