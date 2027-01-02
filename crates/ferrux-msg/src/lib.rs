// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity SysV message queues subsystem for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`MsgTable`] / [`MsgQueue`]: bounded SysV message queues supporting
//!   [`MsgTable::msgget`] (`IPC_PRIVATE`, `IPC_CREAT`, `IPC_EXCL`),
//!   [`MsgTable::msgctl`] (`IPC_STAT`, `IPC_RMID` -> [`MsgError::Eidrm`]),
//!   [`MsgTable::msgsnd`], and [`MsgTable::msgrcv`].
//! - Standard Linux `mtype` selection rules (`0` = first, `> 0` = exact match
//!   or [`MSG_EXCEPT`], `< 0` = lowest `mtype <= |msgtyp|`), with strict FIFO
//!   tie-breaking on equal `mtype`.
//! - [`MSG_NOERROR`] truncation (otherwise [`MsgError::E2big`] leaving the
//!   message queued) and [`IPC_NOWAIT`] returning [`MsgError::Enomsg`] on empty
//!   match / [`MsgError::Eagain`] when full or over `msg_qbytes`.
//! - Deterministic [`MsgTable::hash_state`] and [`MsgTable::verify_invariants`]
//!   helpers for deterministic simulation testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use ferrux_types::{DeterministicHasher, Errno, LogicalTick, Pid};

/// SysV `IPC_PRIVATE` sentinel key (always allocates a fresh queue).
pub const IPC_PRIVATE: i32 = 0;
/// Create queue if key does not exist.
pub const IPC_CREAT: u32 = 0o1000;
/// Fail with [`MsgError::Eexist`] if key exists and [`IPC_CREAT`] is set.
pub const IPC_EXCL: u32 = 0o2000;
/// Non-blocking flag (`Eagain` on full queue in `msgsnd`, `Enomsg` in `msgrcv`).
pub const IPC_NOWAIT: u32 = 0o4000;

/// Control command: remove message queue immediately (subsequent ops return `Eidrm`).
pub const IPC_RMID: u32 = 0;
/// Control command: copy queue metadata into [`MsqidDs`].
pub const IPC_STAT: u32 = 2;

/// Truncate message payload if larger than caller buffer instead of returning `E2big`.
pub const MSG_NOERROR: u32 = 0o10000;
/// When `msgtyp > 0`, receive the first message with `mtype != msgtyp`.
pub const MSG_EXCEPT: u32 = 0o20000;

/// Permission mode bitmask (`rwxrwxrwx`).
pub const IPC_MODE_MASK: u32 = 0o777;

/// Maximum number of concurrent SysV message queues in [`MsgTable`].
pub const MSGMNI: usize = 16;
/// Default maximum total queued bytes per message queue (`msg_qbytes`).
pub const MSGMNB: usize = 1024;
/// Maximum payload size in bytes for a single message.
pub const MSGMAX: usize = 256;
/// Maximum number of queued messages in a single [`MsgQueue`].
pub const MSG_MAX_PER_QUEUE: usize = 16;
/// Maximum number of recently removed queue IDs remembered for [`MsgError::Eidrm`].
pub const MSG_REMOVED_HISTORY: usize = 32;

/// Canonical SysV message queue identifier (`int msqid`).
pub type MsqId = i32;

/// SysV message queue error codes matching Linux `asm-generic/errno.h`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum MsgError {
    Eperm = 1,
    Enoent = 2,
    E2big = 7,
    Eagain = 11,
    Eacces = 13,
    Eexist = 17,
    Einval = 22,
    Enospc = 28,
    Enomsg = 42,
    Eidrm = 43,
}

impl MsgError {
    /// Encodes the error into a negative Linux ABI syscall return value (`-errno`).
    #[must_use]
    pub const fn to_kernel_ret(self) -> isize {
        match self {
            Self::Eperm => -1,
            Self::Enoent => -2,
            Self::E2big => -7,
            Self::Eagain => -11,
            Self::Eacces => -13,
            Self::Eexist => -17,
            Self::Einval => -22,
            Self::Enospc => -28,
            Self::Enomsg => -42,
            Self::Eidrm => -43,
        }
    }

    /// Converts to [`ferrux_types::Errno`] when representable in `Errno`.
    #[must_use]
    pub const fn as_errno(self) -> Option<Errno> {
        match self {
            Self::Eperm => Some(Errno::Eperm),
            Self::Enoent => Some(Errno::Enoent),
            Self::E2big => Some(Errno::E2big),
            Self::Eagain => Some(Errno::Eagain),
            Self::Eacces => Some(Errno::Eacces),
            Self::Eexist => Some(Errno::Eexist),
            Self::Einval => Some(Errno::Einval),
            Self::Enospc => Some(Errno::Enospc),
            Self::Enomsg | Self::Eidrm => None,
        }
    }

    /// Maps a [`ferrux_types::Errno`] into [`MsgError`] when represented.
    #[must_use]
    pub const fn from_errno(err: Errno) -> Option<Self> {
        match err {
            Errno::Eperm => Some(Self::Eperm),
            Errno::Enoent => Some(Self::Enoent),
            Errno::E2big => Some(Self::E2big),
            Errno::Eagain => Some(Self::Eagain),
            Errno::Eacces => Some(Self::Eacces),
            Errno::Eexist => Some(Self::Eexist),
            Errno::Einval => Some(Self::Einval),
            Errno::Enospc => Some(Self::Enospc),
            _ => None,
        }
    }
}

impl fmt::Display for MsgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Eperm => "EPERM",
            Self::Enoent => "ENOENT",
            Self::E2big => "E2BIG",
            Self::Eagain => "EAGAIN",
            Self::Eacces => "EACCES",
            Self::Eexist => "EEXIST",
            Self::Einval => "EINVAL",
            Self::Enospc => "ENOSPC",
            Self::Enomsg => "ENOMSG",
            Self::Eidrm => "EIDRM",
        };
        f.write_str(name)
    }
}

/// Snapshot metadata matching Linux `struct msqid_ds`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MsqidDs {
    pub key: i32,
    pub mode: u16,
    pub msg_stime: LogicalTick,
    pub msg_rtime: LogicalTick,
    pub msg_ctime: LogicalTick,
    pub msg_cbytes: usize,
    pub msg_qnum: usize,
    pub msg_qbytes: usize,
    pub msg_lspid: Pid,
    pub msg_lrpid: Pid,
}

/// Single fixed-capacity queued SysV message entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MsgEntry {
    active: bool,
    mtype: i64,
    seq: u64,
    len: usize,
    data: [u8; MSGMAX],
}

impl MsgEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            mtype: 0,
            seq: 0,
            len: 0,
            data: [0u8; MSGMAX],
        }
    }

    fn payload(&self) -> &[u8] {
        self.data.get(..self.len).unwrap_or(&[])
    }

    fn clear(&mut self) {
        self.active = false;
        self.mtype = 0;
        self.seq = 0;
        self.len = 0;
        self.data.fill(0);
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.active));
        if self.active {
            hasher.write_u64(
                self.mtype
                    .to_ne_bytes()
                    .iter()
                    .fold(0u64, |acc, &b| acc.wrapping_shl(8) | u64::from(b)),
            );
            hasher.write_u64(self.seq);
            hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
            hasher.write_bytes(self.payload());
        }
    }
}

/// Single fixed-capacity SysV message queue.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MsgQueue {
    id: MsqId,
    key: i32,
    mode: u16,
    msg_stime: LogicalTick,
    msg_rtime: LogicalTick,
    msg_ctime: LogicalTick,
    msg_cbytes: usize,
    msg_qnum: usize,
    msg_qbytes: usize,
    msg_lspid: Pid,
    msg_lrpid: Pid,
    next_seq: u64,
    entries: [MsgEntry; MSG_MAX_PER_QUEUE],
}

impl MsgQueue {
    const fn new(id: MsqId, key: i32, mode: u16, now: LogicalTick, qbytes: usize) -> Self {
        Self {
            id,
            key,
            mode,
            msg_stime: LogicalTick(0),
            msg_rtime: LogicalTick(0),
            msg_ctime: now,
            msg_cbytes: 0,
            msg_qnum: 0,
            msg_qbytes: qbytes,
            msg_lspid: Pid(0),
            msg_lrpid: Pid(0),
            next_seq: 1,
            entries: [MsgEntry::empty(); MSG_MAX_PER_QUEUE],
        }
    }

    /// Returns a metadata snapshot equivalent to `IPC_STAT`.
    #[must_use]
    pub const fn stat(&self) -> MsqidDs {
        MsqidDs {
            key: self.key,
            mode: self.mode,
            msg_stime: self.msg_stime,
            msg_rtime: self.msg_rtime,
            msg_ctime: self.msg_ctime,
            msg_cbytes: self.msg_cbytes,
            msg_qnum: self.msg_qnum,
            msg_qbytes: self.msg_qbytes,
            msg_lspid: self.msg_lspid,
            msg_lrpid: self.msg_lrpid,
        }
    }

    /// Returns the queue identifier.
    #[must_use]
    pub const fn id(&self) -> MsqId {
        self.id
    }

    /// Enqueues a message into this queue without blocking.
    pub fn send(
        &mut self,
        mtype: i64,
        data: &[u8],
        _msgflg: u32,
        pid: Pid,
        now: LogicalTick,
    ) -> Result<(), MsgError> {
        if mtype <= 0 || data.len() > MSGMAX {
            return Err(MsgError::Einval);
        }
        if self.msg_qnum >= MSG_MAX_PER_QUEUE {
            return Err(MsgError::Eagain);
        }
        let new_bytes = self
            .msg_cbytes
            .checked_add(data.len())
            .ok_or(MsgError::Eagain)?;
        if new_bytes > self.msg_qbytes {
            return Err(MsgError::Eagain);
        }

        let mut free_idx = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            if !entry.active {
                free_idx = Some(idx);
                break;
            }
        }
        let idx = free_idx.ok_or(MsgError::Eagain)?;
        let slot = self.entries.get_mut(idx).ok_or(MsgError::Eagain)?;

        let mut buf = [0u8; MSGMAX];
        for (dst_idx, &byte) in data.iter().enumerate() {
            let dst = buf.get_mut(dst_idx).ok_or(MsgError::Einval)?;
            *dst = byte;
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        *slot = MsgEntry {
            active: true,
            mtype,
            seq,
            len: data.len(),
            data: buf,
        };
        self.msg_qnum = self.msg_qnum.saturating_add(1);
        self.msg_cbytes = new_bytes;
        self.msg_stime = now;
        self.msg_lspid = pid;
        Ok(())
    }

    /// Finds the index of the best matching message according to Linux `msgrcv` rules.
    fn select_index(&self, msgtyp: i64, msgflg: u32) -> Option<usize> {
        let mut chosen: Option<(usize, i64, u64)> = None;
        let except = (msgflg & MSG_EXCEPT) != 0;

        for (idx, entry) in self.entries.iter().enumerate() {
            if !entry.active {
                continue;
            }
            let eligible = if msgtyp == 0 {
                true
            } else if msgtyp > 0 {
                if except {
                    entry.mtype != msgtyp
                } else {
                    entry.mtype == msgtyp
                }
            } else {
                // msgtyp < 0: lowest mtype <= |msgtyp| (safe for i64::MIN).
                let limit = msgtyp.unsigned_abs();
                match u64::try_from(entry.mtype) {
                    Ok(mt) => mt <= limit,
                    Err(_) => false,
                }
            };

            if !eligible {
                continue;
            }

            let replace = match chosen {
                None => true,
                Some((_, best_mtype, best_seq)) => {
                    if msgtyp < 0 {
                        entry.mtype < best_mtype
                            || (entry.mtype == best_mtype && entry.seq < best_seq)
                    } else {
                        entry.seq < best_seq
                    }
                }
            };

            if replace {
                chosen = Some((idx, entry.mtype, entry.seq));
            }
        }

        chosen.map(|(idx, _, _)| idx)
    }

    /// Receives and removes the best matching message into `out`, returning `(mtype, bytes_copied)`.
    pub fn recv(
        &mut self,
        msgtyp: i64,
        out: &mut [u8],
        msgflg: u32,
        pid: Pid,
        now: LogicalTick,
    ) -> Result<(i64, usize), MsgError> {
        let idx = self.select_index(msgtyp, msgflg).ok_or(MsgError::Enomsg)?;
        let entry = self.entries.get(idx).ok_or(MsgError::Enomsg)?;
        let msg_len = entry.len;
        let mtype = entry.mtype;

        let copy_len = if msg_len > out.len() {
            if (msgflg & MSG_NOERROR) == 0 {
                return Err(MsgError::E2big);
            }
            out.len()
        } else {
            msg_len
        };

        for (i, &byte) in entry.payload().iter().take(copy_len).enumerate() {
            let dst = out.get_mut(i).ok_or(MsgError::Einval)?;
            *dst = byte;
        }

        let slot = self.entries.get_mut(idx).ok_or(MsgError::Enomsg)?;
        slot.clear();
        self.msg_qnum = self.msg_qnum.saturating_sub(1);
        self.msg_cbytes = self.msg_cbytes.saturating_sub(msg_len);
        self.msg_rtime = now;
        self.msg_lrpid = pid;
        Ok((mtype, copy_len))
    }

    /// Checks internal queue accounting and entry invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.id <= 0 {
            return false;
        }
        let mut count: usize = 0;
        let mut bytes: usize = 0;
        for entry in &self.entries {
            if entry.active {
                if entry.mtype <= 0 || entry.len > MSGMAX || entry.seq >= self.next_seq {
                    return false;
                }
                count = count.saturating_add(1);
                bytes = match bytes.checked_add(entry.len) {
                    Some(b) => b,
                    None => return false,
                };
                for (idx, &b) in entry.data.iter().enumerate() {
                    if idx >= entry.len && b != 0 {
                        return false;
                    }
                }
            }
        }
        count == self.msg_qnum && bytes == self.msg_cbytes && bytes <= self.msg_qbytes
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(
            self.id
                .to_ne_bytes()
                .iter()
                .fold(0u32, |acc, &b| acc.wrapping_shl(8) | u32::from(b)),
        );
        hasher.write_u32(
            self.key
                .to_ne_bytes()
                .iter()
                .fold(0u32, |acc, &b| acc.wrapping_shl(8) | u32::from(b)),
        );
        hasher.write_u32(u32::from(self.mode));
        hasher.write_u64(self.msg_stime.0);
        hasher.write_u64(self.msg_rtime.0);
        hasher.write_u64(self.msg_ctime.0);
        hasher.write_u64(u64::try_from(self.msg_cbytes).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.msg_qnum).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.msg_qbytes).unwrap_or(0));
        hasher.write_u32(self.msg_lspid.0);
        hasher.write_u32(self.msg_lrpid.0);
        hasher.write_u64(self.next_seq);
        for entry in &self.entries {
            entry.hash_into(hasher);
        }
    }
}

/// Deterministic fixed-capacity SysV message queue namespace table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsgTable {
    next_id: MsqId,
    default_qbytes: usize,
    removed_ids: [MsqId; MSG_REMOVED_HISTORY],
    removed_head: usize,
    removed_count: usize,
    slots: [Option<MsgQueue>; MSGMNI],
}

impl Default for MsgTable {
    fn default() -> Self {
        Self::new()
    }
}

impl MsgTable {
    /// Creates an empty [`MsgTable`] with default queue byte capacity [`MSGMNB`].
    #[must_use]
    pub const fn new() -> Self {
        Self::with_qbytes(MSGMNB)
    }

    /// Creates an empty [`MsgTable`] with a custom per-queue `msg_qbytes` limit.
    #[must_use]
    pub const fn with_qbytes(default_qbytes: usize) -> Self {
        Self {
            next_id: 1,
            default_qbytes,
            removed_ids: [0; MSG_REMOVED_HISTORY],
            removed_head: 0,
            removed_count: 0,
            slots: [None; MSGMNI],
        }
    }

    fn is_removed(&self, msqid: MsqId) -> bool {
        if msqid <= 0 {
            return false;
        }
        for &id in self.removed_ids.iter().take(self.removed_count) {
            if id == msqid {
                return true;
            }
        }
        false
    }

    fn record_removed(&mut self, msqid: MsqId) {
        if let Some(slot) = self.removed_ids.get_mut(self.removed_head) {
            *slot = msqid;
        }
        let next = self.removed_head.saturating_add(1);
        self.removed_head = if next >= MSG_REMOVED_HISTORY { 0 } else { next };
        if self.removed_count < MSG_REMOVED_HISTORY {
            self.removed_count = self.removed_count.saturating_add(1);
        }
    }

    fn find_slot_by_id(&self, msqid: MsqId) -> Result<usize, MsgError> {
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(q) = slot
                && q.id == msqid
            {
                return Ok(idx);
            }
        }
        if self.is_removed(msqid) {
            Err(MsgError::Eidrm)
        } else {
            Err(MsgError::Einval)
        }
    }

    fn allocate_queue(&mut self, key: i32, mode: u16, now: LogicalTick) -> Result<MsqId, MsgError> {
        let mut free_idx = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.is_none() {
                free_idx = Some(idx);
                break;
            }
        }
        let idx = free_idx.ok_or(MsgError::Enospc)?;
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(MsgError::Enospc)?;
        let slot = self.slots.get_mut(idx).ok_or(MsgError::Enospc)?;
        *slot = Some(MsgQueue::new(id, key, mode, now, self.default_qbytes));
        Ok(id)
    }

    /// SysV `msgget`: opens an existing queue or creates a new one.
    pub fn msgget(&mut self, key: i32, msgflg: u32, now: LogicalTick) -> Result<MsqId, MsgError> {
        let mode = u16::try_from(msgflg & IPC_MODE_MASK).unwrap_or(0);
        if key == IPC_PRIVATE {
            return self.allocate_queue(key, mode, now);
        }

        for slot in &self.slots {
            if let Some(q) = slot
                && q.key == key
            {
                if (msgflg & IPC_CREAT) != 0 && (msgflg & IPC_EXCL) != 0 {
                    return Err(MsgError::Eexist);
                }
                return Ok(q.id);
            }
        }

        if (msgflg & IPC_CREAT) == 0 {
            return Err(MsgError::Enoent);
        }
        self.allocate_queue(key, mode, now)
    }

    /// SysV `msgctl`: supports [`IPC_STAT`] and [`IPC_RMID`].
    pub fn msgctl(
        &mut self,
        msqid: MsqId,
        cmd: u32,
        now: LogicalTick,
    ) -> Result<Option<MsqidDs>, MsgError> {
        let idx = self.find_slot_by_id(msqid)?;
        match cmd {
            IPC_STAT => {
                let q = self
                    .slots
                    .get(idx)
                    .and_then(Option::as_ref)
                    .ok_or(MsgError::Eidrm)?;
                Ok(Some(q.stat()))
            }
            IPC_RMID => {
                let slot = self.slots.get_mut(idx).ok_or(MsgError::Eidrm)?;
                if let Some(q) = slot.as_mut() {
                    q.msg_ctime = now;
                }
                *slot = None;
                self.record_removed(msqid);
                Ok(None)
            }
            _ => Err(MsgError::Einval),
        }
    }

    /// SysV `msgsnd`: appends a message to queue `msqid`.
    pub fn msgsnd(
        &mut self,
        msqid: MsqId,
        mtype: i64,
        data: &[u8],
        msgflg: u32,
        pid: Pid,
        now: LogicalTick,
    ) -> Result<(), MsgError> {
        let idx = self.find_slot_by_id(msqid)?;
        let q = self
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(MsgError::Eidrm)?;
        q.send(mtype, data, msgflg, pid, now)
    }

    /// SysV `msgrcv`: removes and copies a matching message into `out`.
    pub fn msgrcv(
        &mut self,
        msqid: MsqId,
        msgtyp: i64,
        out: &mut [u8],
        msgflg: u32,
        pid: Pid,
        now: LogicalTick,
    ) -> Result<(i64, usize), MsgError> {
        let idx = self.find_slot_by_id(msqid)?;
        let q = self
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(MsgError::Eidrm)?;
        q.recv(msgtyp, out, msgflg, pid, now)
    }

    /// Verifies invariants across all active queues and table metadata.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.next_id <= 0
            || self.removed_head >= MSG_REMOVED_HISTORY
            || self.removed_count > MSG_REMOVED_HISTORY
        {
            return false;
        }
        for (i, slot_i) in self.slots.iter().enumerate() {
            if let Some(q_i) = slot_i {
                if !q_i.verify_invariants() {
                    return false;
                }
                for (j, slot_j) in self.slots.iter().enumerate() {
                    if i != j
                        && let Some(q_j) = slot_j
                        && (q_i.id == q_j.id || (q_i.key != IPC_PRIVATE && q_i.key == q_j.key))
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Returns the maximum number of concurrent message queues (`MSGMNI`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        MSGMNI
    }

    /// Returns the number of currently active message queues.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` when no message queues are currently active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.iter().all(Option::is_none)
    }

    /// Looks up an active queue by identifier for read-only inspection.
    #[must_use]
    pub fn get(&self, msqid: MsqId) -> Option<&MsgQueue> {
        let idx = self.find_slot_by_id(msqid).ok()?;
        self.slots.get(idx).and_then(Option::as_ref)
    }

    /// Verifies invariants across all active queues, returning [`Errno::Einval`] on violation.
    pub fn check_invariants(&self) -> Result<(), Errno> {
        if self.verify_invariants() {
            Ok(())
        } else {
            Err(Errno::Einval)
        }
    }

    /// Feeds the canonical state of the table into `hasher`.
    pub fn hash_state_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(
            self.next_id
                .to_ne_bytes()
                .iter()
                .fold(0u32, |acc, &b| acc.wrapping_shl(8) | u32::from(b)),
        );
        hasher.write_u64(u64::try_from(self.default_qbytes).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.removed_head).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.removed_count).unwrap_or(0));
        for &id in self.removed_ids.iter().take(self.removed_count) {
            hasher.write_u32(
                id.to_ne_bytes()
                    .iter()
                    .fold(0u32, |acc, &b| acc.wrapping_shl(8) | u32::from(b)),
            );
        }
        for slot in &self.slots {
            match slot {
                None => hasher.write_u32(0),
                Some(q) => {
                    hasher.write_u32(1);
                    q.hash_into(hasher);
                }
            }
        }
    }

    /// Computes a deterministic 64-bit FNV-1a state digest of the entire table.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state_into(&mut hasher);
        hasher.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msg_error_errno_round_trip() {
        for err in [
            MsgError::Eperm,
            MsgError::Enoent,
            MsgError::E2big,
            MsgError::Eagain,
            MsgError::Eacces,
            MsgError::Eexist,
            MsgError::Einval,
            MsgError::Enospc,
        ] {
            let mapped = err.as_errno().expect("errno mapping expected");
            assert_eq!(MsgError::from_errno(mapped), Some(err));
            assert_eq!(err.to_kernel_ret(), mapped.to_kernel_ret());
        }
        assert_eq!(MsgError::Enomsg.as_errno(), None);
        assert_eq!(MsgError::Eidrm.as_errno(), None);
        assert_eq!(MsgError::Enomsg.to_kernel_ret(), -42);
        assert_eq!(MsgError::Eidrm.to_kernel_ret(), -43);
    }

    #[test]
    fn table_accessors_invariants_and_hash_into() {
        let mut tbl = MsgTable::new();
        assert_eq!(tbl.capacity(), MSGMNI);
        assert!(tbl.is_empty());
        assert_eq!(tbl.len(), 0);

        let id = tbl.msgget(IPC_PRIVATE, 0o600, LogicalTick(1)).unwrap();
        assert!(!tbl.is_empty());
        assert_eq!(tbl.len(), 1);
        assert_eq!(tbl.get(id).map(MsgQueue::id), Some(id));
        assert_eq!(tbl.check_invariants(), Ok(()));

        let mut hasher = DeterministicHasher::new();
        tbl.hash_state_into(&mut hasher);
        assert_eq!(hasher.finish(), tbl.hash_state());

        assert_eq!(tbl.msgctl(id, IPC_RMID, LogicalTick(2)), Ok(None));
        assert!(tbl.is_empty());
        assert!(tbl.get(id).is_none());
        assert_eq!(tbl.check_invariants(), Ok(()));
    }

    #[test]
    fn invalid_mtype_and_oversized_payload_rejected() {
        let mut tbl = MsgTable::new();
        let id = tbl.msgget(IPC_PRIVATE, 0o600, LogicalTick(1)).unwrap();
        assert_eq!(
            tbl.msgsnd(id, 0, b"x", IPC_NOWAIT, Pid(1), LogicalTick(2)),
            Err(MsgError::Einval)
        );
        assert_eq!(
            tbl.msgsnd(id, -5, b"x", IPC_NOWAIT, Pid(1), LogicalTick(2)),
            Err(MsgError::Einval)
        );
        let too_big = [0xAAu8; MSGMAX + 1];
        assert_eq!(
            tbl.msgsnd(id, 1, &too_big, IPC_NOWAIT, Pid(1), LogicalTick(2)),
            Err(MsgError::Einval)
        );
    }
}
