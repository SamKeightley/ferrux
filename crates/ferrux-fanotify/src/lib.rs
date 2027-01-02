#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use ferrux_types::{DeterministicHasher, Errno, Pid};

/// File was accessed (read).
pub const FAN_ACCESS: u64 = 0x0000_0001;
/// File was modified (write).
pub const FAN_MODIFY: u64 = 0x0000_0002;
/// Writable file was closed.
pub const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
/// Read-only file was closed.
pub const FAN_CLOSE_NOWRITE: u64 = 0x0000_0010;
/// File was opened.
pub const FAN_OPEN: u64 = 0x0000_0020;
/// Event queue overflowed.
pub const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
/// Permission request before opening a file.
pub const FAN_OPEN_PERM: u64 = 0x0001_0000;
/// Permission request before reading a file.
pub const FAN_ACCESS_PERM: u64 = 0x0002_0000;

/// Mask of all permission event flags.
pub const FAN_PERM_MASK: u64 = FAN_OPEN_PERM | FAN_ACCESS_PERM;
/// Mask of all valid markable event flags.
pub const FAN_VALID_EVENT_MASK: u64 = FAN_ACCESS
    | FAN_MODIFY
    | FAN_CLOSE_WRITE
    | FAN_CLOSE_NOWRITE
    | FAN_OPEN
    | FAN_OPEN_PERM
    | FAN_ACCESS_PERM;

/// Default maximum inode marks per fanotify group.
pub const DEFAULT_MAX_MARKS: usize = 32;
/// Default bounded event queue depth per fanotify group.
pub const DEFAULT_MAX_QUEUE: usize = 64;
/// Default maximum concurrent pending permission events.
pub const DEFAULT_MAX_PENDING: usize = 16;

/// `fanotify_init` notification class.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum FanotifyClass {
    /// Asynchronous notifications only (`FAN_CLASS_NOTIF`).
    Notif = 0x0000_0000,
    /// Permission decisions after content access (`FAN_CLASS_CONTENT`).
    Content = 0x0000_0004,
    /// Permission decisions before content access (`FAN_CLASS_PRE_CONTENT`).
    PreContent = 0x0000_0008,
}

impl FanotifyClass {
    pub const FAN_CLASS_NOTIF: u32 = 0x0000_0000;
    pub const FAN_CLASS_CONTENT: u32 = 0x0000_0004;
    pub const FAN_CLASS_PRE_CONTENT: u32 = 0x0000_0008;

    /// Converts a raw Linux `FAN_CLASS_*` value to `FanotifyClass`.
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        match raw {
            Self::FAN_CLASS_NOTIF => Ok(Self::Notif),
            Self::FAN_CLASS_CONTENT => Ok(Self::Content),
            Self::FAN_CLASS_PRE_CONTENT => Ok(Self::PreContent),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns `true` if this class permits `FAN_OPEN_PERM` / `FAN_ACCESS_PERM` marks.
    #[must_use]
    pub const fn allows_perm(self) -> bool {
        matches!(self, Self::Content | Self::PreContent)
    }
}

/// `fanotify_mark` operation flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum FanotifyMarkOp {
    /// Add or OR event mask bits onto an inode mark (`FAN_MARK_ADD`).
    Add = 0x0000_0001,
    /// Remove event mask bits from an inode mark (`FAN_MARK_REMOVE`).
    Remove = 0x0000_0002,
    /// Remove all marks from the group (`FAN_MARK_FLUSH`).
    Flush = 0x0000_0080,
}

impl FanotifyMarkOp {
    pub const FAN_MARK_ADD: u32 = 0x0000_0001;
    pub const FAN_MARK_REMOVE: u32 = 0x0000_0002;
    pub const FAN_MARK_FLUSH: u32 = 0x0000_0080;

    /// Converts a raw Linux `FAN_MARK_*` flag to `FanotifyMarkOp`.
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        match raw {
            Self::FAN_MARK_ADD => Ok(Self::Add),
            Self::FAN_MARK_REMOVE => Ok(Self::Remove),
            Self::FAN_MARK_FLUSH => Ok(Self::Flush),
            _ => Err(Errno::Einval),
        }
    }
}

/// User-space decision for a permission event (`fanotify_response.response`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum FanotifyResponse {
    /// Allow the filesystem operation (`FAN_ALLOW`).
    Allow = 0x01,
    /// Deny the filesystem operation (`FAN_DENY`).
    Deny = 0x02,
}

impl FanotifyResponse {
    pub const FAN_ALLOW: u32 = 0x01;
    pub const FAN_DENY: u32 = 0x02;

    /// Converts a raw Linux `FAN_ALLOW` / `FAN_DENY` value to `FanotifyResponse`.
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        match raw {
            Self::FAN_ALLOW => Ok(Self::Allow),
            Self::FAN_DENY => Ok(Self::Deny),
            _ => Err(Errno::Einval),
        }
    }
}

/// Single event delivered from a `FanotifyGroup`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FanotifyEvent {
    pub inode: u64,
    pub mask: u64,
    pub pid: Pid,
    /// Monotonic event sequence number (`0` for synthetic `FAN_Q_OVERFLOW` events).
    pub seq: u64,
}

impl FanotifyEvent {
    /// Returns `true` if this event represents queue overflow (`FAN_Q_OVERFLOW`).
    #[must_use]
    pub const fn is_overflow(&self) -> bool {
        (self.mask & FAN_Q_OVERFLOW) != 0
    }

    /// Returns `true` if this event awaits a `FAN_ALLOW` / `FAN_DENY` response.
    #[must_use]
    pub const fn is_permission(&self) -> bool {
        (self.mask & FAN_PERM_MASK) != 0
    }
}

#[derive(Debug, Copy, Clone)]
struct MarkEntry {
    inode: u64,
    mask: u64,
}

#[derive(Debug, Copy, Clone)]
struct PendingPerm {
    seq: u64,
    inode: u64,
    mask: u64,
}

/// Deterministic, fixed-capacity Linux `fanotify` group.
///
/// Tracks inode marks, a bounded FIFO event queue with deduplicated
/// `FAN_Q_OVERFLOW` signaling, and pending permission requests.
#[derive(Debug)]
pub struct FanotifyGroup<
    const MAX_MARKS: usize = DEFAULT_MAX_MARKS,
    const MAX_QUEUE: usize = DEFAULT_MAX_QUEUE,
    const MAX_PENDING: usize = DEFAULT_MAX_PENDING,
> {
    class: FanotifyClass,
    marks: [Option<MarkEntry>; MAX_MARKS],
    mark_len: usize,
    queue: [Option<FanotifyEvent>; MAX_QUEUE],
    queue_head: usize,
    queue_tail: usize,
    queue_len: usize,
    overflow_pending: bool,
    pending: [Option<PendingPerm>; MAX_PENDING],
    pending_len: usize,
    next_seq: u64,
}

impl<const MAX_MARKS: usize, const MAX_QUEUE: usize, const MAX_PENDING: usize>
    FanotifyGroup<MAX_MARKS, MAX_QUEUE, MAX_PENDING>
{
    /// Creates an empty `fanotify` group with the specified class.
    #[must_use]
    pub const fn new(class: FanotifyClass) -> Self {
        Self {
            class,
            marks: [const { None }; MAX_MARKS],
            mark_len: 0,
            queue: [const { None }; MAX_QUEUE],
            queue_head: 0,
            queue_tail: 0,
            queue_len: 0,
            overflow_pending: false,
            pending: [const { None }; MAX_PENDING],
            pending_len: 0,
            next_seq: 1,
        }
    }

    /// Returns the group's notification/permission class.
    #[must_use]
    pub const fn class(&self) -> FanotifyClass {
        self.class
    }

    /// Returns the number of active inode marks.
    #[must_use]
    pub const fn mark_count(&self) -> usize {
        self.mark_len
    }

    /// Returns the number of queued regular events (excluding pending overflow).
    #[must_use]
    pub const fn queue_len(&self) -> usize {
        self.queue_len
    }

    /// Returns `true` if a `FAN_Q_OVERFLOW` event is waiting to be read.
    #[must_use]
    pub const fn has_overflow(&self) -> bool {
        self.overflow_pending
    }

    /// Returns the number of permission events awaiting `respond`.
    #[must_use]
    pub const fn pending_count(&self) -> usize {
        self.pending_len
    }

    fn find_mark_slot(&self, inode: u64) -> Option<usize> {
        for (idx, slot) in self.marks.iter().enumerate() {
            if let Some(m) = slot
                && m.inode == inode
            {
                return Some(idx);
            }
        }
        None
    }

    fn find_free_mark_slot(&self) -> Option<usize> {
        for (idx, slot) in self.marks.iter().enumerate() {
            if slot.is_none() {
                return Some(idx);
            }
        }
        None
    }

    fn find_pending_slot(&self, seq: u64) -> Option<usize> {
        for (idx, slot) in self.pending.iter().enumerate() {
            if let Some(p) = slot
                && p.seq == seq
            {
                return Some(idx);
            }
        }
        None
    }

    fn find_free_pending_slot(&self) -> Option<usize> {
        for (idx, slot) in self.pending.iter().enumerate() {
            if slot.is_none() {
                return Some(idx);
            }
        }
        None
    }

    /// Adds, removes, or flushes inode marks (`fanotify_mark`).
    pub fn mark(&mut self, op: FanotifyMarkOp, inode: u64, mask: u64) -> Result<(), Errno> {
        if op == FanotifyMarkOp::Flush {
            self.marks.fill(None);
            self.mark_len = 0;
            return Ok(());
        }

        if (mask & !FAN_VALID_EVENT_MASK) != 0 || mask == 0 {
            return Err(Errno::Einval);
        }
        if (mask & FAN_PERM_MASK) != 0 && !self.class.allows_perm() {
            return Err(Errno::Einval);
        }

        match op {
            FanotifyMarkOp::Add => {
                if let Some(idx) = self.find_mark_slot(inode) {
                    if let Some(Some(entry)) = self.marks.get_mut(idx) {
                        entry.mask |= mask;
                        return Ok(());
                    }
                    return Err(Errno::Einval);
                }
                let free_idx = self.find_free_mark_slot().ok_or(Errno::Enospc)?;
                if let Some(slot) = self.marks.get_mut(free_idx) {
                    *slot = Some(MarkEntry { inode, mask });
                    self.mark_len = self.mark_len.saturating_add(1);
                    return Ok(());
                }
                Err(Errno::Enospc)
            }
            FanotifyMarkOp::Remove => {
                let idx = self.find_mark_slot(inode).ok_or(Errno::Enoent)?;
                if let Some(slot) = self.marks.get_mut(idx) {
                    let cleared = match slot {
                        Some(entry) => {
                            entry.mask &= !mask;
                            entry.mask == 0
                        }
                        None => false,
                    };
                    if cleared {
                        *slot = None;
                        self.mark_len = self.mark_len.saturating_sub(1);
                    }
                    return Ok(());
                }
                Err(Errno::Enoent)
            }
            FanotifyMarkOp::Flush => Ok(()),
        }
    }

    /// Evicts the oldest non-permission notification in the queue to make room for a
    /// permission event (`FAN_OPEN_PERM` / `FAN_ACCESS_PERM`). Returns `true` if a
    /// non-permission entry was evicted (recording `overflow_pending`).
    fn evict_oldest_non_perm(&mut self) -> bool {
        if MAX_QUEUE == 0 || self.queue_len == 0 {
            return false;
        }
        let mut target_pos: Option<usize> = None;
        for pos in 0..self.queue_len {
            let phys = self
                .queue_head
                .saturating_add(pos)
                .checked_rem(MAX_QUEUE)
                .unwrap_or(0);
            if let Some(Some(ev)) = self.queue.get(phys)
                && !ev.is_permission()
            {
                target_pos = Some(pos);
                break;
            }
        }
        let Some(evict_pos) = target_pos else {
            return false;
        };
        let last_pos = self.queue_len.saturating_sub(1);
        for pos in evict_pos..last_pos {
            let dst_phys = self
                .queue_head
                .saturating_add(pos)
                .checked_rem(MAX_QUEUE)
                .unwrap_or(0);
            let src_phys = self
                .queue_head
                .saturating_add(pos.saturating_add(1))
                .checked_rem(MAX_QUEUE)
                .unwrap_or(0);
            let moved = self.queue.get(src_phys).copied().flatten();
            if let Some(dst) = self.queue.get_mut(dst_phys) {
                *dst = moved;
            }
        }
        let tail_phys = self
            .queue_head
            .saturating_add(last_pos)
            .checked_rem(MAX_QUEUE)
            .unwrap_or(0);
        if let Some(slot) = self.queue.get_mut(tail_phys) {
            *slot = None;
        }
        self.queue_len = last_pos;
        self.queue_tail = tail_phys;
        self.overflow_pending = true;
        true
    }

    /// Emits a filesystem event on `inode` if matched by an active mark.
    ///
    /// Regular async notifications overflow cleanly (recording `FAN_Q_OVERFLOW` and
    /// returning `Ok(None)`). Permission events (`FAN_OPEN_PERM` / `FAN_ACCESS_PERM`)
    /// are NEVER silently dropped on queue flood: the oldest non-permission notification
    /// is evicted first, and if the queue or pending table is saturated with permission
    /// events, `notify` fails closed with `Err(Errno::Enospc)`.
    pub fn notify(&mut self, inode: u64, event_mask: u64, pid: Pid) -> Result<Option<u64>, Errno> {
        let Some(mark_idx) = self.find_mark_slot(inode) else {
            return Ok(None);
        };
        let Some(mark) = self.marks.get(mark_idx).and_then(Option::as_ref) else {
            return Ok(None);
        };
        let matched = mark.mask & event_mask & FAN_VALID_EVENT_MASK;
        if matched == 0 {
            return Ok(None);
        }

        let is_perm = (matched & FAN_PERM_MASK) != 0;
        let pending_idx = if is_perm {
            Some(self.find_free_pending_slot().ok_or(Errno::Enospc)?)
        } else {
            None
        };

        if self.queue_len >= MAX_QUEUE || MAX_QUEUE == 0 {
            if !is_perm {
                self.overflow_pending = true;
                return Ok(None);
            }
            if !self.evict_oldest_non_perm() {
                return Err(Errno::Enospc);
            }
        }

        let seq = self.next_seq;
        let next_seq = self.next_seq.checked_add(1).ok_or(Errno::Eoverflow)?;
        let event = FanotifyEvent {
            inode,
            mask: matched,
            pid,
            seq,
        };

        if let Some(q_slot) = self.queue.get_mut(self.queue_tail) {
            *q_slot = Some(event);
            self.queue_tail = self
                .queue_tail
                .saturating_add(1)
                .checked_rem(MAX_QUEUE)
                .unwrap_or(0);
            self.queue_len = self.queue_len.saturating_add(1);
            self.next_seq = next_seq;
        } else {
            if is_perm {
                return Err(Errno::Enospc);
            }
            self.overflow_pending = true;
            return Ok(None);
        }

        if let Some(p_idx) = pending_idx
            && let Some(p_slot) = self.pending.get_mut(p_idx)
        {
            *p_slot = Some(PendingPerm {
                seq,
                inode,
                mask: matched,
            });
            self.pending_len = self.pending_len.saturating_add(1);
        }

        Ok(Some(seq))
    }

    /// Pops the next event in FIFO order, emitting `FAN_Q_OVERFLOW` once the queue drains
    /// if an overflow occurred.
    pub fn read_event(&mut self) -> Option<FanotifyEvent> {
        if self.queue_len > 0 {
            let slot = self.queue.get_mut(self.queue_head)?;
            let ev = slot.take();
            self.queue_head = self
                .queue_head
                .saturating_add(1)
                .checked_rem(MAX_QUEUE)
                .unwrap_or(0);
            self.queue_len = self.queue_len.saturating_sub(1);
            return ev;
        }

        if self.overflow_pending {
            self.overflow_pending = false;
            return Some(FanotifyEvent {
                inode: 0,
                mask: FAN_Q_OVERFLOW,
                pid: Pid(0),
                seq: 0,
            });
        }

        None
    }

    /// Responds to a pending permission event (`FAN_ALLOW` / `FAN_DENY`).
    pub fn respond(
        &mut self,
        seq: u64,
        response: FanotifyResponse,
    ) -> Result<FanotifyResponse, Errno> {
        let idx = self.find_pending_slot(seq).ok_or(Errno::Enoent)?;
        if let Some(slot) = self.pending.get_mut(idx) {
            *slot = None;
            self.pending_len = self.pending_len.saturating_sub(1);
            return Ok(response);
        }
        Err(Errno::Enoent)
    }

    /// Deterministically hashes group state (class, overflow, marks, queue, pending).
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.class as u32);
        hasher.write_u32(u32::from(self.overflow_pending));
        hasher.write_u64(self.next_seq);

        // Marks in canonical ascending inode order
        hasher.write_u64(self.mark_len as u64);
        let mut last_inode: Option<u64> = None;
        loop {
            let mut next_best: Option<&MarkEntry> = None;
            for m in self.marks.iter().flatten() {
                let after = match last_inode {
                    None => true,
                    Some(prev) => m.inode > prev,
                };
                if !after {
                    continue;
                }
                let better = match next_best {
                    None => true,
                    Some(best) => m.inode < best.inode,
                };
                if better {
                    next_best = Some(m);
                }
            }
            let Some(m) = next_best else {
                break;
            };
            hasher.write_u64(m.inode);
            hasher.write_u64(m.mask);
            last_inode = Some(m.inode);
        }

        // Queue in FIFO order
        hasher.write_u64(self.queue_len as u64);
        let mut idx = self.queue_head;
        let mut seen: usize = 0;
        while seen < self.queue_len {
            if let Some(Some(ev)) = self.queue.get(idx) {
                hasher.write_u64(ev.seq);
                hasher.write_u64(ev.inode);
                hasher.write_u64(ev.mask);
                hasher.write_u32(ev.pid.0);
            }
            idx = idx.saturating_add(1).checked_rem(MAX_QUEUE).unwrap_or(0);
            seen = seen.saturating_add(1);
        }

        // Pending permission events in ascending seq order
        hasher.write_u64(self.pending_len as u64);
        let mut last_seq: Option<u64> = None;
        loop {
            let mut next_best: Option<&PendingPerm> = None;
            for p in self.pending.iter().flatten() {
                let after = match last_seq {
                    None => true,
                    Some(prev) => p.seq.cmp(&prev) == Ordering::Greater,
                };
                if !after {
                    continue;
                }
                let better = match next_best {
                    None => true,
                    Some(best) => p.seq.cmp(&best.seq) == Ordering::Less,
                };
                if better {
                    next_best = Some(p);
                }
            }
            let Some(p) = next_best else {
                break;
            };
            hasher.write_u64(p.seq);
            hasher.write_u64(p.inode);
            hasher.write_u64(p.mask);
            last_seq = Some(p.seq);
        }
    }
}
