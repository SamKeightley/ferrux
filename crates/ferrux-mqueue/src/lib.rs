// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity POSIX message queue subsystem (`/dev/mqueue`)
//! for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`MqTable`]: bounded namespace of POSIX message queues and open
//!   descriptors backed by generational [`Arena`] tables.
//! - [`MqTable::mq_open`] with `O_CREAT`, `O_EXCL`, `O_NONBLOCK`, and
//!   `O_RDONLY` / `O_WRONLY` / `O_RDWR` access modes.
//! - [`MqTable::mq_unlink`] with deferred reclamation while open descriptors
//!   remain, and [`MqTable::mq_close`] to complete reclamation on last close.
//! - [`MqTable::mq_send`] and [`MqTable::mq_receive`] ordered by highest
//!   priority first, with strict FIFO tie-breaking within equal priority
//!   levels and caller-buffer read/write semantics.
//! - [`MqTable::mq_getattr`] / [`MqTable::mq_setattr`] for queue attributes.
//! - [`MqTable::hash_state`] for deterministic state hashing and
//!   [`MqTable::verify_invariants`] for structural checks.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use core::fmt;
use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, LogicalTick, Pid};

/// Maximum byte length of a POSIX message queue name (including leading `/`).
pub const MQ_MAX_NAME_LEN: usize = 32;
/// Default maximum payload size in bytes for a single queued message.
pub const MQ_MAX_MSG_SIZE: usize = 128;
/// Default maximum number of queued messages in a single message queue.
pub const MQ_MAX_MSGS: usize = 16;
/// Default maximum number of concurrent message queues (including unlinked-while-open).
pub const MQ_MAX_QUEUES: usize = 16;
/// Default maximum number of concurrent open message queue descriptors.
pub const MQ_MAX_DESCRIPTORS: usize = 32;
/// Maximum inclusive POSIX message priority (`0..=MQ_PRIO_MAX`).
pub const MQ_PRIO_MAX: u32 = 31;

/// Open for reading only (`O_RDONLY`).
pub const O_RDONLY: u32 = 0x0;
/// Open for writing only (`O_WRONLY`).
pub const O_WRONLY: u32 = 0x1;
/// Open for reading and writing (`O_RDWR`).
pub const O_RDWR: u32 = 0x2;
/// Mask extracting the access mode bits (`O_ACCMODE`).
pub const O_ACCMODE: u32 = 0x3;
/// Create the message queue if it does not already exist (`O_CREAT`).
pub const O_CREAT: u32 = 0x40;
/// With `O_CREAT`, fail with `EEXIST` if the queue already exists (`O_EXCL`).
pub const O_EXCL: u32 = 0x80;
/// Enable non-blocking mode on the open queue description (`O_NONBLOCK`).
pub const O_NONBLOCK: u32 = 0x800;

const KNOWN_OPEN_FLAGS: u32 = O_ACCMODE | O_CREAT | O_EXCL | O_NONBLOCK;

/// Linux `POLLIN` readiness bit (`include/uapi/asm-generic/poll.h`).
pub const POLLIN: u32 = 0x0001;
/// Linux `POLLOUT` readiness bit (`include/uapi/asm-generic/poll.h`).
pub const POLLOUT: u32 = 0x0004;

/// POSIX message queue error codes matching Linux UAPI `errno` numbers.
///
/// Defined locally so `EMSGSIZE` (90) is represented explicitly without
/// modifying `ferrux-types`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum MqError {
    /// Queue does not exist (`ENOENT`).
    Enoent = 2,
    /// Invalid or incompatible queue descriptor (`EBADF`).
    Ebadf = 9,
    /// Queue full on send or empty on receive (`EAGAIN`).
    Eagain = 11,
    /// Permission denied (`EACCES`).
    Eacces = 13,
    /// Queue already exists with `O_CREAT | O_EXCL` (`EEXIST`).
    Eexist = 17,
    /// Invalid argument, name, flag, attribute, or priority (`EINVAL`).
    Einval = 22,
    /// Too many open message queue descriptors (`EMFILE`).
    Emfile = 24,
    /// Insufficient capacity in queue namespace (`ENOSPC`).
    Enospc = 28,
    /// Message exceeds `mq_msgsize` or receive buffer is smaller than `mq_msgsize` (`EMSGSIZE`).
    Emsgsize = 90,
}

impl MqError {
    /// Encodes the error as a negative Linux ABI syscall return value (`-errno`).
    #[must_use]
    pub const fn to_kernel_ret(self) -> isize {
        match self {
            Self::Enoent => -2,
            Self::Ebadf => -9,
            Self::Eagain => -11,
            Self::Eacces => -13,
            Self::Eexist => -17,
            Self::Einval => -22,
            Self::Emfile => -24,
            Self::Enospc => -28,
            Self::Emsgsize => -90,
        }
    }

    /// Converts to `ferrux_types::Errno` when representable in `Errno`.
    #[must_use]
    pub const fn as_errno(self) -> Option<Errno> {
        match self {
            Self::Enoent => Some(Errno::Enoent),
            Self::Ebadf => Some(Errno::Ebadf),
            Self::Eagain => Some(Errno::Eagain),
            Self::Eacces => Some(Errno::Eacces),
            Self::Eexist => Some(Errno::Eexist),
            Self::Einval => Some(Errno::Einval),
            Self::Emfile => Some(Errno::Emfile),
            Self::Enospc => Some(Errno::Enospc),
            Self::Emsgsize => None,
        }
    }

    /// Maps a [`ferrux_types::Errno`] into [`MqError`] when represented.
    #[must_use]
    pub const fn from_errno(err: Errno) -> Option<Self> {
        match err {
            Errno::Enoent => Some(Self::Enoent),
            Errno::Ebadf => Some(Self::Ebadf),
            Errno::Eagain => Some(Self::Eagain),
            Errno::Eacces => Some(Self::Eacces),
            Errno::Eexist => Some(Self::Eexist),
            Errno::Einval => Some(Self::Einval),
            Errno::Emfile => Some(Self::Emfile),
            Errno::Enospc => Some(Self::Enospc),
            _ => None,
        }
    }
}

impl fmt::Display for MqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Enoent => "ENOENT",
            Self::Ebadf => "EBADF",
            Self::Eagain => "EAGAIN",
            Self::Eacces => "EACCES",
            Self::Eexist => "EEXIST",
            Self::Einval => "EINVAL",
            Self::Emfile => "EMFILE",
            Self::Enospc => "ENOSPC",
            Self::Emsgsize => "EMSGSIZE",
        };
        f.write_str(name)
    }
}

/// Decoded POSIX message queue access mode.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum MqAccessMode {
    /// Read-only descriptor (`O_RDONLY`).
    ReadOnly,
    /// Write-only descriptor (`O_WRONLY`).
    WriteOnly,
    /// Read-write descriptor (`O_RDWR`).
    ReadWrite,
}

impl MqAccessMode {
    /// Returns `true` if `mq_receive` is permitted on this descriptor.
    #[must_use]
    pub const fn can_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }

    /// Returns `true` if `mq_send` is permitted on this descriptor.
    #[must_use]
    pub const fn can_write(self) -> bool {
        matches!(self, Self::WriteOnly | Self::ReadWrite)
    }

    const fn code(self) -> u32 {
        match self {
            Self::ReadOnly => O_RDONLY,
            Self::WriteOnly => O_WRONLY,
            Self::ReadWrite => O_RDWR,
        }
    }
}

/// Validated open flags passed to [`MqTable::mq_open`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MqOpenFlags {
    /// Descriptor access mode.
    pub access_mode: MqAccessMode,
    /// `O_CREAT`: create queue if missing.
    pub creat: bool,
    /// `O_EXCL`: fail if queue already exists when paired with `O_CREAT`.
    pub excl: bool,
    /// `O_NONBLOCK`: non-blocking descriptor flag.
    pub nonblock: bool,
}

impl MqOpenFlags {
    /// Decodes a raw Linux `O_*` bitmask, rejecting unknown flags and invalid access mode `0x3`.
    pub const fn from_raw(raw: u32) -> Result<Self, MqError> {
        if (raw & !KNOWN_OPEN_FLAGS) != 0 {
            return Err(MqError::Einval);
        }
        let access_mode = match raw & O_ACCMODE {
            O_RDONLY => MqAccessMode::ReadOnly,
            O_WRONLY => MqAccessMode::WriteOnly,
            O_RDWR => MqAccessMode::ReadWrite,
            _ => return Err(MqError::Einval),
        };
        Ok(Self {
            access_mode,
            creat: (raw & O_CREAT) != 0,
            excl: (raw & O_EXCL) != 0,
            nonblock: (raw & O_NONBLOCK) != 0,
        })
    }
}

/// POSIX `struct mq_attr` equivalent.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MqAttr {
    /// Descriptor flags (only `0` or [`O_NONBLOCK`]).
    pub mq_flags: u32,
    /// Maximum number of messages permitted in the queue.
    pub mq_maxmsg: usize,
    /// Maximum byte size of a single message in the queue.
    pub mq_msgsize: usize,
    /// Current number of messages queued.
    pub mq_curmsgs: usize,
}

impl MqAttr {
    /// Constructs queue creation attributes with the given limits.
    #[must_use]
    pub const fn new(mq_maxmsg: usize, mq_msgsize: usize) -> Self {
        Self {
            mq_flags: 0,
            mq_maxmsg,
            mq_msgsize,
            mq_curmsgs: 0,
        }
    }
}

/// Fixed-capacity, validated POSIX message queue name.
///
/// Per POSIX `mq_overview(7)`, names must begin with `/`, contain at least
/// one additional character, contain no other `/`, and contain no NUL bytes.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MqName {
    bytes: [u8; MQ_MAX_NAME_LEN],
    len: usize,
}

impl PartialOrd for MqName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MqName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl MqName {
    /// Validates and constructs an [`MqName`] from raw bytes.
    pub fn new(name: &[u8]) -> Result<Self, MqError> {
        if name.len() < 2 || name.len() > MQ_MAX_NAME_LEN {
            return Err(MqError::Einval);
        }
        let mut bytes = [0u8; MQ_MAX_NAME_LEN];
        for (idx, &b) in name.iter().enumerate() {
            if idx == 0 {
                if b != b'/' {
                    return Err(MqError::Einval);
                }
            } else if b == b'/' || b == 0 {
                return Err(MqError::Einval);
            }
            let slot = bytes.get_mut(idx).ok_or(MqError::Einval)?;
            *slot = b;
        }
        Ok(Self {
            bytes,
            len: name.len(),
        })
    }

    /// Returns the validated queue name as a byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    /// Verifies name structure and zeroed trailing bytes.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.len < 2 || self.len > MQ_MAX_NAME_LEN {
            return false;
        }
        for (idx, &b) in self.bytes.iter().enumerate() {
            if idx == 0 {
                if b != b'/' {
                    return false;
                }
            } else if idx < self.len {
                if b == b'/' || b == 0 {
                    return false;
                }
            } else if b != 0 {
                return false;
            }
        }
        true
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_bytes(self.as_bytes());
    }
}

/// Generational handle to an open POSIX message queue descriptor (`mqd_t`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MqDesc(GenId<OpenDescriptor>);

impl MqDesc {
    /// Returns the underlying arena slot index for inspection/diagnostics.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.0.index()
    }

    /// Returns the underlying arena slot generation for inspection/diagnostics.
    #[must_use]
    pub const fn generation(self) -> u32 {
        self.0.generation()
    }
}

#[derive(Debug, Clone)]
struct MqMessage<const MAX_MSG_SIZE: usize> {
    data: [u8; MAX_MSG_SIZE],
    len: usize,
    prio: u32,
    seq: u64,
    sent_at: LogicalTick,
}

impl<const MAX_MSG_SIZE: usize> MqMessage<MAX_MSG_SIZE> {
    fn from_slice(
        payload: &[u8],
        prio: u32,
        seq: u64,
        sent_at: LogicalTick,
    ) -> Result<Self, MqError> {
        if payload.len() > MAX_MSG_SIZE {
            return Err(MqError::Emsgsize);
        }
        let mut data = [0u8; MAX_MSG_SIZE];
        for (dst, &src) in data.iter_mut().zip(payload.iter()) {
            *dst = src;
        }
        Ok(Self {
            data,
            len: payload.len(),
            prio,
            seq,
            sent_at,
        })
    }

    fn as_slice(&self) -> &[u8] {
        self.data.get(..self.len).unwrap_or(&[])
    }

    fn verify_invariants(&self, max_msg_size: usize) -> bool {
        if self.len > max_msg_size || self.len > MAX_MSG_SIZE || self.prio > MQ_PRIO_MAX {
            return false;
        }
        for (idx, &b) in self.data.iter().enumerate() {
            if idx >= self.len && b != 0 {
                return false;
            }
        }
        true
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_u32(self.prio);
        hasher.write_u64(self.seq);
        hasher.write_u64(self.sent_at.0);
        hasher.write_bytes(self.as_slice());
    }
}

#[derive(Debug)]
struct MessageQueue<const MAX_MSGS: usize, const MAX_MSG_SIZE: usize> {
    name: MqName,
    owner: Pid,
    maxmsg: usize,
    msgsize: usize,
    msgs: [Option<MqMessage<MAX_MSG_SIZE>>; MAX_MSGS],
    len: usize,
    next_seq: u64,
    open_count: usize,
    unlinked: bool,
    created_at: LogicalTick,
    last_send_at: LogicalTick,
    last_recv_at: LogicalTick,
}

impl<const MAX_MSGS: usize, const MAX_MSG_SIZE: usize> MessageQueue<MAX_MSGS, MAX_MSG_SIZE> {
    fn new(
        name: MqName,
        owner: Pid,
        maxmsg: usize,
        msgsize: usize,
        tick: LogicalTick,
    ) -> Result<Self, MqError> {
        if maxmsg == 0 || maxmsg > MAX_MSGS || msgsize == 0 || msgsize > MAX_MSG_SIZE {
            return Err(MqError::Einval);
        }
        Ok(Self {
            name,
            owner,
            maxmsg,
            msgsize,
            msgs: [const { None }; MAX_MSGS],
            len: 0,
            next_seq: 0,
            open_count: 0,
            unlinked: false,
            created_at: tick,
            last_send_at: LogicalTick(0),
            last_recv_at: LogicalTick(0),
        })
    }

    fn enqueue(&mut self, payload: &[u8], prio: u32, tick: LogicalTick) -> Result<(), MqError> {
        if prio > MQ_PRIO_MAX {
            return Err(MqError::Einval);
        }
        if payload.len() > self.msgsize {
            return Err(MqError::Emsgsize);
        }
        if self.len >= self.maxmsg {
            return Err(MqError::Eagain);
        }
        let msg = MqMessage::from_slice(payload, prio, self.next_seq, tick)?;
        for slot in self.msgs.iter_mut() {
            if slot.is_none() {
                *slot = Some(msg);
                self.next_seq = self.next_seq.saturating_add(1);
                self.len = self.len.saturating_add(1);
                self.last_send_at = tick;
                return Ok(());
            }
        }
        Err(MqError::Eagain)
    }

    fn dequeue_into(&mut self, buf: &mut [u8], tick: LogicalTick) -> Result<(usize, u32), MqError> {
        if buf.len() < self.msgsize {
            return Err(MqError::Emsgsize);
        }
        if self.len == 0 {
            return Err(MqError::Eagain);
        }
        let mut best_idx: Option<usize> = None;
        let mut best_prio: u32 = 0;
        let mut best_seq: u64 = u64::MAX;

        for (idx, slot) in self.msgs.iter().enumerate() {
            if let Some(msg) = slot {
                let is_better = match best_idx {
                    None => true,
                    Some(_) => {
                        msg.prio > best_prio || (msg.prio == best_prio && msg.seq < best_seq)
                    }
                };
                if is_better {
                    best_idx = Some(idx);
                    best_prio = msg.prio;
                    best_seq = msg.seq;
                }
            }
        }

        let target_idx = best_idx.ok_or(MqError::Eagain)?;
        let slot = self.msgs.get_mut(target_idx).ok_or(MqError::Eagain)?;
        let msg = slot.take().ok_or(MqError::Eagain)?;
        let copied_len = msg.len;
        let prio = msg.prio;
        for (dst, &src) in buf.iter_mut().zip(msg.as_slice().iter()) {
            *dst = src;
        }
        self.len = self.len.saturating_sub(1);
        self.last_recv_at = tick;
        Ok((copied_len, prio))
    }

    fn verify_invariants(&self) -> bool {
        if !self.name.verify_invariants() {
            return false;
        }
        if self.maxmsg == 0 || self.maxmsg > MAX_MSGS {
            return false;
        }
        if self.msgsize == 0 || self.msgsize > MAX_MSG_SIZE {
            return false;
        }
        if self.len > self.maxmsg {
            return false;
        }
        if self.unlinked && self.open_count == 0 {
            return false;
        }
        let mut count = 0usize;
        for msg in self.msgs.iter().flatten() {
            if !msg.verify_invariants(self.msgsize) {
                return false;
            }
            count = count.saturating_add(1);
        }
        count == self.len
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        self.name.hash_into(hasher);
        hasher.write_u32(self.owner.0);
        hasher.write_u64(u64::try_from(self.maxmsg).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.msgsize).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_u64(self.next_seq);
        hasher.write_u64(u64::try_from(self.open_count).unwrap_or(0));
        hasher.write_u32(u32::from(self.unlinked));
        hasher.write_u64(self.created_at.0);
        hasher.write_u64(self.last_send_at.0);
        hasher.write_u64(self.last_recv_at.0);
        for (idx, slot) in self.msgs.iter().enumerate() {
            if let Some(msg) = slot {
                hasher.write_u64(u64::try_from(idx).unwrap_or(0));
                msg.hash_into(hasher);
            }
        }
    }
}

#[derive(Debug, Copy, Clone)]
struct OpenDescriptor {
    queue_index: u32,
    queue_gen: u32,
    access_mode: MqAccessMode,
    nonblock: bool,
    owner: Pid,
    opened_at: LogicalTick,
}

impl OpenDescriptor {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.queue_index);
        hasher.write_u32(self.queue_gen);
        hasher.write_u32(self.access_mode.code());
        hasher.write_u32(u32::from(self.nonblock));
        hasher.write_u32(self.owner.0);
        hasher.write_u64(self.opened_at.0);
    }
}

/// Deterministic, fixed-capacity POSIX message queue subsystem (`/dev/mqueue`).
///
/// Tracks named queues and open descriptors in canonical generational arenas
/// with zero heap allocation and reproducible state hashing.
///
/// Note: Because Ferrux operates as a Sans-IO deterministic state machine
/// without blocking thread sleep queues, full-queue `mq_send` and empty-queue
/// `mq_receive` immediately return [`MqError::Eagain`].
#[derive(Debug)]
pub struct MqTable<
    const MAX_QUEUES: usize = MQ_MAX_QUEUES,
    const MAX_DESCS: usize = MQ_MAX_DESCRIPTORS,
    const MAX_MSGS: usize = MQ_MAX_MSGS,
    const MAX_MSG_SIZE: usize = MQ_MAX_MSG_SIZE,
> {
    queues: Arena<MessageQueue<MAX_MSGS, MAX_MSG_SIZE>, MAX_QUEUES>,
    descriptors: Arena<OpenDescriptor, MAX_DESCS>,
}

impl<
    const MAX_QUEUES: usize,
    const MAX_DESCS: usize,
    const MAX_MSGS: usize,
    const MAX_MSG_SIZE: usize,
> Default for MqTable<MAX_QUEUES, MAX_DESCS, MAX_MSGS, MAX_MSG_SIZE>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<
    const MAX_QUEUES: usize,
    const MAX_DESCS: usize,
    const MAX_MSGS: usize,
    const MAX_MSG_SIZE: usize,
> MqTable<MAX_QUEUES, MAX_DESCS, MAX_MSGS, MAX_MSG_SIZE>
{
    /// Constructs an empty message queue table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            queues: Arena::new(),
            descriptors: Arena::new(),
        }
    }

    /// Returns the number of allocated queue objects (including unlinked-while-open queues).
    #[must_use]
    pub const fn queue_count(&self) -> usize {
        self.queues.len()
    }

    /// Returns the number of currently open descriptors.
    #[must_use]
    pub const fn open_descriptor_count(&self) -> usize {
        self.descriptors.len()
    }

    /// Returns the number of queues currently linked in the `/dev/mqueue` namespace.
    #[must_use]
    pub fn linked_queue_count(&self) -> usize {
        self.queues.iter().filter(|(_, q)| !q.unlinked).count()
    }

    fn find_linked_queue_id(
        &self,
        name: &MqName,
    ) -> Option<GenId<MessageQueue<MAX_MSGS, MAX_MSG_SIZE>>> {
        self.queues
            .iter()
            .find(|(_, q)| !q.unlinked && &q.name == name)
            .map(|(id, _)| id)
    }

    fn find_queue_id_by_raw(
        &self,
        index: u32,
        generation: u32,
    ) -> Option<GenId<MessageQueue<MAX_MSGS, MAX_MSG_SIZE>>> {
        self.queues
            .iter()
            .find(|(id, _)| id.index() == index && id.generation() == generation)
            .map(|(id, _)| id)
    }

    /// Opens an existing POSIX message queue or creates a new one if `O_CREAT` is set.
    ///
    /// Returns:
    /// - [`MqError::Einval`] for invalid name, unknown flags, or out-of-range attributes.
    /// - [`MqError::Eexist`] when `O_CREAT | O_EXCL` is given and the name already exists.
    /// - [`MqError::Enoent`] when `O_CREAT` is not set and the name does not exist.
    /// - [`MqError::Emfile`] when the open descriptor table is full.
    /// - [`MqError::Enospc`] when creating a queue and the queue table is full.
    pub fn mq_open(
        &mut self,
        name: &[u8],
        oflag: u32,
        attr: Option<MqAttr>,
        owner: Pid,
        tick: LogicalTick,
    ) -> Result<MqDesc, MqError> {
        let parsed_name = MqName::new(name)?;
        let flags = MqOpenFlags::from_raw(oflag)?;

        if self.descriptors.len() >= self.descriptors.capacity() {
            return Err(MqError::Emfile);
        }

        if let Some(qid) = self.find_linked_queue_id(&parsed_name) {
            if flags.creat && flags.excl {
                return Err(MqError::Eexist);
            }
            let desc = self
                .descriptors
                .insert(OpenDescriptor {
                    queue_index: qid.index(),
                    queue_gen: qid.generation(),
                    access_mode: flags.access_mode,
                    nonblock: flags.nonblock,
                    owner,
                    opened_at: tick,
                })
                .map_err(|_| MqError::Emfile)?;
            if let Some(q) = self.queues.get_mut(qid) {
                q.open_count = q.open_count.saturating_add(1);
            }
            return Ok(MqDesc(desc));
        }

        if !flags.creat {
            return Err(MqError::Enoent);
        }

        let (maxmsg, msgsize) = match attr {
            Some(a) => (a.mq_maxmsg, a.mq_msgsize),
            None => (MAX_MSGS, MAX_MSG_SIZE),
        };
        let queue = MessageQueue::new(parsed_name, owner, maxmsg, msgsize, tick)?;
        let qid = self.queues.insert(queue).map_err(|_| MqError::Enospc)?;
        let desc = match self.descriptors.insert(OpenDescriptor {
            queue_index: qid.index(),
            queue_gen: qid.generation(),
            access_mode: flags.access_mode,
            nonblock: flags.nonblock,
            owner,
            opened_at: tick,
        }) {
            Ok(d) => d,
            Err(_) => {
                let _ = self.queues.remove(qid);
                return Err(MqError::Emfile);
            }
        };
        if let Some(q) = self.queues.get_mut(qid) {
            q.open_count = 1;
        }
        Ok(MqDesc(desc))
    }

    /// Closes an open message queue descriptor.
    ///
    /// If the queue was previously unlinked and this was the last open
    /// descriptor referencing it, the queue object is reclaimed immediately.
    pub fn mq_close(&mut self, desc: MqDesc) -> Result<(), MqError> {
        let entry = self.descriptors.remove(desc.0).ok_or(MqError::Ebadf)?;
        let qid = self
            .find_queue_id_by_raw(entry.queue_index, entry.queue_gen)
            .ok_or(MqError::Ebadf)?;
        let should_reclaim = if let Some(q) = self.queues.get_mut(qid) {
            q.open_count = q.open_count.saturating_sub(1);
            q.unlinked && q.open_count == 0
        } else {
            false
        };
        if should_reclaim {
            let _ = self.queues.remove(qid);
        }
        Ok(())
    }

    /// Removes `name` from the `/dev/mqueue` namespace.
    ///
    /// Existing open descriptors remain valid until closed; the underlying
    /// queue storage is reclaimed once the last open descriptor is closed.
    pub fn mq_unlink(&mut self, name: &[u8]) -> Result<(), MqError> {
        let parsed_name = MqName::new(name)?;
        let qid = self
            .find_linked_queue_id(&parsed_name)
            .ok_or(MqError::Enoent)?;
        let should_reclaim = if let Some(q) = self.queues.get_mut(qid) {
            q.unlinked = true;
            q.open_count == 0
        } else {
            false
        };
        if should_reclaim {
            let _ = self.queues.remove(qid);
        }
        Ok(())
    }

    /// Sends a message payload from the caller buffer with priority `prio` (`0..=MQ_PRIO_MAX`).
    ///
    /// Higher numeric priority messages are delivered first; messages sharing
    /// the same priority are delivered in strict FIFO order.
    pub fn mq_send(
        &mut self,
        desc: MqDesc,
        msg: &[u8],
        prio: u32,
        tick: LogicalTick,
    ) -> Result<(), MqError> {
        let entry = *self.descriptors.get(desc.0).ok_or(MqError::Ebadf)?;
        if !entry.access_mode.can_write() {
            return Err(MqError::Ebadf);
        }
        let qid = self
            .find_queue_id_by_raw(entry.queue_index, entry.queue_gen)
            .ok_or(MqError::Ebadf)?;
        let q = self.queues.get_mut(qid).ok_or(MqError::Ebadf)?;
        q.enqueue(msg, prio, tick)
    }

    /// Receives the highest-priority (FIFO tie-broken) message into `buf`.
    ///
    /// Returns `(bytes_written, priority)`. If `buf.len() < mq_msgsize`, returns
    /// [`MqError::Emsgsize`] before checking whether the queue is empty.
    pub fn mq_receive(
        &mut self,
        desc: MqDesc,
        buf: &mut [u8],
        tick: LogicalTick,
    ) -> Result<(usize, u32), MqError> {
        let entry = *self.descriptors.get(desc.0).ok_or(MqError::Ebadf)?;
        if !entry.access_mode.can_read() {
            return Err(MqError::Ebadf);
        }
        let qid = self
            .find_queue_id_by_raw(entry.queue_index, entry.queue_gen)
            .ok_or(MqError::Ebadf)?;
        let q = self.queues.get_mut(qid).ok_or(MqError::Ebadf)?;
        q.dequeue_into(buf, tick)
    }

    /// Reads the current attributes for the queue and open descriptor `desc`.
    pub fn mq_getattr(&self, desc: MqDesc) -> Result<MqAttr, MqError> {
        let entry = self.descriptors.get(desc.0).ok_or(MqError::Ebadf)?;
        let qid = self
            .find_queue_id_by_raw(entry.queue_index, entry.queue_gen)
            .ok_or(MqError::Ebadf)?;
        let q = self.queues.get(qid).ok_or(MqError::Ebadf)?;
        Ok(MqAttr {
            mq_flags: if entry.nonblock { O_NONBLOCK } else { 0 },
            mq_maxmsg: q.maxmsg,
            mq_msgsize: q.msgsize,
            mq_curmsgs: q.len,
        })
    }

    /// Updates `O_NONBLOCK` on descriptor `desc` and returns the previous [`MqAttr`].
    ///
    /// Per POSIX, only `O_NONBLOCK` may be modified; any other flag bit returns
    /// [`MqError::Einval`].
    pub fn mq_setattr(&mut self, desc: MqDesc, new_attr: MqAttr) -> Result<MqAttr, MqError> {
        if (new_attr.mq_flags & !O_NONBLOCK) != 0 {
            return Err(MqError::Einval);
        }
        let old_attr = self.mq_getattr(desc)?;
        let entry = self.descriptors.get_mut(desc.0).ok_or(MqError::Ebadf)?;
        entry.nonblock = (new_attr.mq_flags & O_NONBLOCK) != 0;
        Ok(old_attr)
    }

    /// Returns `POLLIN` / `POLLOUT` readiness bits for open descriptor `desc`.
    ///
    /// - `POLLIN` is set when the descriptor allows reads and `mq_curmsgs > 0`.
    /// - `POLLOUT` is set when the descriptor allows writes and `mq_curmsgs < mq_maxmsg`.
    pub fn poll_events(&self, desc: MqDesc) -> Result<u32, MqError> {
        let entry = self.descriptors.get(desc.0).ok_or(MqError::Ebadf)?;
        let qid = self
            .find_queue_id_by_raw(entry.queue_index, entry.queue_gen)
            .ok_or(MqError::Ebadf)?;
        let q = self.queues.get(qid).ok_or(MqError::Ebadf)?;
        let mut mask = 0;
        if entry.access_mode.can_read() && q.len > 0 {
            mask |= POLLIN;
        }
        if entry.access_mode.can_write() && q.len < q.maxmsg {
            mask |= POLLOUT;
        }
        Ok(mask)
    }

    /// Closes all open message queue descriptors owned by `pid` on process exit.
    ///
    /// Reclaims any unlinked queues whose open count drops to zero.
    /// Returns the number of descriptors closed.
    pub fn close_process(&mut self, pid: Pid) -> usize {
        let mut closed: usize = 0;
        loop {
            let next = self
                .descriptors
                .iter()
                .find(|(_, d)| d.owner == pid)
                .map(|(id, _)| MqDesc(id));
            match next {
                Some(desc) => {
                    if self.mq_close(desc).is_ok() {
                        closed = closed.saturating_add(1);
                    } else {
                        break;
                    }
                }
                None => break,
            }
        }
        closed
    }

    /// Feeds the canonical state of all queues and descriptors into `hasher`.
    pub fn hash_state_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.queues.len()).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.descriptors.len()).unwrap_or(0));
        for (id, q) in self.queues.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            q.hash_into(hasher);
        }
        for (id, d) in self.descriptors.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            d.hash_into(hasher);
        }
    }

    /// Computes a deterministic 64-bit FNV-1a digest over all queues and descriptors.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state_into(&mut hasher);
        hasher.finish()
    }

    /// Verifies invariants across all queues and descriptors, returning [`Errno::Einval`] on violation.
    pub fn check_invariants(&self) -> Result<(), Errno> {
        if self.verify_invariants() {
            Ok(())
        } else {
            Err(Errno::Einval)
        }
    }

    /// Checks all structural, capacity, uniqueness, and reference-count invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        for (idx_a, (id_a, q_a)) in self.queues.iter().enumerate() {
            if !q_a.verify_invariants() {
                return false;
            }
            if !q_a.unlinked {
                for (idx_b, (_, q_b)) in self.queues.iter().enumerate() {
                    if idx_b > idx_a && !q_b.unlinked && q_a.name == q_b.name {
                        return false;
                    }
                }
            }
            let ref_count = self
                .descriptors
                .iter()
                .filter(|(_, d)| d.queue_index == id_a.index() && d.queue_gen == id_a.generation())
                .count();
            if ref_count != q_a.open_count {
                return false;
            }
        }
        for (_, d) in self.descriptors.iter() {
            if self
                .find_queue_id_by_raw(d.queue_index, d.queue_gen)
                .is_none()
            {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mq_error_errno_round_trip() {
        for err in [
            MqError::Enoent,
            MqError::Ebadf,
            MqError::Eagain,
            MqError::Eacces,
            MqError::Eexist,
            MqError::Einval,
            MqError::Emfile,
            MqError::Enospc,
        ] {
            let mapped = err.as_errno().expect("errno mapping expected");
            assert_eq!(MqError::from_errno(mapped), Some(err));
            assert_eq!(err.to_kernel_ret(), mapped.to_kernel_ret());
        }
        assert_eq!(MqError::Emsgsize.as_errno(), None);
        assert_eq!(MqError::Emsgsize.to_kernel_ret(), -90);
    }

    #[test]
    fn poll_events_reflect_access_mode_and_fill_state() {
        let mut tbl: MqTable<2, 4, 1, 16> = MqTable::new();
        let rw = tbl
            .mq_open(
                b"/pollq",
                O_CREAT | O_RDWR,
                Some(MqAttr::new(1, 16)),
                Pid(1),
                LogicalTick(1),
            )
            .unwrap();
        let ro = tbl
            .mq_open(b"/pollq", O_RDONLY, None, Pid(2), LogicalTick(2))
            .unwrap();

        assert_eq!(tbl.poll_events(rw), Ok(POLLOUT));
        assert_eq!(tbl.poll_events(ro), Ok(0));

        tbl.mq_send(rw, b"hi", 1, LogicalTick(3)).unwrap();
        assert_eq!(tbl.poll_events(rw), Ok(POLLIN));
        assert_eq!(tbl.poll_events(ro), Ok(POLLIN));

        let mut buf = [0u8; 16];
        assert_eq!(tbl.mq_receive(ro, &mut buf, LogicalTick(4)), Ok((2, 1)));
        assert_eq!(tbl.poll_events(rw), Ok(POLLOUT));
        assert_eq!(tbl.poll_events(ro), Ok(0));
    }

    #[test]
    fn close_process_reclaims_unlinked_queues() {
        let mut tbl: MqTable<2, 4, 4, 16> = MqTable::new();
        let d1 = tbl
            .mq_open(b"/exitq", O_CREAT | O_RDWR, None, Pid(42), LogicalTick(1))
            .unwrap();
        let _d2 = tbl
            .mq_open(b"/exitq", O_RDONLY, None, Pid(42), LogicalTick(2))
            .unwrap();
        let d3 = tbl
            .mq_open(b"/exitq", O_RDONLY, None, Pid(99), LogicalTick(3))
            .unwrap();

        tbl.mq_unlink(b"/exitq").unwrap();
        assert_eq!(tbl.linked_queue_count(), 0);
        assert_eq!(tbl.queue_count(), 1);

        assert_eq!(tbl.close_process(Pid(42)), 2);
        assert_eq!(tbl.open_descriptor_count(), 1);
        assert_eq!(tbl.queue_count(), 1);
        assert_eq!(tbl.mq_getattr(d1), Err(MqError::Ebadf));
        assert_eq!(tbl.check_invariants(), Ok(()));

        assert_eq!(tbl.close_process(Pid(99)), 1);
        assert_eq!(tbl.open_descriptor_count(), 0);
        assert_eq!(tbl.queue_count(), 0);
        assert_eq!(tbl.mq_getattr(d3), Err(MqError::Ebadf));
        assert_eq!(tbl.check_invariants(), Ok(()));
    }

    #[test]
    fn hash_state_into_matches_hash_state() {
        let mut tbl: MqTable<2, 2, 4, 16> = MqTable::new();
        let d = tbl
            .mq_open(b"/h", O_CREAT | O_RDWR, None, Pid(1), LogicalTick(1))
            .unwrap();
        tbl.mq_send(d, b"abc", 2, LogicalTick(2)).unwrap();
        let mut hasher = DeterministicHasher::new();
        tbl.hash_state_into(&mut hasher);
        assert_eq!(hasher.finish(), tbl.hash_state());
    }
}
