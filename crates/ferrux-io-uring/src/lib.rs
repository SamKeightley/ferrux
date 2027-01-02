#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of an encoded Linux `struct io_uring_sqe`.
pub const SQE_SIZE: usize = 64;
/// Byte length of an encoded Linux `struct io_uring_cqe`.
pub const CQE_SIZE: usize = 16;

/// Default submission queue ring capacity.
pub const DEFAULT_SQ_CAP: usize = 32;
/// Default completion queue ring capacity.
pub const DEFAULT_CQ_CAP: usize = 32;

/// Linux UAPI `IOSQE_*` submission queue entry flags (`include/uapi/linux/io_uring.h`).
pub const IOSQE_FIXED_FILE: u8 = 1 << 0;
pub const IOSQE_IO_DRAIN: u8 = 1 << 1;
pub const IOSQE_IO_LINK: u8 = 1 << 2;
pub const IOSQE_IO_HARDLINK: u8 = 1 << 3;
pub const IOSQE_ASYNC: u8 = 1 << 4;
pub const IOSQE_BUFFER_SELECT: u8 = 1 << 5;
pub const IOSQE_CQE_SKIP_SUCCESS: u8 = 1 << 6;

/// Bitmask of all recognized `IOSQE_*` flags.
pub const IOSQE_SUPPORTED_MASK: u8 = IOSQE_FIXED_FILE
    | IOSQE_IO_DRAIN
    | IOSQE_IO_LINK
    | IOSQE_IO_HARDLINK
    | IOSQE_ASYNC
    | IOSQE_BUFFER_SELECT
    | IOSQE_CQE_SKIP_SUCCESS;

/// Kernel-facing dispatch interface for validated `io_uring` SQEs.
pub trait IoUringDispatcher {
    /// Executes a validated SQE and returns either `(res, cqe_flags)` or an [`Errno`].
    fn dispatch(&mut self, opcode: IoUringOpcode, sqe: &IoUringSqe) -> Result<(i32, u32), Errno>;
}

/// Supported Linux `io_uring` operation codes (`enum io_uring_op`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum IoUringOpcode {
    Nop = 0,
    Fsync = 3,
    PollAdd = 6,
    Close = 19,
    Read = 22,
    Write = 23,
}

impl IoUringOpcode {
    pub const IORING_OP_NOP: u8 = 0;
    pub const IORING_OP_FSYNC: u8 = 3;
    pub const IORING_OP_POLL_ADD: u8 = 6;
    pub const IORING_OP_CLOSE: u8 = 19;
    pub const IORING_OP_READ: u8 = 22;
    pub const IORING_OP_WRITE: u8 = 23;

    /// Converts a raw Linux `IORING_OP_*` byte into `IoUringOpcode`.
    pub const fn from_raw(raw: u8) -> Result<Self, Errno> {
        match raw {
            Self::IORING_OP_NOP => Ok(Self::Nop),
            Self::IORING_OP_FSYNC => Ok(Self::Fsync),
            Self::IORING_OP_POLL_ADD => Ok(Self::PollAdd),
            Self::IORING_OP_CLOSE => Ok(Self::Close),
            Self::IORING_OP_READ => Ok(Self::Read),
            Self::IORING_OP_WRITE => Ok(Self::Write),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw numeric `IORING_OP_*` byte.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        self as u8
    }

    /// Returns `true` if this opcode operates on a file descriptor (`sqe.fd >= 0`).
    #[must_use]
    pub const fn requires_fd(self) -> bool {
        matches!(
            self,
            Self::Fsync | Self::PollAdd | Self::Close | Self::Read | Self::Write
        )
    }
}

fn write_slice(dst: &mut [u8], start: usize, src: &[u8]) {
    let Some(end) = start.checked_add(src.len()) else {
        return;
    };
    if let Some(target) = dst.get_mut(start..end) {
        target.copy_from_slice(src);
    }
}

fn read_u16_le(src: &[u8], start: usize) -> Option<u16> {
    let end = start.checked_add(2)?;
    let bytes: [u8; 2] = src.get(start..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(src: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(4)?;
    let bytes: [u8; 4] = src.get(start..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_i32_le(src: &[u8], start: usize) -> Option<i32> {
    let end = start.checked_add(4)?;
    let bytes: [u8; 4] = src.get(start..end)?.try_into().ok()?;
    Some(i32::from_le_bytes(bytes))
}

fn read_u64_le(src: &[u8], start: usize) -> Option<u64> {
    let end = start.checked_add(8)?;
    let bytes: [u8; 8] = src.get(start..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Linux ABI `struct io_uring_sqe` (64-byte little-endian framing).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct IoUringSqe {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub op_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    pub splice_fd_in: i32,
    pub pad2: [u64; 2],
}

impl IoUringSqe {
    /// Constructs a minimal zeroed SQE for the given validated opcode.
    #[must_use]
    pub const fn new(opcode: IoUringOpcode, user_data: u64) -> Self {
        Self {
            opcode: opcode.to_raw(),
            flags: 0,
            ioprio: 0,
            fd: -1,
            off: 0,
            addr: 0,
            len: 0,
            op_flags: 0,
            user_data,
            buf_index: 0,
            personality: 0,
            splice_fd_in: 0,
            pad2: [0; 2],
        }
    }

    /// Encodes the SQE into its canonical 64-byte little-endian wire layout.
    #[must_use]
    pub fn encode_le(&self) -> [u8; SQE_SIZE] {
        let mut out = [0u8; SQE_SIZE];
        write_slice(&mut out, 0, &[self.opcode]);
        write_slice(&mut out, 1, &[self.flags]);
        write_slice(&mut out, 2, &self.ioprio.to_le_bytes());
        write_slice(&mut out, 4, &self.fd.to_le_bytes());
        write_slice(&mut out, 8, &self.off.to_le_bytes());
        write_slice(&mut out, 16, &self.addr.to_le_bytes());
        write_slice(&mut out, 24, &self.len.to_le_bytes());
        write_slice(&mut out, 28, &self.op_flags.to_le_bytes());
        write_slice(&mut out, 32, &self.user_data.to_le_bytes());
        write_slice(&mut out, 40, &self.buf_index.to_le_bytes());
        write_slice(&mut out, 42, &self.personality.to_le_bytes());
        write_slice(&mut out, 44, &self.splice_fd_in.to_le_bytes());
        write_slice(&mut out, 48, &self.pad2[0].to_le_bytes());
        write_slice(&mut out, 56, &self.pad2[1].to_le_bytes());
        out
    }

    /// Decodes a 64-byte little-endian SQE, rejecting wrong length or unknown opcodes.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != SQE_SIZE {
            return Err(Errno::Einval);
        }
        let opcode = bytes.first().copied().ok_or(Errno::Einval)?;
        let _validated = IoUringOpcode::from_raw(opcode)?;
        let flags = bytes.get(1).copied().ok_or(Errno::Einval)?;
        let ioprio = read_u16_le(bytes, 2).ok_or(Errno::Einval)?;
        let fd = read_i32_le(bytes, 4).ok_or(Errno::Einval)?;
        let off = read_u64_le(bytes, 8).ok_or(Errno::Einval)?;
        let addr = read_u64_le(bytes, 16).ok_or(Errno::Einval)?;
        let len = read_u32_le(bytes, 24).ok_or(Errno::Einval)?;
        let op_flags = read_u32_le(bytes, 28).ok_or(Errno::Einval)?;
        let user_data = read_u64_le(bytes, 32).ok_or(Errno::Einval)?;
        let buf_index = read_u16_le(bytes, 40).ok_or(Errno::Einval)?;
        let personality = read_u16_le(bytes, 42).ok_or(Errno::Einval)?;
        let splice_fd_in = read_i32_le(bytes, 44).ok_or(Errno::Einval)?;
        let pad0 = read_u64_le(bytes, 48).ok_or(Errno::Einval)?;
        let pad1 = read_u64_le(bytes, 56).ok_or(Errno::Einval)?;
        Ok(Self {
            opcode,
            flags,
            ioprio,
            fd,
            off,
            addr,
            len,
            op_flags,
            user_data,
            buf_index,
            personality,
            splice_fd_in,
            pad2: [pad0, pad1],
        })
    }

    /// Validates SQE fields for strict kernel-facing dispatch.
    ///
    /// Checks:
    /// - `opcode` is a recognized [`IoUringOpcode`] (`Errno::Einval`),
    /// - `flags` contains only recognized `IOSQE_*` bits (`Errno::Einval`),
    /// - reserved `pad2` words are zero (`Errno::Einval`),
    /// - `fd >= 0` for fd-bearing opcodes (`Errno::Ebadf`),
    /// - `IOSQE_BUFFER_SELECT` is only accepted on `Read` (else `Errno::Eopnotsupp`) and
    ///   allows/requires `addr == 0` (rejecting non-zero `addr` with `Errno::Einval`),
    /// - without `IOSQE_BUFFER_SELECT`, `addr != 0` when `len > 0` for `Read`/`Write` (`Errno::Efault`).
    pub const fn validate_for_dispatch(&self) -> Result<IoUringOpcode, Errno> {
        let op = match IoUringOpcode::from_raw(self.opcode) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if (self.flags & !IOSQE_SUPPORTED_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if self.pad2[0] != 0 || self.pad2[1] != 0 {
            return Err(Errno::Einval);
        }
        if op.requires_fd() && self.fd < 0 {
            return Err(Errno::Ebadf);
        }
        let buf_select = (self.flags & IOSQE_BUFFER_SELECT) != 0;
        if buf_select {
            if !matches!(op, IoUringOpcode::Read) {
                return Err(Errno::Eopnotsupp);
            }
            if self.addr != 0 {
                return Err(Errno::Einval);
            }
        } else if matches!(op, IoUringOpcode::Read | IoUringOpcode::Write)
            && self.len > 0
            && self.addr == 0
        {
            return Err(Errno::Efault);
        }
        Ok(op)
    }

    fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.encode_le());
    }
}

/// Linux ABI `struct io_uring_cqe` (16-byte little-endian framing).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct IoUringCqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

impl IoUringCqe {
    /// Constructs a new [`IoUringCqe`].
    #[must_use]
    pub const fn new(user_data: u64, res: i32, flags: u32) -> Self {
        Self {
            user_data,
            res,
            flags,
        }
    }

    /// Constructs a successful CQE with `res` and `flags`.
    #[must_use]
    pub const fn ok(user_data: u64, res: i32, flags: u32) -> Self {
        Self {
            user_data,
            res,
            flags,
        }
    }

    /// Constructs an error CQE encoding `errno` as a negative Linux ABI result.
    #[must_use]
    pub const fn from_errno(user_data: u64, errno: Errno) -> Self {
        Self {
            user_data,
            res: (errno as i32).saturating_neg(),
            flags: 0,
        }
    }

    /// Encodes the CQE into its canonical 16-byte little-endian wire layout.
    #[must_use]
    pub fn encode_le(&self) -> [u8; CQE_SIZE] {
        let mut out = [0u8; CQE_SIZE];
        write_slice(&mut out, 0, &self.user_data.to_le_bytes());
        write_slice(&mut out, 8, &self.res.to_le_bytes());
        write_slice(&mut out, 12, &self.flags.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian CQE, rejecting wrong length.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != CQE_SIZE {
            return Err(Errno::Einval);
        }
        let user_data = read_u64_le(bytes, 0).ok_or(Errno::Einval)?;
        let res = read_i32_le(bytes, 8).ok_or(Errno::Einval)?;
        let flags = read_u32_le(bytes, 12).ok_or(Errno::Einval)?;
        Ok(Self {
            user_data,
            res,
            flags,
        })
    }

    fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.encode_le());
    }
}

/// Fixed-capacity FIFO ring with wrapping `u32` head/tail indices.
#[derive(Debug)]
struct Ring<T: Copy, const N: usize> {
    slots: [Option<T>; N],
    head: u32,
    tail: u32,
}

impl<T: Copy, const N: usize> Ring<T, N> {
    const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            head: 0,
            tail: 0,
        }
    }

    const fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }

    const fn free(&self) -> usize {
        N.saturating_sub(self.len())
    }

    const fn slot_index(cursor: u32) -> Option<usize> {
        if !N.is_power_of_two() {
            return None;
        }
        Some((cursor as usize) & N.saturating_sub(1))
    }

    fn push(&mut self, item: T) -> Result<(), Errno> {
        if !N.is_power_of_two() {
            return Err(Errno::Einval);
        }
        if self.len() >= N {
            return Err(Errno::Eagain);
        }
        let idx = Self::slot_index(self.tail).ok_or(Errno::Einval)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Eagain)?;
        *slot = Some(item);
        self.tail = self.tail.wrapping_add(1);
        Ok(())
    }

    fn peek(&self) -> Option<&T> {
        if self.len() == 0 {
            return None;
        }
        let idx = Self::slot_index(self.head)?;
        self.slots.get(idx)?.as_ref()
    }

    fn pop(&mut self) -> Option<T> {
        if self.len() == 0 {
            return None;
        }
        let idx = Self::slot_index(self.head)?;
        let slot = self.slots.get_mut(idx)?;
        let item = slot.take();
        self.head = self.head.wrapping_add(1);
        item
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        if !N.is_power_of_two() {
            return Err(Errno::Einval);
        }
        let count = self.len();
        if count > N {
            return Err(Errno::Einval);
        }
        // Check that occupied slots correspond exactly to `[head, tail)` mod N.
        let mut occupied_seen = 0usize;
        for slot in &self.slots {
            if slot.is_some() {
                occupied_seen = occupied_seen.saturating_add(1);
            }
        }
        if occupied_seen != count {
            return Err(Errno::Einval);
        }
        let mut cursor = self.head;
        let mut checked = 0usize;
        while checked < count {
            let idx = Self::slot_index(cursor).ok_or(Errno::Einval)?;
            let slot = self.slots.get(idx).ok_or(Errno::Einval)?;
            if slot.is_none() {
                return Err(Errno::Einval);
            }
            cursor = cursor.wrapping_add(1);
            checked = checked.saturating_add(1);
        }
        Ok(())
    }

    fn iter_fifo(&self, mut f: impl FnMut(&T)) {
        let count = self.len();
        let mut cursor = self.head;
        let mut seen: usize = 0;
        while seen < count {
            if let Some(idx) = Self::slot_index(cursor)
                && let Some(Some(item)) = self.slots.get(idx)
            {
                f(item);
            }
            cursor = cursor.wrapping_add(1);
            seen = seen.saturating_add(1);
        }
    }
}

/// Deterministic, zero-allocation `io_uring` submission/completion ring pair.
#[derive(Debug)]
pub struct IoUring<const SQ_CAP: usize = DEFAULT_SQ_CAP, const CQ_CAP: usize = DEFAULT_CQ_CAP> {
    sq: Ring<IoUringSqe, SQ_CAP>,
    cq: Ring<IoUringCqe, CQ_CAP>,
}

impl<const SQ_CAP: usize, const CQ_CAP: usize> Default for IoUring<SQ_CAP, CQ_CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SQ_CAP: usize, const CQ_CAP: usize> IoUring<SQ_CAP, CQ_CAP> {
    /// Creates an empty submission and completion ring pair.
    ///
    /// Prefer [`Self::try_new`] when validating that `SQ_CAP` and `CQ_CAP` are powers of two.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sq: Ring::new(),
            cq: Ring::new(),
        }
    }

    /// Creates an empty ring pair, enforcing Linux's power-of-two ring capacity invariant.
    pub const fn try_new() -> Result<Self, Errno> {
        if !SQ_CAP.is_power_of_two() || !CQ_CAP.is_power_of_two() {
            return Err(Errno::Einval);
        }
        Ok(Self::new())
    }

    #[must_use]
    pub const fn sq_len(&self) -> usize {
        self.sq.len()
    }

    #[must_use]
    pub const fn sq_free(&self) -> usize {
        self.sq.free()
    }

    #[must_use]
    pub const fn sq_head(&self) -> u32 {
        self.sq.head
    }

    #[must_use]
    pub const fn sq_tail(&self) -> u32 {
        self.sq.tail
    }

    #[must_use]
    pub const fn cq_len(&self) -> usize {
        self.cq.len()
    }

    #[must_use]
    pub const fn cq_free(&self) -> usize {
        self.cq.free()
    }

    #[must_use]
    pub const fn cq_head(&self) -> u32 {
        self.cq.head
    }

    #[must_use]
    pub const fn cq_tail(&self) -> u32 {
        self.cq.tail
    }

    #[must_use]
    pub const fn sq_capacity(&self) -> usize {
        SQ_CAP
    }

    #[must_use]
    pub const fn cq_capacity(&self) -> usize {
        CQ_CAP
    }

    #[must_use]
    pub const fn sq_is_empty(&self) -> bool {
        self.sq.len() == 0
    }

    #[must_use]
    pub const fn sq_is_full(&self) -> bool {
        self.sq.len() >= SQ_CAP
    }

    #[must_use]
    pub const fn cq_is_empty(&self) -> bool {
        self.cq.len() == 0
    }

    #[must_use]
    pub const fn cq_is_full(&self) -> bool {
        self.cq.len() >= CQ_CAP
    }

    /// Peeks at the next pending SQE without removing it.
    #[must_use]
    pub fn peek_sqe(&self) -> Option<&IoUringSqe> {
        self.sq.peek()
    }

    /// Peeks at the next available CQE without removing it.
    #[must_use]
    pub fn peek_cqe(&self) -> Option<&IoUringCqe> {
        self.cq.peek()
    }

    /// Enqueues a single strictly validated SQE (`validate_for_dispatch`) into the SQ ring.
    pub fn submit_validated(&mut self, sqe: IoUringSqe) -> Result<(), Errno> {
        let _op = sqe.validate_for_dispatch()?;
        self.sq.push(sqe)
    }

    /// Atomically validates (`validate_for_dispatch`) and enqueues a batch of SQEs.
    pub fn submit_validated_batch(&mut self, sqes: &[IoUringSqe]) -> Result<usize, Errno> {
        for sqe in sqes {
            let _op = sqe.validate_for_dispatch()?;
        }
        if sqes.len() > self.sq.free() {
            return Err(Errno::Eagain);
        }
        let mut submitted: usize = 0;
        for &sqe in sqes {
            self.sq.push(sqe)?;
            submitted = submitted.saturating_add(1);
        }
        Ok(submitted)
    }

    /// Dispatches up to `max` queued SQEs through a kernel-facing [`IoUringDispatcher`],
    /// validating each SQE before dispatch and converting errors into `-errno` CQEs.
    ///
    /// Stops early without popping the next SQE when the CQ ring is full.
    pub fn dispatch_batch(&mut self, dispatcher: &mut impl IoUringDispatcher, max: usize) -> usize {
        let mut completed: usize = 0;
        while completed < max && self.cq.free() > 0 {
            let Some(sqe) = self.sq.pop() else {
                break;
            };
            let cqe = match sqe.validate_for_dispatch() {
                Ok(op) => match dispatcher.dispatch(op, &sqe) {
                    Ok((res, flags)) => IoUringCqe::ok(sqe.user_data, res, flags),
                    Err(err) => IoUringCqe::from_errno(sqe.user_data, err),
                },
                Err(err) => IoUringCqe::from_errno(sqe.user_data, err),
            };
            if self.cq.push(cqe).is_err() {
                break;
            }
            completed = completed.saturating_add(1);
        }
        completed
    }

    /// Verifies structural invariants of both the submission and completion rings.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.sq.verify_invariants()?;
        self.cq.verify_invariants()
    }

    /// Enqueues a single validated SQE into the submission ring.
    pub fn submit_sqe(&mut self, sqe: IoUringSqe) -> Result<(), Errno> {
        let _op = IoUringOpcode::from_raw(sqe.opcode)?;
        self.sq.push(sqe)
    }

    /// Atomically validates and enqueues a batch of SQEs into the submission ring.
    ///
    /// Returns `Errno::Einval` if any opcode is unknown or `Errno::Eagain` if there
    /// is insufficient free capacity, without modifying ring state.
    pub fn submit_batch(&mut self, sqes: &[IoUringSqe]) -> Result<usize, Errno> {
        for sqe in sqes {
            let _op = IoUringOpcode::from_raw(sqe.opcode)?;
        }
        if sqes.len() > self.sq.free() {
            return Err(Errno::Eagain);
        }
        let mut submitted: usize = 0;
        for &sqe in sqes {
            self.sq.push(sqe)?;
            submitted = submitted.saturating_add(1);
        }
        Ok(submitted)
    }

    /// Pops the next pending SQE in FIFO order.
    pub fn pop_sqe(&mut self) -> Option<IoUringSqe> {
        self.sq.pop()
    }

    /// Pushes a completion queue entry (CQE), returning `Errno::Eagain` when full.
    pub fn push_cqe(&mut self, cqe: IoUringCqe) -> Result<(), Errno> {
        self.cq.push(cqe)
    }

    /// Pops the next CQE in FIFO order.
    pub fn pop_cqe(&mut self) -> Option<IoUringCqe> {
        self.cq.pop()
    }

    /// Processes up to `max` queued SQEs through `handler`, pushing CQEs while CQ has room.
    pub fn complete_batch(
        &mut self,
        mut handler: impl FnMut(&IoUringSqe) -> IoUringCqe,
        max: usize,
    ) -> usize {
        let mut completed: usize = 0;
        while completed < max && self.cq.free() > 0 {
            let Some(sqe) = self.sq.pop() else {
                break;
            };
            let cqe = handler(&sqe);
            if self.cq.push(cqe).is_err() {
                break;
            }
            completed = completed.saturating_add(1);
        }
        completed
    }

    /// Drains available CQEs into `out`, returning the number written.
    pub fn drain_cqes(&mut self, out: &mut [IoUringCqe]) -> usize {
        let mut written: usize = 0;
        for slot in out.iter_mut() {
            let Some(cqe) = self.cq.pop() else {
                break;
            };
            *slot = cqe;
            written = written.saturating_add(1);
        }
        written
    }

    /// Deterministically hashes SQ and CQ indices and queued entries in FIFO order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.sq.head);
        hasher.write_u32(self.sq.tail);
        hasher.write_u64(self.sq.len() as u64);
        self.sq.iter_fifo(|sqe| sqe.hash_state(hasher));

        hasher.write_u32(self.cq.head);
        hasher.write_u32(self.cq.tail);
        hasher.write_u64(self.cq.len() as u64);
        self.cq.iter_fifo(|cqe| cqe.hash_state(hasher));
    }
}
