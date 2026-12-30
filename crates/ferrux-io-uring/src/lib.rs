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
        if N == 0 {
            return None;
        }
        (cursor as usize).checked_rem(N)
    }

    fn push(&mut self, item: T) -> Result<(), Errno> {
        if self.len() >= N {
            return Err(Errno::Eagain);
        }
        let idx = Self::slot_index(self.tail).ok_or(Errno::Eagain)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Eagain)?;
        *slot = Some(item);
        self.tail = self.tail.wrapping_add(1);
        Ok(())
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
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sq: Ring::new(),
            cq: Ring::new(),
        }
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
