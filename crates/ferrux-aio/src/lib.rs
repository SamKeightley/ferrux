//! Deterministic, fixed-capacity `io_uring`-style submission/completion ring state machine.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap ring pair with:
//! - Power-of-two SQ and CQ rings using wrapping `u32` head/tail indices.
//! - Explicit capacity validation returning [`Errno::Einval`] for invalid ring sizes.
//! - `cq_overflow` tracking when completions arrive while the CQ ring is full.
//! - Supported opcodes: [`Opcode::Nop`], [`Opcode::Read`], [`Opcode::Write`], [`Opcode::Fsync`],
//!   [`Opcode::PollAdd`], [`Opcode::Cancel`], and [`Opcode::Timeout`].
//! - `user_data` propagation and linked-SQE (`IOSQE_IO_LINK`) cancellation on error.
//! - Deterministic `submit` / `complete` / `drain` API and [`AioRing::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Linux `IOSQE_IO_LINK` flag (`include/uapi/linux/io_uring.h`).
///
/// When set on an SQE, the next SQE in submission order is linked into the same chain.
/// If this operation fails (`res < 0`), all subsequent linked SQEs in the chain are
/// canceled with `-ECANCELED`.
pub const IOSQE_IO_LINK: u8 = 1 << 2;

/// Bitmask of all recognized SQE flags.
pub const IOSQE_VALID_FLAGS: u8 = IOSQE_IO_LINK;

/// Linux `ECANCELED` error number (`include/uapi/asm-generic/errno.h`).
pub const ECANCELED: i32 = 125;

/// Default submission queue capacity (power of two).
pub const DEFAULT_SQ_CAP: usize = 16;

/// Default completion queue capacity (power of two).
pub const DEFAULT_CQ_CAP: usize = 32;

/// Returns `true` if `sq` and `cq` are non-zero powers of two representable as `u32`.
#[must_use]
pub const fn is_valid_capacity(sq: usize, cq: usize) -> bool {
    sq > 0
        && cq > 0
        && sq.is_power_of_two()
        && cq.is_power_of_two()
        && sq <= (u32::MAX as usize)
        && cq <= (u32::MAX as usize)
}

/// Supported deterministic asynchronous I/O opcodes.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Opcode {
    /// No-operation; completes immediately with `res = 0`.
    Nop = 0,
    /// Read from `fd` at offset `off` into buffer `addr` of length `len`.
    Read = 1,
    /// Write to `fd` at offset `off` from buffer `addr` of length `len`.
    Write = 2,
    /// Flush file descriptor state to stable storage.
    Fsync = 3,
    /// Poll `fd` for readiness events specified in `op_flags`.
    PollAdd = 4,
    /// Cancel an in-flight operation whose `user_data` matches `addr`.
    Cancel = 5,
    /// Arm a logical timeout of `off` nanoseconds.
    Timeout = 6,
}

impl Opcode {
    /// Decodes a raw `u8` opcode, rejecting unknown values with [`Errno::Einval`].
    pub const fn from_raw(raw: u8) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Nop),
            1 => Ok(Self::Read),
            2 => Ok(Self::Write),
            3 => Ok(Self::Fsync),
            4 => Ok(Self::PollAdd),
            5 => Ok(Self::Cancel),
            6 => Ok(Self::Timeout),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns `true` if this opcode requires a non-negative file descriptor.
    #[must_use]
    pub const fn requires_fd(self) -> bool {
        matches!(self, Self::Read | Self::Write | Self::Fsync | Self::PollAdd)
    }

    /// Returns the raw `u8` encoding.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        self as u8
    }
}

/// Submission Queue Entry (SQE).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct Sqe {
    /// Raw opcode byte decoded via [`Opcode::from_raw`].
    pub opcode: u8,
    /// Submission flags (only [`IOSQE_IO_LINK`] is recognized).
    pub flags: u8,
    /// Target file descriptor for FD-backed opcodes (must be `>= 0`).
    pub fd: i32,
    /// Byte offset (for `Read`/`Write`) or timeout duration in nanoseconds (for `Timeout`).
    pub off: u64,
    /// Buffer address (for `Read`/`Write`) or target `user_data` (for `Cancel`).
    pub addr: u64,
    /// Transfer length in bytes.
    pub len: u32,
    /// Opcode-specific flags (e.g., poll event mask for `PollAdd`).
    pub op_flags: u32,
    /// Opaque caller token propagated verbatim into the corresponding [`Cqe`].
    pub user_data: u64,
}

impl Sqe {
    /// Builds a `Nop` SQE.
    #[must_use]
    pub const fn nop(user_data: u64) -> Self {
        Self {
            opcode: Opcode::Nop.as_raw(),
            flags: 0,
            fd: -1,
            off: 0,
            addr: 0,
            len: 0,
            op_flags: 0,
            user_data,
        }
    }

    /// Builds a `Read` SQE.
    #[must_use]
    pub const fn read(fd: i32, off: u64, addr: u64, len: u32, user_data: u64) -> Self {
        Self {
            opcode: Opcode::Read.as_raw(),
            flags: 0,
            fd,
            off,
            addr,
            len,
            op_flags: 0,
            user_data,
        }
    }

    /// Builds a `Write` SQE.
    #[must_use]
    pub const fn write(fd: i32, off: u64, addr: u64, len: u32, user_data: u64) -> Self {
        Self {
            opcode: Opcode::Write.as_raw(),
            flags: 0,
            fd,
            off,
            addr,
            len,
            op_flags: 0,
            user_data,
        }
    }

    /// Builds an `Fsync` SQE.
    #[must_use]
    pub const fn fsync(fd: i32, user_data: u64) -> Self {
        Self {
            opcode: Opcode::Fsync.as_raw(),
            flags: 0,
            fd,
            off: 0,
            addr: 0,
            len: 0,
            op_flags: 0,
            user_data,
        }
    }

    /// Builds a `PollAdd` SQE.
    #[must_use]
    pub const fn poll_add(fd: i32, events: u32, user_data: u64) -> Self {
        Self {
            opcode: Opcode::PollAdd.as_raw(),
            flags: 0,
            fd,
            off: 0,
            addr: 0,
            len: 0,
            op_flags: events,
            user_data,
        }
    }

    /// Builds a `Cancel` SQE targeting an in-flight operation with `target_user_data`.
    #[must_use]
    pub const fn cancel(target_user_data: u64, user_data: u64) -> Self {
        Self {
            opcode: Opcode::Cancel.as_raw(),
            flags: 0,
            fd: -1,
            off: 0,
            addr: target_user_data,
            len: 0,
            op_flags: 0,
            user_data,
        }
    }

    /// Builds a `Timeout` SQE with duration `timeout_ns`.
    #[must_use]
    pub const fn timeout(timeout_ns: u64, user_data: u64) -> Self {
        Self {
            opcode: Opcode::Timeout.as_raw(),
            flags: 0,
            fd: -1,
            off: timeout_ns,
            addr: 0,
            len: 0,
            op_flags: 0,
            user_data,
        }
    }

    /// Marks this SQE with [`IOSQE_IO_LINK`].
    #[must_use]
    pub const fn with_link(mut self) -> Self {
        self.flags |= IOSQE_IO_LINK;
        self
    }

    /// Returns `true` if [`IOSQE_IO_LINK`] is set.
    #[must_use]
    pub const fn is_linked(self) -> bool {
        (self.flags & IOSQE_IO_LINK) != 0
    }
}

/// Completion Queue Entry (CQE).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct Cqe {
    /// Propagated `user_data` from the originating [`Sqe`].
    pub user_data: u64,
    /// Operation result (`>= 0` on success, `-errno` on failure).
    pub res: i32,
    /// Completion flags (currently `0`).
    pub flags: u32,
}

/// Metadata for an accepted submission awaiting completion.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct InFlight {
    /// Decoded opcode.
    pub opcode: Opcode,
    /// Raw SQE flags.
    pub flags: u8,
    /// Target file descriptor.
    pub fd: i32,
    /// Offset or timeout duration.
    pub off: u64,
    /// Buffer address or cancel target.
    pub addr: u64,
    /// Transfer length.
    pub len: u32,
    /// Opcode-specific flags.
    pub op_flags: u32,
    /// Propagated caller token.
    pub user_data: u64,
    /// Link-chain identifier shared by consecutive `IOSQE_IO_LINK` SQEs.
    pub chain_id: u64,
    /// Whether another SQE was linked after this entry.
    pub has_link: bool,
}

/// Fixed-capacity deterministic `io_uring`-style SQ/CQ ring state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AioRing<const SQ: usize, const CQ: usize> {
    sq_entries: [Sqe; SQ],
    sq_head: u32,
    sq_tail: u32,
    cq_entries: [Cqe; CQ],
    cq_head: u32,
    cq_tail: u32,
    cq_overflow: u64,
    in_flight: [Option<InFlight>; SQ],
    in_flight_len: usize,
    next_chain_id: u64,
    active_chain_id: Option<u64>,
    cancel_active_chain: bool,
    canceled_chain_id: Option<u64>,
}

impl<const SQ: usize, const CQ: usize> AioRing<SQ, CQ> {
    /// Creates a new ring pair, validating that `SQ` and `CQ` are non-zero powers of two.
    pub const fn new() -> Result<Self, Errno> {
        Self::with_initial_indices(0, 0)
    }

    /// Creates a new ring pair initialized at explicit wrapping head/tail indices.
    ///
    /// Both `SQ` and `CQ` must be non-zero powers of two representable as `u32`.
    pub const fn with_initial_indices(sq_idx: u32, cq_idx: u32) -> Result<Self, Errno> {
        if !is_valid_capacity(SQ, CQ) {
            return Err(Errno::Einval);
        }
        Ok(Self {
            sq_entries: [Sqe {
                opcode: 0,
                flags: 0,
                fd: 0,
                off: 0,
                addr: 0,
                len: 0,
                op_flags: 0,
                user_data: 0,
            }; SQ],
            sq_head: sq_idx,
            sq_tail: sq_idx,
            cq_entries: [Cqe {
                user_data: 0,
                res: 0,
                flags: 0,
            }; CQ],
            cq_head: cq_idx,
            cq_tail: cq_idx,
            cq_overflow: 0,
            in_flight: [None; SQ],
            in_flight_len: 0,
            next_chain_id: 1,
            active_chain_id: None,
            cancel_active_chain: false,
            canceled_chain_id: None,
        })
    }

    /// Returns the submission queue capacity.
    #[must_use]
    pub const fn sq_capacity(&self) -> usize {
        SQ
    }

    /// Returns the completion queue capacity.
    #[must_use]
    pub const fn cq_capacity(&self) -> usize {
        CQ
    }

    /// Returns the current wrapping SQ head index.
    #[must_use]
    pub const fn sq_head(&self) -> u32 {
        self.sq_head
    }

    /// Returns the current wrapping SQ tail index.
    #[must_use]
    pub const fn sq_tail(&self) -> u32 {
        self.sq_tail
    }

    /// Returns the number of pending unsubmitted entries in the SQ ring.
    #[must_use]
    pub const fn sq_len(&self) -> usize {
        self.sq_tail.wrapping_sub(self.sq_head) as usize
    }

    /// Returns `true` if the SQ ring has no pending entries.
    #[must_use]
    pub const fn sq_is_empty(&self) -> bool {
        self.sq_head == self.sq_tail
    }

    /// Returns `true` if the SQ ring is full.
    #[must_use]
    pub const fn sq_is_full(&self) -> bool {
        self.sq_len() == SQ
    }

    /// Returns the current wrapping CQ head index.
    #[must_use]
    pub const fn cq_head(&self) -> u32 {
        self.cq_head
    }

    /// Returns the current wrapping CQ tail index.
    #[must_use]
    pub const fn cq_tail(&self) -> u32 {
        self.cq_tail
    }

    /// Returns the number of ready entries in the CQ ring.
    #[must_use]
    pub const fn cq_len(&self) -> usize {
        self.cq_tail.wrapping_sub(self.cq_head) as usize
    }

    /// Returns `true` if the CQ ring has no ready entries.
    #[must_use]
    pub const fn cq_is_empty(&self) -> bool {
        self.cq_head == self.cq_tail
    }

    /// Returns `true` if the CQ ring is full.
    #[must_use]
    pub const fn cq_is_full(&self) -> bool {
        self.cq_len() == CQ
    }

    /// Returns the total number of CQEs dropped due to a full CQ ring.
    #[must_use]
    pub const fn cq_overflow(&self) -> u64 {
        self.cq_overflow
    }

    /// Returns the number of currently in-flight operations.
    #[must_use]
    pub const fn in_flight_len(&self) -> usize {
        self.in_flight_len
    }

    const fn sq_index(idx: u32) -> usize {
        (idx as usize) & SQ.wrapping_sub(1)
    }

    const fn cq_index(idx: u32) -> usize {
        (idx as usize) & CQ.wrapping_sub(1)
    }

    /// Enqueues an SQE into the submission ring.
    ///
    /// Returns [`Errno::Enospc`] if the SQ ring is full.
    pub fn push_sqe(&mut self, sqe: Sqe) -> Result<(), Errno> {
        if self.sq_is_full() {
            return Err(Errno::Enospc);
        }
        let slot_idx = Self::sq_index(self.sq_tail);
        let slot = self.sq_entries.get_mut(slot_idx).ok_or(Errno::Einval)?;
        *slot = sqe;
        self.sq_tail = self.sq_tail.wrapping_add(1);
        Ok(())
    }

    fn pop_sqe(&mut self) -> Option<Sqe> {
        if self.sq_is_empty() {
            return None;
        }
        let slot_idx = Self::sq_index(self.sq_head);
        let sqe = *self.sq_entries.get(slot_idx)?;
        self.sq_head = self.sq_head.wrapping_add(1);
        Some(sqe)
    }

    fn peek_sqe(&self) -> Option<Sqe> {
        if self.sq_is_empty() {
            return None;
        }
        let slot_idx = Self::sq_index(self.sq_head);
        self.sq_entries.get(slot_idx).copied()
    }

    fn push_cqe(&mut self, cqe: Cqe) -> bool {
        if self.cq_is_full() {
            self.cq_overflow = self.cq_overflow.saturating_add(1);
            return false;
        }
        let slot_idx = Self::cq_index(self.cq_tail);
        if let Some(slot) = self.cq_entries.get_mut(slot_idx) {
            *slot = cqe;
            self.cq_tail = self.cq_tail.wrapping_add(1);
            true
        } else {
            self.cq_overflow = self.cq_overflow.saturating_add(1);
            false
        }
    }

    fn has_free_in_flight_slot(&self) -> bool {
        self.in_flight_len < SQ
    }

    fn insert_in_flight(&mut self, entry: InFlight) -> Result<(), Errno> {
        for slot in &mut self.in_flight {
            if slot.is_none() {
                *slot = Some(entry);
                self.in_flight_len = self.in_flight_len.saturating_add(1);
                return Ok(());
            }
        }
        Err(Errno::Ebusy)
    }

    fn cancel_chain_in_flight(&mut self, chain_id: u64) -> usize {
        let mut canceled = 0usize;
        let mut pending_cqes = [0u64; SQ];
        let mut count = 0usize;

        for slot in &mut self.in_flight {
            if let Some(entry) = slot
                && entry.chain_id == chain_id
            {
                if let Some(dst) = pending_cqes.get_mut(count) {
                    *dst = entry.user_data;
                    count = count.saturating_add(1);
                }
                *slot = None;
                self.in_flight_len = self.in_flight_len.saturating_sub(1);
            }
        }

        for idx in 0..count {
            if let Some(&ud) = pending_cqes.get(idx) {
                let _ = self.push_cqe(Cqe {
                    user_data: ud,
                    res: -ECANCELED,
                    flags: 0,
                });
                canceled = canceled.saturating_add(1);
            }
        }
        canceled
    }

    fn current_or_new_chain_id(&mut self) -> u64 {
        if let Some(id) = self.active_chain_id {
            id
        } else {
            let id = self.next_chain_id;
            self.next_chain_id = self.next_chain_id.wrapping_add(1).max(1);
            id
        }
    }

    fn finish_chain_step(&mut self, chain_id: u64, has_link: bool) {
        if has_link {
            self.active_chain_id = Some(chain_id);
        } else {
            self.active_chain_id = None;
            self.cancel_active_chain = false;
            if self.canceled_chain_id == Some(chain_id) {
                self.canceled_chain_id = None;
            }
        }
    }

    /// Deterministically drains pending SQEs from the SQ ring, validating opcodes,
    /// flags, and file descriptors, handling immediate ops (`Nop`, `Cancel`), and
    /// queuing async ops in-flight.
    ///
    /// Returns the number of SQEs consumed from the SQ ring.
    pub fn submit(&mut self) -> usize {
        let mut submitted = 0usize;

        while let Some(sqe) = self.peek_sqe() {
            let has_link = sqe.is_linked();
            let chain_id = self.current_or_new_chain_id();
            let chain_already_canceled =
                self.cancel_active_chain || self.canceled_chain_id == Some(chain_id);

            if chain_already_canceled {
                let _ = self.pop_sqe();
                let _ = self.push_cqe(Cqe {
                    user_data: sqe.user_data,
                    res: -ECANCELED,
                    flags: 0,
                });
                self.finish_chain_step(chain_id, has_link);
                submitted = submitted.saturating_add(1);
                continue;
            }

            // Validate flags and opcode.
            if (sqe.flags & !IOSQE_VALID_FLAGS) != 0 {
                let _ = self.pop_sqe();
                let _ = self.push_cqe(Cqe {
                    user_data: sqe.user_data,
                    res: i32::try_from(Errno::Einval.to_kernel_ret()).unwrap_or(-22),
                    flags: 0,
                });
                if has_link {
                    let _ = self.cancel_chain_in_flight(chain_id);
                    self.cancel_active_chain = true;
                }
                self.finish_chain_step(chain_id, has_link);
                submitted = submitted.saturating_add(1);
                continue;
            }

            let opcode = match Opcode::from_raw(sqe.opcode) {
                Ok(op) => op,
                Err(err) => {
                    let _ = self.pop_sqe();
                    let _ = self.push_cqe(Cqe {
                        user_data: sqe.user_data,
                        res: i32::try_from(err.to_kernel_ret()).unwrap_or(-22),
                        flags: 0,
                    });
                    if has_link {
                        let _ = self.cancel_chain_in_flight(chain_id);
                        self.cancel_active_chain = true;
                    }
                    self.finish_chain_step(chain_id, has_link);
                    submitted = submitted.saturating_add(1);
                    continue;
                }
            };

            if opcode.requires_fd() && sqe.fd < 0 {
                let _ = self.pop_sqe();
                let _ = self.push_cqe(Cqe {
                    user_data: sqe.user_data,
                    res: i32::try_from(Errno::Ebadf.to_kernel_ret()).unwrap_or(-9),
                    flags: 0,
                });
                if has_link {
                    let _ = self.cancel_chain_in_flight(chain_id);
                    self.cancel_active_chain = true;
                }
                self.finish_chain_step(chain_id, has_link);
                submitted = submitted.saturating_add(1);
                continue;
            }

            match opcode {
                Opcode::Nop => {
                    let _ = self.pop_sqe();
                    let _ = self.push_cqe(Cqe {
                        user_data: sqe.user_data,
                        res: 0,
                        flags: 0,
                    });
                    self.finish_chain_step(chain_id, has_link);
                    submitted = submitted.saturating_add(1);
                }
                Opcode::Cancel => {
                    let _ = self.pop_sqe();
                    let target_ud = sqe.addr;
                    let found_chain = self.cancel_one_in_flight(target_ud);
                    if let Some((target_chain, target_has_link)) = found_chain {
                        let _ = self.push_cqe(Cqe {
                            user_data: target_ud,
                            res: -ECANCELED,
                            flags: 0,
                        });
                        if target_has_link {
                            let _ = self.cancel_chain_in_flight(target_chain);
                            if self.active_chain_id == Some(target_chain) {
                                self.canceled_chain_id = Some(target_chain);
                            }
                        }
                        let _ = self.push_cqe(Cqe {
                            user_data: sqe.user_data,
                            res: 0,
                            flags: 0,
                        });
                    } else {
                        let _ = self.push_cqe(Cqe {
                            user_data: sqe.user_data,
                            res: i32::try_from(Errno::Enoent.to_kernel_ret()).unwrap_or(-2),
                            flags: 0,
                        });
                        if has_link {
                            let _ = self.cancel_chain_in_flight(chain_id);
                            self.cancel_active_chain = true;
                        }
                    }
                    self.finish_chain_step(chain_id, has_link);
                    submitted = submitted.saturating_add(1);
                }
                Opcode::Read
                | Opcode::Write
                | Opcode::Fsync
                | Opcode::PollAdd
                | Opcode::Timeout => {
                    if !self.has_free_in_flight_slot() {
                        break;
                    }
                    let _ = self.pop_sqe();
                    let entry = InFlight {
                        opcode,
                        flags: sqe.flags,
                        fd: sqe.fd,
                        off: sqe.off,
                        addr: sqe.addr,
                        len: sqe.len,
                        op_flags: sqe.op_flags,
                        user_data: sqe.user_data,
                        chain_id,
                        has_link,
                    };
                    if self.insert_in_flight(entry).is_ok() {
                        self.finish_chain_step(chain_id, has_link);
                        submitted = submitted.saturating_add(1);
                    }
                }
            }
        }

        submitted
    }

    fn cancel_one_in_flight(&mut self, target_user_data: u64) -> Option<(u64, bool)> {
        for slot in &mut self.in_flight {
            if let Some(entry) = slot
                && entry.user_data == target_user_data
            {
                let info = (entry.chain_id, entry.has_link);
                *slot = None;
                self.in_flight_len = self.in_flight_len.saturating_sub(1);
                return Some(info);
            }
        }
        None
    }

    /// Completes the in-flight operation matching `user_data` with result `res`.
    ///
    /// If `res < 0` and the operation belongs to a linked chain (`IOSQE_IO_LINK`),
    /// all remaining in-flight entries in the same chain are canceled with `-ECANCELED`,
    /// and any subsequent SQEs in that chain still in the SQ ring will be canceled on
    /// the next [`Self::submit`] call.
    ///
    /// Returns the total number of completion events generated (including linked
    /// cancellations), or [`Errno::Enoent`] if no matching in-flight entry exists.
    pub fn complete(&mut self, user_data: u64, res: i32) -> Result<usize, Errno> {
        let mut matched: Option<(u64, bool)> = None;
        for slot in &mut self.in_flight {
            if let Some(entry) = slot
                && entry.user_data == user_data
            {
                matched = Some((entry.chain_id, entry.has_link));
                *slot = None;
                self.in_flight_len = self.in_flight_len.saturating_sub(1);
                break;
            }
        }

        let (chain_id, has_link) = matched.ok_or(Errno::Enoent)?;
        let _ = self.push_cqe(Cqe {
            user_data,
            res,
            flags: 0,
        });
        let mut posted = 1usize;

        if res < 0 && has_link {
            let canceled = self.cancel_chain_in_flight(chain_id);
            posted = posted.saturating_add(canceled);
            if self.active_chain_id == Some(chain_id) {
                self.canceled_chain_id = Some(chain_id);
            }
        }

        Ok(posted)
    }

    /// Pops the oldest ready [`Cqe`] from the completion ring in FIFO order.
    pub fn drain_cqe(&mut self) -> Option<Cqe> {
        if self.cq_is_empty() {
            return None;
        }
        let slot_idx = Self::cq_index(self.cq_head);
        let cqe = *self.cq_entries.get(slot_idx)?;
        self.cq_head = self.cq_head.wrapping_add(1);
        Some(cqe)
    }

    /// Drains up to `out.len()` ready [`Cqe`] entries in FIFO order, returning the count drained.
    pub fn drain_cqes(&mut self, out: &mut [Cqe]) -> usize {
        let mut count = 0usize;
        for dst in out {
            if let Some(cqe) = self.drain_cqe() {
                *dst = cqe;
                count = count.saturating_add(1);
            } else {
                break;
            }
        }
        count
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the entire ring state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.sq_head);
        h.write_u32(self.sq_tail);
        let sq_count = self.sq_len();
        for offset in 0..sq_count {
            let off_u32 = u32::try_from(offset).unwrap_or(0);
            let idx = Self::sq_index(self.sq_head.wrapping_add(off_u32));
            if let Some(sqe) = self.sq_entries.get(idx) {
                h.write_bytes(&[sqe.opcode, sqe.flags]);
                h.write_u32(
                    sqe.fd
                        .to_ne_bytes()
                        .iter()
                        .fold(0u32, |acc, &b| acc.wrapping_shl(8) | u32::from(b)),
                );
                h.write_u64(sqe.off);
                h.write_u64(sqe.addr);
                h.write_u32(sqe.len);
                h.write_u32(sqe.op_flags);
                h.write_u64(sqe.user_data);
            }
        }

        h.write_u32(self.cq_head);
        h.write_u32(self.cq_tail);
        h.write_u64(self.cq_overflow);
        let cq_count = self.cq_len();
        for offset in 0..cq_count {
            let off_u32 = u32::try_from(offset).unwrap_or(0);
            let idx = Self::cq_index(self.cq_head.wrapping_add(off_u32));
            if let Some(cqe) = self.cq_entries.get(idx) {
                h.write_u64(cqe.user_data);
                h.write_bytes(&cqe.res.to_le_bytes());
                h.write_u32(cqe.flags);
            }
        }

        h.write_u64(self.next_chain_id);
        h.write_bytes(&[u8::from(self.cancel_active_chain)]);
        match self.active_chain_id {
            Some(id) => {
                h.write_bytes(&[1]);
                h.write_u64(id);
            }
            None => h.write_bytes(&[0]),
        }
        match self.canceled_chain_id {
            Some(id) => {
                h.write_bytes(&[1]);
                h.write_u64(id);
            }
            None => h.write_bytes(&[0]),
        }

        for (slot_idx, slot) in self.in_flight.iter().enumerate() {
            if let Some(entry) = slot {
                h.write_u64(u64::try_from(slot_idx).unwrap_or(0));
                h.write_bytes(&[entry.opcode.as_raw(), entry.flags, u8::from(entry.has_link)]);
                h.write_bytes(&entry.fd.to_le_bytes());
                h.write_u64(entry.off);
                h.write_u64(entry.addr);
                h.write_u32(entry.len);
                h.write_u32(entry.op_flags);
                h.write_u64(entry.user_data);
                h.write_u64(entry.chain_id);
            }
        }

        h.finish()
    }
}
