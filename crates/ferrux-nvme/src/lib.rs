//! Deterministic, zero-allocation NVMe 1.4+ submission/completion queue and
//! ABI framing model.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`NvmeSqe`]: 64-byte little-endian submission queue entry encoder/decoder.
//! - [`NvmeCqe`]: 16-byte little-endian completion queue entry encoder/decoder
//!   with explicit phase tag (`P`) and status field (`SF`) helpers.
//! - [`NvmeQueuePair`]: fixed-capacity SQ/CQ ring pair with wrapping head/tail
//!   indices, phase-bit inversion on CQ wraparound, command ID tracking, and
//!   deterministic [`NvmeQueuePair::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of an NVMe Submission Queue Entry (`SQE`).
pub const NVME_SQE_LEN: usize = 64;
/// Byte length of an NVMe Completion Queue Entry (`CQE`).
pub const NVME_CQE_LEN: usize = 16;

/// NVMe NVM Command Set opcode: Flush.
pub const NVME_CMD_FLUSH: u8 = 0x00;
/// NVMe NVM Command Set opcode: Write.
pub const NVME_CMD_WRITE: u8 = 0x01;
/// NVMe NVM Command Set opcode: Read.
pub const NVME_CMD_READ: u8 = 0x02;

/// NVMe Admin opcode: Delete I/O Submission Queue.
pub const NVME_ADMIN_DELETE_SQ: u8 = 0x00;
/// NVMe Admin opcode: Create I/O Submission Queue.
pub const NVME_ADMIN_CREATE_SQ: u8 = 0x01;
/// NVMe Admin opcode: Delete I/O Completion Queue.
pub const NVME_ADMIN_DELETE_CQ: u8 = 0x04;
/// NVMe Admin opcode: Create I/O Completion Queue.
pub const NVME_ADMIN_CREATE_CQ: u8 = 0x05;
/// NVMe Admin opcode: Identify.
pub const NVME_ADMIN_IDENTIFY: u8 = 0x06;
/// NVMe Admin opcode: Set Features.
pub const NVME_ADMIN_SET_FEATURES: u8 = 0x09;
/// NVMe Admin opcode: Get Features.
pub const NVME_ADMIN_GET_FEATURES: u8 = 0x0A;

/// NVMe generic completion status: Successful Completion.
pub const NVME_SC_SUCCESS: u16 = 0x0000;

fn read_u16_le(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *slice.first().ok_or(Errno::Einval)?;
    let b1 = *slice.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *slice.first().ok_or(Errno::Einval)?;
    let b1 = *slice.get(1).ok_or(Errno::Einval)?;
    let b2 = *slice.get(2).ok_or(Errno::Einval)?;
    let b3 = *slice.get(3).ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn read_u64_le(src: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Ok(u64::from_le_bytes(bytes))
}

fn write_u16_le(dst: &mut [u8], offset: usize, val: u16) -> Result<(), Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u64_le(dst: &mut [u8], offset: usize, val: u64) -> Result<(), Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// 64-byte NVMe 1.4+ Submission Queue Entry (`SQE`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct NvmeSqe {
    pub opcode: u8,
    pub flags: u8,
    pub cid: u16,
    pub nsid: u32,
    pub rsvd2: u64,
    pub mptr: u64,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

impl NvmeSqe {
    /// Zero-initialized `NvmeSqe`.
    pub const ZERO: Self = Self {
        opcode: 0,
        flags: 0,
        cid: 0,
        nsid: 0,
        rsvd2: 0,
        mptr: 0,
        prp1: 0,
        prp2: 0,
        cdw10: 0,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };

    /// Encodes the entry into the first 64 bytes of `dst` in little-endian layout.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < NVME_SQE_LEN {
            return Err(Errno::Enospc);
        }
        if let Some(b0) = dst.get_mut(0) {
            *b0 = self.opcode;
        }
        if let Some(b1) = dst.get_mut(1) {
            *b1 = self.flags;
        }
        write_u16_le(dst, 2, self.cid)?;
        write_u32_le(dst, 4, self.nsid)?;
        write_u64_le(dst, 8, self.rsvd2)?;
        write_u64_le(dst, 16, self.mptr)?;
        write_u64_le(dst, 24, self.prp1)?;
        write_u64_le(dst, 32, self.prp2)?;
        write_u32_le(dst, 40, self.cdw10)?;
        write_u32_le(dst, 44, self.cdw11)?;
        write_u32_le(dst, 48, self.cdw12)?;
        write_u32_le(dst, 52, self.cdw13)?;
        write_u32_le(dst, 56, self.cdw14)?;
        write_u32_le(dst, 60, self.cdw15)?;
        Ok(NVME_SQE_LEN)
    }

    /// Decodes a 64-byte little-endian entry from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < NVME_SQE_LEN {
            return Err(Errno::Einval);
        }
        Ok(Self {
            opcode: *src.first().ok_or(Errno::Einval)?,
            flags: *src.get(1).ok_or(Errno::Einval)?,
            cid: read_u16_le(src, 2)?,
            nsid: read_u32_le(src, 4)?,
            rsvd2: read_u64_le(src, 8)?,
            mptr: read_u64_le(src, 16)?,
            prp1: read_u64_le(src, 24)?,
            prp2: read_u64_le(src, 32)?,
            cdw10: read_u32_le(src, 40)?,
            cdw11: read_u32_le(src, 44)?,
            cdw12: read_u32_le(src, 48)?,
            cdw13: read_u32_le(src, 52)?,
            cdw14: read_u32_le(src, 56)?,
            cdw15: read_u32_le(src, 60)?,
        })
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[self.opcode, self.flags]);
        hasher.write_bytes(&(self.cid).to_le_bytes());
        hasher.write_u32(self.nsid);
        hasher.write_u64(self.rsvd2);
        hasher.write_u64(self.mptr);
        hasher.write_u64(self.prp1);
        hasher.write_u64(self.prp2);
        hasher.write_u32(self.cdw10);
        hasher.write_u32(self.cdw11);
        hasher.write_u32(self.cdw12);
        hasher.write_u32(self.cdw13);
        hasher.write_u32(self.cdw14);
        hasher.write_u32(self.cdw15);
    }
}

/// 16-byte NVMe 1.4+ Completion Queue Entry (`CQE`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct NvmeCqe {
    pub result: u32,
    pub dw1: u32,
    pub sq_head: u16,
    pub sq_id: u16,
    pub cid: u16,
    /// Combined status word: bit 0 is Phase Tag (`P`), bits 1..=15 are Status Field (`SF`).
    pub status: u16,
}

impl NvmeCqe {
    /// Zero-initialized `NvmeCqe`.
    pub const ZERO: Self = Self {
        result: 0,
        dw1: 0,
        sq_head: 0,
        sq_id: 0,
        cid: 0,
        status: 0,
    };

    /// Packs a 15-bit status field and 1-bit phase tag into the `status` word.
    #[must_use]
    pub const fn pack_status(status_field: u16, phase: bool) -> u16 {
        (status_field << 1) | (phase as u16)
    }

    /// Returns the Phase Tag (`P`, bit 0) of `status`.
    #[must_use]
    pub const fn phase(&self) -> bool {
        (self.status & 0x0001) != 0
    }

    /// Returns the 15-bit Status Field (`SF`, bits 1..=15) of `status`.
    #[must_use]
    pub const fn status_field(&self) -> u16 {
        self.status >> 1
    }

    /// Encodes the entry into the first 16 bytes of `dst` in little-endian layout.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < NVME_CQE_LEN {
            return Err(Errno::Enospc);
        }
        write_u32_le(dst, 0, self.result)?;
        write_u32_le(dst, 4, self.dw1)?;
        write_u16_le(dst, 8, self.sq_head)?;
        write_u16_le(dst, 10, self.sq_id)?;
        write_u16_le(dst, 12, self.cid)?;
        write_u16_le(dst, 14, self.status)?;
        Ok(NVME_CQE_LEN)
    }

    /// Decodes a 16-byte little-endian entry from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < NVME_CQE_LEN {
            return Err(Errno::Einval);
        }
        Ok(Self {
            result: read_u32_le(src, 0)?,
            dw1: read_u32_le(src, 4)?,
            sq_head: read_u16_le(src, 8)?,
            sq_id: read_u16_le(src, 10)?,
            cid: read_u16_le(src, 12)?,
            status: read_u16_le(src, 14)?,
        })
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.result);
        hasher.write_u32(self.dw1);
        hasher.write_bytes(&(self.sq_head).to_le_bytes());
        hasher.write_bytes(&(self.sq_id).to_le_bytes());
        hasher.write_bytes(&(self.cid).to_le_bytes());
        hasher.write_bytes(&(self.status).to_le_bytes());
    }
}

/// Fixed-capacity NVMe Submission / Completion Queue pair with explicit
/// phase-bit inversion on CQ wraparound and command ID tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvmeQueuePair<const DEPTH: usize> {
    qid: u16,
    sq: [NvmeSqe; DEPTH],
    cq: [NvmeCqe; DEPTH],
    sq_head: usize,
    sq_tail: usize,
    sq_count: usize,
    cq_head: usize,
    cq_tail: usize,
    cq_count: usize,
    cq_phase: bool,
    host_phase: bool,
    next_cid: u16,
    in_flight: [Option<u16>; DEPTH],
}

impl<const DEPTH: usize> NvmeQueuePair<DEPTH> {
    /// Creates an empty queue pair with initial CQ phase tag `true`.
    #[must_use]
    pub const fn new(qid: u16) -> Self {
        Self {
            qid,
            sq: [NvmeSqe::ZERO; DEPTH],
            cq: [NvmeCqe::ZERO; DEPTH],
            sq_head: 0,
            sq_tail: 0,
            sq_count: 0,
            cq_head: 0,
            cq_tail: 0,
            cq_count: 0,
            cq_phase: true,
            host_phase: true,
            next_cid: 1,
            in_flight: [None; DEPTH],
        }
    }

    #[must_use]
    pub const fn qid(&self) -> u16 {
        self.qid
    }

    #[must_use]
    pub const fn sq_len(&self) -> usize {
        self.sq_count
    }

    #[must_use]
    pub const fn cq_len(&self) -> usize {
        self.cq_count
    }

    #[must_use]
    pub const fn sq_head(&self) -> usize {
        self.sq_head
    }

    #[must_use]
    pub const fn sq_tail(&self) -> usize {
        self.sq_tail
    }

    #[must_use]
    pub const fn cq_head(&self) -> usize {
        self.cq_head
    }

    #[must_use]
    pub const fn cq_tail(&self) -> usize {
        self.cq_tail
    }

    #[must_use]
    pub const fn cq_phase(&self) -> bool {
        self.cq_phase
    }

    #[must_use]
    pub const fn host_phase(&self) -> bool {
        self.host_phase
    }

    /// Number of commands submitted that have not yet posted a completion.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.iter().filter(|c| c.is_some()).count()
    }

    /// Enqueues a submission queue entry, returning [`Errno::Eagain`] when full
    /// or [`Errno::Ebusy`] if the command ID is already in flight.
    ///
    /// If `sqe.cid == 0`, an auto-incrementing non-zero command ID is assigned.
    pub fn submit(&mut self, mut sqe: NvmeSqe) -> Result<u16, Errno> {
        if DEPTH == 0 || self.sq_count >= DEPTH {
            return Err(Errno::Eagain);
        }
        let cid = if sqe.cid == 0 {
            let assigned = self.next_cid;
            let mut next = self.next_cid.wrapping_add(1);
            if next == 0 {
                next = 1;
            }
            self.next_cid = next;
            assigned
        } else {
            sqe.cid
        };
        if self.in_flight.contains(&Some(cid)) {
            return Err(Errno::Ebusy);
        }
        let free_slot = self
            .in_flight
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(Errno::Eagain)?;
        sqe.cid = cid;
        let sq_slot = self.sq.get_mut(self.sq_tail).ok_or(Errno::Einval)?;
        *sq_slot = sqe;
        *free_slot = Some(cid);
        let next_raw = self.sq_tail.checked_add(1).ok_or(Errno::Eoverflow)?;
        self.sq_tail = next_raw.checked_rem(DEPTH).ok_or(Errno::Einval)?;
        self.sq_count = self.sq_count.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(cid)
    }

    /// Controller-side fetch of the next queued [`NvmeSqe`].
    pub fn pop_sqe(&mut self) -> Result<NvmeSqe, Errno> {
        if DEPTH == 0 || self.sq_count == 0 {
            return Err(Errno::Eagain);
        }
        let sqe = *self.sq.get(self.sq_head).ok_or(Errno::Einval)?;
        let next_raw = self.sq_head.checked_add(1).ok_or(Errno::Eoverflow)?;
        self.sq_head = next_raw.checked_rem(DEPTH).ok_or(Errno::Einval)?;
        self.sq_count = self.sq_count.checked_sub(1).ok_or(Errno::Einval)?;
        Ok(sqe)
    }

    /// Controller-side completion for an in-flight command ID.
    ///
    /// Returns [`Errno::Eagain`] if the CQ is full, or [`Errno::Einval`] if
    /// `cid` is not currently tracked as in flight.
    pub fn complete(
        &mut self,
        cid: u16,
        result: u32,
        status_field: u16,
    ) -> Result<NvmeCqe, Errno> {
        if DEPTH == 0 || self.cq_count >= DEPTH {
            return Err(Errno::Eagain);
        }
        let tracked = self
            .in_flight
            .iter_mut()
            .find(|entry| **entry == Some(cid))
            .ok_or(Errno::Einval)?;
        let sq_head_u16 = u16::try_from(self.sq_head).map_err(|_| Errno::Eoverflow)?;
        let cqe = NvmeCqe {
            result,
            dw1: 0,
            sq_head: sq_head_u16,
            sq_id: self.qid,
            cid,
            status: NvmeCqe::pack_status(status_field, self.cq_phase),
        };
        let cq_slot = self.cq.get_mut(self.cq_tail).ok_or(Errno::Einval)?;
        *cq_slot = cqe;
        *tracked = None;
        let next_raw = self.cq_tail.checked_add(1).ok_or(Errno::Eoverflow)?;
        if next_raw == DEPTH {
            self.cq_tail = 0;
            self.cq_phase = !self.cq_phase;
        } else {
            self.cq_tail = next_raw;
        }
        self.cq_count = self.cq_count.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(cqe)
    }

    /// Host-side poll for the next completion entry matching `host_phase`.
    pub fn poll_cqe(&mut self) -> Result<NvmeCqe, Errno> {
        if DEPTH == 0 || self.cq_count == 0 {
            return Err(Errno::Eagain);
        }
        let cqe = *self.cq.get(self.cq_head).ok_or(Errno::Einval)?;
        if cqe.phase() != self.host_phase {
            return Err(Errno::Eagain);
        }
        let next_raw = self.cq_head.checked_add(1).ok_or(Errno::Eoverflow)?;
        if next_raw == DEPTH {
            self.cq_head = 0;
            self.host_phase = !self.host_phase;
        } else {
            self.cq_head = next_raw;
        }
        self.cq_count = self.cq_count.checked_sub(1).ok_or(Errno::Einval)?;
        Ok(cqe)
    }

    /// Computes a deterministic FNV-1a digest of the queue pair state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&(self.qid).to_le_bytes());
        hasher.write_u64(self.sq_head as u64);
        hasher.write_u64(self.sq_tail as u64);
        hasher.write_u64(self.sq_count as u64);
        hasher.write_u64(self.cq_head as u64);
        hasher.write_u64(self.cq_tail as u64);
        hasher.write_u64(self.cq_count as u64);
        hasher.write_bytes(&[u8::from(self.cq_phase), u8::from(self.host_phase)]);
        hasher.write_bytes(&(self.next_cid).to_le_bytes());
        for entry in &self.in_flight {
            match entry {
                Some(cid) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_bytes(&(*cid).to_le_bytes());
                }
                None => hasher.write_bytes(&[0]),
            }
        }
        for sqe in &self.sq {
            sqe.hash_into(&mut hasher);
        }
        for cqe in &self.cq {
            cqe.hash_into(&mut hasher);
        }
        hasher.finish()
    }
}
