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

/// Standard logical block size in bytes for NVMe block namespaces.
pub const NVME_SECTOR_SIZE: usize = 512;

/// Required byte alignment for NVMe Physical Region Page (`PRP1`) base addresses.
pub const NVME_PRP_ALIGN: u64 = 4096;

/// Returns `true` when `addr` is 4 KiB-aligned for NVMe PRP1 DMA addressing.
#[must_use]
pub const fn is_prp_aligned(addr: u64) -> bool {
    (addr & (NVME_PRP_ALIGN - 1)) == 0
}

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

    /// Builds an NVM Read command SQE (`cdw10`/`cdw11` = starting LBA, `cdw12` = `nlb - 1`).
    ///
    /// Returns [`Errno::Einval`] if `nlb == 0` or `prp1` is not 4 KiB-aligned.
    pub const fn read_cmd(nsid: u32, slba: u64, nlb: u16, prp1: u64) -> Result<Self, Errno> {
        Self::io_rw_cmd(NVME_CMD_READ, nsid, slba, nlb, prp1)
    }

    /// Builds an NVM Write command SQE (`cdw10`/`cdw11` = starting LBA, `cdw12` = `nlb - 1`).
    ///
    /// Returns [`Errno::Einval`] if `nlb == 0` or `prp1` is not 4 KiB-aligned.
    pub const fn write_cmd(nsid: u32, slba: u64, nlb: u16, prp1: u64) -> Result<Self, Errno> {
        Self::io_rw_cmd(NVME_CMD_WRITE, nsid, slba, nlb, prp1)
    }

    /// Builds an NVM Flush command SQE targeting `nsid`.
    #[must_use]
    pub const fn flush_cmd(nsid: u32) -> Self {
        let mut sqe = Self::ZERO;
        sqe.opcode = NVME_CMD_FLUSH;
        sqe.nsid = nsid;
        sqe
    }

    const fn io_rw_cmd(
        opcode: u8,
        nsid: u32,
        slba: u64,
        nlb: u16,
        prp1: u64,
    ) -> Result<Self, Errno> {
        if nlb == 0 || !is_prp_aligned(prp1) {
            return Err(Errno::Einval);
        }
        let mut sqe = Self::ZERO;
        sqe.opcode = opcode;
        sqe.nsid = nsid;
        sqe.prp1 = prp1;
        sqe.cdw10 = slba as u32;
        sqe.cdw11 = (slba >> 32) as u32;
        sqe.cdw12 = nlb.saturating_sub(1) as u32;
        Ok(sqe)
    }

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

/// Safe, `no_std` block device contract aligned with `ferrux-drivers-virtio::BlockDevice`.
///
/// Mirrors the canonical sector-addressed storage operations across VirtIO (`virtio_blk.c`)
/// and NVMe (`nvme/host/core.c`). Once a dedicated `ferrux-block` crate lands for `block/blk-mq.c`,
/// both drivers can share a single hoisted trait without changing implementor signatures.
pub trait BlockDevice {
    /// Logical block/sector size in bytes.
    fn sector_size(&self) -> usize;
    /// Total addressable capacity in logical sectors.
    fn capacity_sectors(&self) -> u64;
    /// Returns `true` if the device rejects write requests.
    fn is_read_only(&self) -> bool;
    /// Reads whole logical sectors starting at `lba` into `dst`.
    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<usize, Errno>;
    /// Writes whole logical sectors starting at `lba` from `src`.
    fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<usize, Errno>;
    /// Flushes volatile write caches to backing storage.
    fn flush(&mut self) -> Result<(), Errno>;
}

/// Deterministic, zero-allocation NVMe block namespace driven by an [`NvmeQueuePair`].
///
/// Every read, write, and flush operation submits a real [`NvmeSqe`], fetches it,
/// completes it into the CQ with phase tracking, and polls the [`NvmeCqe`].
#[derive(Debug, Clone)]
pub struct NvmeNamespace<const DEPTH: usize, const SECTORS: usize> {
    nsid: u32,
    qp: NvmeQueuePair<DEPTH>,
    sectors: [[u8; NVME_SECTOR_SIZE]; SECTORS],
    read_only: bool,
    flushed: bool,
    reads_completed: u64,
    writes_completed: u64,
    flushes_completed: u64,
}

impl<const DEPTH: usize, const SECTORS: usize> NvmeNamespace<DEPTH, SECTORS> {
    /// Creates a zeroed NVMe namespace bound to queue ID `qid` and namespace ID `nsid`.
    #[must_use]
    pub const fn new(nsid: u32, qid: u16, read_only: bool) -> Self {
        Self {
            nsid,
            qp: NvmeQueuePair::new(qid),
            sectors: [[0u8; NVME_SECTOR_SIZE]; SECTORS],
            read_only,
            flushed: true,
            reads_completed: 0,
            writes_completed: 0,
            flushes_completed: 0,
        }
    }

    #[must_use]
    pub const fn nsid(&self) -> u32 {
        self.nsid
    }

    #[must_use]
    pub const fn is_flushed(&self) -> bool {
        self.flushed
    }

    #[must_use]
    pub const fn queue_pair(&self) -> &NvmeQueuePair<DEPTH> {
        &self.qp
    }

    fn validate_range(&self, lba: u64, byte_len: usize) -> Result<(usize, usize), Errno> {
        if byte_len == 0 || byte_len.checked_rem(NVME_SECTOR_SIZE) != Some(0) {
            return Err(Errno::Einval);
        }
        let count = byte_len.checked_div(NVME_SECTOR_SIZE).ok_or(Errno::Einval)?;
        let start = usize::try_from(lba).map_err(|_| Errno::Erange)?;
        let end = start.checked_add(count).ok_or(Errno::Eoverflow)?;
        if end > SECTORS {
            return Err(Errno::Erange);
        }
        Ok((start, count))
    }

    fn execute_cmd(&mut self, sqe: NvmeSqe) -> Result<NvmeCqe, Errno> {
        let cid = self.qp.submit(sqe)?;
        let _fetched = self.qp.pop_sqe()?;
        let _ = self.qp.complete(cid, 0, NVME_SC_SUCCESS)?;
        let cqe = self.qp.poll_cqe()?;
        if cqe.status_field() != NVME_SC_SUCCESS {
            return Err(Errno::Eio);
        }
        Ok(cqe)
    }

    /// Computes a deterministic FNV-1a digest across queue state, counters, and sector data.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.nsid);
        h.write_u64(self.qp.hash_state());
        h.write_bytes(&[u8::from(self.read_only), u8::from(self.flushed)]);
        h.write_u64(self.reads_completed);
        h.write_u64(self.writes_completed);
        h.write_u64(self.flushes_completed);
        for sector in &self.sectors {
            h.write_bytes(sector);
        }
        h.finish()
    }
}

impl<const DEPTH: usize, const SECTORS: usize> BlockDevice for NvmeNamespace<DEPTH, SECTORS> {
    fn sector_size(&self) -> usize {
        NVME_SECTOR_SIZE
    }

    fn capacity_sectors(&self) -> u64 {
        SECTORS as u64
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        let (start, count) = self.validate_range(lba, dst.len())?;
        let nlb = u16::try_from(count).map_err(|_| Errno::Einval)?;
        let sqe = NvmeSqe::read_cmd(self.nsid, lba, nlb, 0)?;
        let _ = self.execute_cmd(sqe)?;
        for i in 0..count {
            let src_sector = self
                .sectors
                .get(start.checked_add(i).ok_or(Errno::Eoverflow)?)
                .ok_or(Errno::Erange)?;
            let offset = i.checked_mul(NVME_SECTOR_SIZE).ok_or(Errno::Eoverflow)?;
            let end_off = offset.checked_add(NVME_SECTOR_SIZE).ok_or(Errno::Eoverflow)?;
            let out_slice = dst.get_mut(offset..end_off).ok_or(Errno::Erange)?;
            out_slice.copy_from_slice(src_sector);
        }
        self.reads_completed = self.reads_completed.saturating_add(1);
        Ok(dst.len())
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<usize, Errno> {
        if self.read_only {
            return Err(Errno::Erofs);
        }
        let (start, count) = self.validate_range(lba, src.len())?;
        let nlb = u16::try_from(count).map_err(|_| Errno::Einval)?;
        let sqe = NvmeSqe::write_cmd(self.nsid, lba, nlb, 0)?;
        let _ = self.execute_cmd(sqe)?;
        for i in 0..count {
            let offset = i.checked_mul(NVME_SECTOR_SIZE).ok_or(Errno::Eoverflow)?;
            let end_off = offset.checked_add(NVME_SECTOR_SIZE).ok_or(Errno::Eoverflow)?;
            let in_slice = src.get(offset..end_off).ok_or(Errno::Erange)?;
            let dst_sector = self
                .sectors
                .get_mut(start.checked_add(i).ok_or(Errno::Eoverflow)?)
                .ok_or(Errno::Erange)?;
            dst_sector.copy_from_slice(in_slice);
        }
        self.flushed = false;
        self.writes_completed = self.writes_completed.saturating_add(1);
        Ok(src.len())
    }

    fn flush(&mut self) -> Result<(), Errno> {
        let sqe = NvmeSqe::flush_cmd(self.nsid);
        let _ = self.execute_cmd(sqe)?;
        self.flushed = true;
        self.flushes_completed = self.flushes_completed.saturating_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_via_trait<D: BlockDevice>(dev: &mut D, lba: u64, data: &[u8]) -> Result<(), Errno> {
        assert_eq!(dev.sector_size(), NVME_SECTOR_SIZE);
        assert_eq!(dev.write_sectors(lba, data)?, data.len());
        dev.flush()?;
        let mut out = [0u8; NVME_SECTOR_SIZE];
        assert_eq!(dev.read_sectors(lba, &mut out)?, NVME_SECTOR_SIZE);
        assert_eq!(out.as_slice(), data);
        Ok(())
    }

    #[test]
    fn sqe_builders_validate_nlb_and_prp_alignment() -> Result<(), Errno> {
        assert_eq!(NvmeSqe::read_cmd(1, 0, 0, 0x1000), Err(Errno::Einval));
        assert_eq!(NvmeSqe::write_cmd(1, 0, 1, 0x1001), Err(Errno::Einval));
        assert!(is_prp_aligned(0x2000));
        assert!(!is_prp_aligned(0x2004));

        let sqe = NvmeSqe::read_cmd(7, 0x0001_0002_0003_0004, 8, 0x4000)?;
        assert_eq!(sqe.opcode, NVME_CMD_READ);
        assert_eq!(sqe.nsid, 7);
        assert_eq!(sqe.prp1, 0x4000);
        assert_eq!(sqe.cdw10, 0x0003_0004);
        assert_eq!(sqe.cdw11, 0x0001_0002);
        assert_eq!(sqe.cdw12, 7);

        let flush = NvmeSqe::flush_cmd(7);
        assert_eq!(flush.opcode, NVME_CMD_FLUSH);
        assert_eq!(flush.nsid, 7);
        Ok(())
    }

    #[test]
    fn namespace_block_device_roundtrip_and_guards() -> Result<(), Errno> {
        let mut ns = NvmeNamespace::<4, 4>::new(1, 1, false);
        assert_eq!(ns.capacity_sectors(), 4);
        assert!(!ns.is_read_only());
        assert!(ns.is_flushed());

        let payload = [0x9du8; NVME_SECTOR_SIZE];
        roundtrip_via_trait(&mut ns, 1, &payload)?;
        assert!(ns.is_flushed());
        assert_eq!(ns.queue_pair().in_flight_count(), 0);

        assert_eq!(ns.read_sectors(4, &mut [0u8; NVME_SECTOR_SIZE]), Err(Errno::Erange));
        assert_eq!(ns.read_sectors(0, &mut [0u8; 128]), Err(Errno::Einval));

        let mut ro = NvmeNamespace::<2, 2>::new(2, 2, true);
        assert!(ro.is_read_only());
        assert_eq!(ro.write_sectors(0, &payload), Err(Errno::Erofs));
        Ok(())
    }

    #[test]
    fn namespace_hash_state_is_deterministic() -> Result<(), Errno> {
        let run = |byte: u8| -> Result<u64, Errno> {
            let mut ns = NvmeNamespace::<2, 2>::new(1, 1, false);
            let data = [byte; NVME_SECTOR_SIZE];
            let _ = ns.write_sectors(0, &data)?;
            ns.flush()?;
            Ok(ns.hash_state())
        };
        assert_eq!(run(0x11)?, run(0x11)?);
        assert_ne!(run(0x11)?, run(0x22)?);
        Ok(())
    }
}
