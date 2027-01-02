// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic `virtio-blk` block device state machine and `BlockDevice` implementation.

use ferrux_traits::BlockDevice;
use ferrux_types::{DeterministicHasher, Errno};

use crate::device::{
    FeatureSet, VIRTIO_F_VERSION_1, VirtioDevice, VirtioDeviceKind, VirtioLifecycle,
};
use crate::queue::Virtqueue;

/// Standard VirtIO block sector size in bytes.
pub const BLOCK_SECTOR_SIZE: usize = 512;
const BLOCK_SECTOR_SIZE_U32: u32 = 512;

/// VirtIO block feature bit: device is read-only.
pub const VIRTIO_BLK_F_RO: u64 = 1u64 << 5;
/// VirtIO block feature bit: block size of disk is in `config.blk_size`.
pub const VIRTIO_BLK_F_BLK_SIZE: u64 = 1u64 << 6;
/// VirtIO block feature bit: cache flush command supported.
pub const VIRTIO_BLK_F_FLUSH: u64 = 1u64 << 9;
/// VirtIO block feature bit: discard command supported.
pub const VIRTIO_BLK_F_DISCARD: u64 = 1u64 << 13;

/// VirtIO block request status: success.
pub const VIRTIO_BLK_S_OK: u8 = 0;
/// VirtIO block request status: device or driver error.
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
/// VirtIO block request status: request unsupported.
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// VirtIO block request type (`struct virtio_blk_req.type`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum BlkReqType {
    In = 0,
    Out = 1,
    Flush = 4,
}

/// Deterministic `virtio-blk` state machine backed by fixed-size sector storage.
#[derive(Debug, Clone)]
pub struct VirtioBlk<const Q: usize, const SECTORS: usize> {
    lifecycle: VirtioLifecycle,
    queue: Virtqueue<Q>,
    sectors: [[u8; BLOCK_SECTOR_SIZE]; SECTORS],
    read_only: bool,
    flushed: bool,
    reads_completed: u64,
    writes_completed: u64,
    flushes_completed: u64,
}

impl<const Q: usize, const SECTORS: usize> VirtioBlk<Q, SECTORS> {
    /// Creates a new `virtio-blk` device in the `Reset` phase.
    pub fn new(read_only: bool) -> Result<Self, Errno> {
        Ok(Self {
            lifecycle: VirtioLifecycle::new(),
            queue: Virtqueue::new()?,
            sectors: [[0u8; BLOCK_SECTOR_SIZE]; SECTORS],
            read_only,
            flushed: true,
            reads_completed: 0,
            writes_completed: 0,
            flushes_completed: 0,
        })
    }

    #[must_use]
    pub const fn capacity_sectors(&self) -> u64 {
        SECTORS as u64
    }

    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[must_use]
    pub const fn is_flushed(&self) -> bool {
        self.flushed
    }

    #[must_use]
    pub const fn queue(&self) -> &Virtqueue<Q> {
        &self.queue
    }

    pub fn queue_mut(&mut self) -> &mut Virtqueue<Q> {
        &mut self.queue
    }

    #[must_use]
    pub fn offered_features(&self) -> FeatureSet {
        let mut bits = VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH;
        if self.read_only {
            bits |= VIRTIO_BLK_F_RO;
        }
        FeatureSet(bits)
    }

    /// Initializes lifecycle and negotiates features against this device's offered set.
    pub fn init(&mut self, driver_want: FeatureSet) -> Result<FeatureSet, Errno> {
        let offered = self.offered_features();
        self.lifecycle.init_full(offered, driver_want)
    }

    fn ensure_ready(&self) -> Result<(), Errno> {
        if !self.lifecycle.is_ready() {
            return Err(Errno::Eagain);
        }
        Ok(())
    }

    fn validate_range(&self, start_sector: u64, byte_len: usize) -> Result<(usize, usize), Errno> {
        if byte_len == 0 || byte_len.checked_rem(BLOCK_SECTOR_SIZE) != Some(0) {
            return Err(Errno::Einval);
        }
        let count = byte_len
            .checked_div(BLOCK_SECTOR_SIZE)
            .ok_or(Errno::Einval)?;
        let start = usize::try_from(start_sector).map_err(|_| Errno::Erange)?;
        let end = start.checked_add(count).ok_or(Errno::Eoverflow)?;
        if end > SECTORS {
            return Err(Errno::Erange);
        }
        Ok((start, count))
    }

    /// Executes a deterministic sector read into `dst`.
    pub fn read_sectors(&mut self, start_sector: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        self.ensure_ready()?;
        let (start, count) = self.validate_range(start_sector, dst.len())?;
        for i in 0..count {
            let src_sector = self
                .sectors
                .get(start.checked_add(i).ok_or(Errno::Eoverflow)?)
                .ok_or(Errno::Erange)?;
            let offset = i.checked_mul(BLOCK_SECTOR_SIZE).ok_or(Errno::Eoverflow)?;
            let end_off = offset
                .checked_add(BLOCK_SECTOR_SIZE)
                .ok_or(Errno::Eoverflow)?;
            let out_slice = dst.get_mut(offset..end_off).ok_or(Errno::Erange)?;
            out_slice.copy_from_slice(src_sector);
        }
        self.reads_completed = self.reads_completed.saturating_add(1);
        Ok(dst.len())
    }

    /// Executes a deterministic sector write from `src`.
    pub fn write_sectors(&mut self, start_sector: u64, src: &[u8]) -> Result<usize, Errno> {
        self.ensure_ready()?;
        if self.read_only
            || self
                .lifecycle
                .features()
                .negotiated()
                .contains(VIRTIO_BLK_F_RO)
        {
            return Err(Errno::Erofs);
        }
        let (start, count) = self.validate_range(start_sector, src.len())?;
        for i in 0..count {
            let offset = i.checked_mul(BLOCK_SECTOR_SIZE).ok_or(Errno::Eoverflow)?;
            let end_off = offset
                .checked_add(BLOCK_SECTOR_SIZE)
                .ok_or(Errno::Eoverflow)?;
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

    /// Flushes volatile write state if `VIRTIO_BLK_F_FLUSH` was negotiated.
    pub fn flush(&mut self) -> Result<(), Errno> {
        self.ensure_ready()?;
        if !self
            .lifecycle
            .features()
            .negotiated()
            .contains(VIRTIO_BLK_F_FLUSH)
        {
            return Err(Errno::Enosys);
        }
        self.flushed = true;
        self.flushes_completed = self.flushes_completed.saturating_add(1);
        Ok(())
    }

    /// Resets lifecycle, virtqueue, and counters while preserving persistent sector contents.
    pub fn reset(&mut self) {
        self.lifecycle.reset();
        self.queue.reset();
        self.flushed = true;
        self.reads_completed = 0;
        self.writes_completed = 0;
        self.flushes_completed = 0;
    }
}

impl<const Q: usize, const SECTORS: usize> VirtioDevice for VirtioBlk<Q, SECTORS> {
    fn kind(&self) -> VirtioDeviceKind {
        VirtioDeviceKind::Blk
    }

    fn lifecycle(&self) -> &VirtioLifecycle {
        &self.lifecycle
    }

    fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(VirtioDeviceKind::Blk.device_id());
        self.lifecycle.write_digest(&mut h);
        self.queue.write_digest(&mut h);
        h.write_bytes(&[u8::from(self.read_only), u8::from(self.flushed)]);
        h.write_u64(self.reads_completed);
        h.write_u64(self.writes_completed);
        h.write_u64(self.flushes_completed);
        for sector in &self.sectors {
            h.write_bytes(sector);
        }
        h.finish()
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        self.lifecycle.verify_invariants()?;
        self.queue.verify_invariants()?;
        if self.read_only && self.writes_completed > 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

impl<const Q: usize, const SECTORS: usize> BlockDevice for VirtioBlk<Q, SECTORS> {
    fn sector_size(&self) -> u32 {
        BLOCK_SECTOR_SIZE_U32
    }

    fn capacity_sectors(&self) -> u64 {
        Self::capacity_sectors(self)
    }

    fn read_sectors(&mut self, start_sector: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        Self::read_sectors(self, start_sector, dst)
    }

    fn write_sectors(&mut self, start_sector: u64, src: &[u8]) -> Result<usize, Errno> {
        Self::write_sectors(self, start_sector, src)
    }

    fn flush(&mut self) -> Result<(), Errno> {
        Self::flush(self)
    }
}
