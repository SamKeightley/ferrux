//! Deterministic, fixed-capacity loopback block device (`/dev/loopN`) model for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - `LOOP_CTL_GET_FREE`, `LOOP_SET_FD`, `LOOP_CLR_FD` (`EBUSY` while active/mounted unless
//!   `LO_FLAGS_AUTOCLEAR` is set).
//! - `LOOP_SET_STATUS64` / `LOOP_GET_STATUS64` (`offset`, `sizelimit`, `LO_FLAGS_READ_ONLY`,
//!   `LO_FLAGS_AUTOCLEAR`).
//! - Bounded simulated sector I/O (`read_sectors`, `write_sectors`) enforcing offset/sizelimit
//!   slicing, read-only rejection (`EROFS`), and 512-byte sector alignment (`EINVAL`).
//! - Deterministic [`LoopTable::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Standard logical block/sector size in bytes.
pub const SECTOR_SIZE: usize = 512;
const SECTOR_SIZE_U64: u64 = 512;

/// Linux `LOOP_CTL_GET_FREE` ioctl number.
pub const LOOP_CTL_GET_FREE: u32 = 0x4C82;
/// Linux `LOOP_SET_FD` ioctl number.
pub const LOOP_SET_FD: u32 = 0x4C00;
/// Linux `LOOP_CLR_FD` ioctl number.
pub const LOOP_CLR_FD: u32 = 0x4C01;
/// Linux `LOOP_SET_STATUS64` ioctl number.
pub const LOOP_SET_STATUS64: u32 = 0x4C04;
/// Linux `LOOP_GET_STATUS64` ioctl number.
pub const LOOP_GET_STATUS64: u32 = 0x4C05;

/// Linux `LO_FLAGS_READ_ONLY` flag.
pub const LO_FLAGS_READ_ONLY: u32 = 1;
/// Linux `LO_FLAGS_AUTOCLEAR` flag.
pub const LO_FLAGS_AUTOCLEAR: u32 = 4;

const LO_FLAGS_VALID_MASK: u32 = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR;

/// Default maximum number of loopback devices (`/dev/loop0`..`/dev/loop7`).
pub const DEFAULT_MAX_LOOPS: usize = 8;

/// Identifier for the backing file/inode attached to a loopback device.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BackingId(pub u64);

/// Subset of Linux `struct loop_info64` relevant to deterministic slice/flag configuration.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct LoopInfo64 {
    /// Byte offset into the backing file (must be sector-aligned).
    pub offset: u64,
    /// Maximum exposed size in bytes (`0` means from `offset` through end of backing file).
    pub sizelimit: u64,
    /// Bitmask of `LO_FLAGS_*` flags.
    pub flags: u32,
    /// Identifier of the attached backing file (`0` when unattached).
    pub backing_inode: u64,
}

impl LoopInfo64 {
    /// Constructs a new `LoopInfo64` configuration.
    #[must_use]
    pub const fn new(offset: u64, sizelimit: u64, flags: u32) -> Self {
        Self {
            offset,
            sizelimit,
            flags,
            backing_inode: 0,
        }
    }
}

/// State of a single loopback block device slot.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct LoopDevice {
    backing: Option<BackingId>,
    backing_len: u64,
    offset: u64,
    sizelimit: u64,
    flags: u32,
    active_refs: u32,
    pending_autoclear: bool,
}

impl LoopDevice {
    const fn empty() -> Self {
        Self {
            backing: None,
            backing_len: 0,
            offset: 0,
            sizelimit: 0,
            flags: 0,
            active_refs: 0,
            pending_autoclear: false,
        }
    }

    /// Returns `true` if a backing file is currently attached.
    #[must_use]
    pub const fn is_attached(&self) -> bool {
        self.backing.is_some()
    }

    /// Returns the effective exposed byte size of the attached slice.
    #[must_use]
    pub const fn effective_size(&self) -> u64 {
        if self.backing.is_none() {
            return 0;
        }
        let avail = self.backing_len.saturating_sub(self.offset);
        if self.sizelimit == 0 || self.sizelimit > avail {
            avail
        } else {
            self.sizelimit
        }
    }

    /// Returns `true` if `LO_FLAGS_READ_ONLY` is set.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        (self.flags & LO_FLAGS_READ_ONLY) != 0
    }

    /// Returns `true` if `LO_FLAGS_AUTOCLEAR` is set.
    #[must_use]
    pub const fn is_autoclear(&self) -> bool {
        (self.flags & LO_FLAGS_AUTOCLEAR) != 0
    }

    /// Returns `true` if detachment is deferred until the last active reference closes.
    #[must_use]
    pub const fn is_pending_autoclear(&self) -> bool {
        self.pending_autoclear
    }

    /// Returns the current number of active open/mount references.
    #[must_use]
    pub const fn active_refs(&self) -> u32 {
        self.active_refs
    }
}

/// Fixed-capacity, deterministic table of loopback block devices.
#[derive(Debug)]
pub struct LoopTable<const MAX_DEVS: usize = DEFAULT_MAX_LOOPS> {
    devices: [LoopDevice; MAX_DEVS],
}

impl<const MAX_DEVS: usize> Default for LoopTable<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> LoopTable<MAX_DEVS> {
    /// Creates a table with all loopback devices unattached.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            devices: [LoopDevice::empty(); MAX_DEVS],
        }
    }

    /// Implements `LOOP_CTL_GET_FREE`: returns the lowest unattached device index.
    pub fn get_free(&self) -> Result<usize, Errno> {
        for (idx, dev) in self.devices.iter().enumerate() {
            if !dev.is_attached() {
                return Ok(idx);
            }
        }
        Err(Errno::Enospc)
    }

    /// Implements `LOOP_SET_FD`: attaches `backing` with byte length `backing_len` to `dev`.
    pub fn set_fd(
        &mut self,
        dev: usize,
        backing: BackingId,
        backing_len: u64,
    ) -> Result<(), Errno> {
        let slot = self.devices.get_mut(dev).ok_or(Errno::Enxio)?;
        if slot.is_attached() {
            return Err(Errno::Ebusy);
        }
        *slot = LoopDevice {
            backing: Some(backing),
            backing_len,
            offset: 0,
            sizelimit: 0,
            flags: 0,
            active_refs: 0,
            pending_autoclear: false,
        };
        Ok(())
    }

    /// Implements `LOOP_CLR_FD`: detaches `dev`.
    ///
    /// - If the device has active references and `LO_FLAGS_AUTOCLEAR` is not set, returns
    ///   [`Errno::Ebusy`].
    /// - If `LO_FLAGS_AUTOCLEAR` is set while active references remain, marks the device for
    ///   deferred detach when the last reference is released via [`Self::release_ref`].
    pub fn clr_fd(&mut self, dev: usize) -> Result<(), Errno> {
        let slot = self.devices.get_mut(dev).ok_or(Errno::Enxio)?;
        if !slot.is_attached() {
            return Err(Errno::Enxio);
        }
        if slot.active_refs > 0 {
            if slot.is_autoclear() {
                slot.pending_autoclear = true;
                return Ok(());
            }
            return Err(Errno::Ebusy);
        }
        *slot = LoopDevice::empty();
        Ok(())
    }

    /// Increments the active open/mount reference count on an attached device.
    pub fn acquire_ref(&mut self, dev: usize) -> Result<(), Errno> {
        let slot = self.devices.get_mut(dev).ok_or(Errno::Enxio)?;
        if !slot.is_attached() {
            return Err(Errno::Enxio);
        }
        slot.active_refs = slot.active_refs.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    /// Decrements the active open/mount reference count on `dev`.
    ///
    /// Returns `Ok(true)` if the last reference closed and `LO_FLAGS_AUTOCLEAR` detached the device.
    pub fn release_ref(&mut self, dev: usize) -> Result<bool, Errno> {
        let slot = self.devices.get_mut(dev).ok_or(Errno::Enxio)?;
        if !slot.is_attached() {
            return Err(Errno::Enxio);
        }
        if slot.active_refs == 0 {
            return Err(Errno::Einval);
        }
        slot.active_refs = slot.active_refs.saturating_sub(1);
        if slot.active_refs == 0 && slot.pending_autoclear {
            *slot = LoopDevice::empty();
            return Ok(true);
        }
        Ok(false)
    }

    /// Implements `LOOP_SET_STATUS64` with alignment, bounds, and flag validation.
    pub fn set_status64(&mut self, dev: usize, info: &LoopInfo64) -> Result<(), Errno> {
        if (info.flags & !LO_FLAGS_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let slot = self.devices.get_mut(dev).ok_or(Errno::Enxio)?;
        if !slot.is_attached() {
            return Err(Errno::Enxio);
        }
        if !is_sector_aligned(info.offset) || !is_sector_aligned(info.sizelimit) {
            return Err(Errno::Einval);
        }
        if info.offset > slot.backing_len {
            return Err(Errno::Einval);
        }
        if info.sizelimit > 0 {
            let end = info
                .offset
                .checked_add(info.sizelimit)
                .ok_or(Errno::Einval)?;
            if end > slot.backing_len {
                return Err(Errno::Einval);
            }
        }
        slot.offset = info.offset;
        slot.sizelimit = info.sizelimit;
        slot.flags = info.flags;
        Ok(())
    }

    /// Implements `LOOP_GET_STATUS64`.
    pub fn get_status64(&self, dev: usize) -> Result<LoopInfo64, Errno> {
        let slot = self.devices.get(dev).ok_or(Errno::Enxio)?;
        let backing = slot.backing.ok_or(Errno::Enxio)?;
        Ok(LoopInfo64 {
            offset: slot.offset,
            sizelimit: slot.sizelimit,
            flags: slot.flags,
            backing_inode: backing.0,
        })
    }

    /// Returns a read-only reference to device slot `dev`.
    #[must_use]
    pub fn device(&self, dev: usize) -> Option<&LoopDevice> {
        self.devices.get(dev)
    }

    /// Reads 512-byte sectors from `dev` starting at logical `sector` into `out`.
    pub fn read_sectors(
        &self,
        dev: usize,
        sector: u64,
        out: &mut [u8],
        backing: &[u8],
    ) -> Result<usize, Errno> {
        let slot = self.devices.get(dev).ok_or(Errno::Enxio)?;
        if !slot.is_attached() {
            return Err(Errno::Enxio);
        }
        let len_u64 = u64::try_from(out.len()).map_err(|_| Errno::Einval)?;
        if !is_sector_aligned(len_u64) {
            return Err(Errno::Einval);
        }
        let abs_start = checked_slice_start(slot, sector, len_u64)?;
        let start = usize::try_from(abs_start).map_err(|_| Errno::Einval)?;
        let end = start.checked_add(out.len()).ok_or(Errno::Einval)?;
        let src = backing.get(start..end).ok_or(Errno::Eio)?;
        out.copy_from_slice(src);
        Ok(out.len())
    }

    /// Writes 512-byte sectors from `data` into `backing` through `dev` starting at `sector`.
    pub fn write_sectors(
        &mut self,
        dev: usize,
        sector: u64,
        data: &[u8],
        backing: &mut [u8],
    ) -> Result<usize, Errno> {
        let slot = self.devices.get(dev).ok_or(Errno::Enxio)?;
        if !slot.is_attached() {
            return Err(Errno::Enxio);
        }
        if slot.is_read_only() {
            return Err(Errno::Erofs);
        }
        let len_u64 = u64::try_from(data.len()).map_err(|_| Errno::Einval)?;
        if !is_sector_aligned(len_u64) {
            return Err(Errno::Einval);
        }
        let abs_start = checked_slice_start(slot, sector, len_u64)?;
        let start = usize::try_from(abs_start).map_err(|_| Errno::Einval)?;
        let end = start.checked_add(data.len()).ok_or(Errno::Einval)?;
        let dst = backing.get_mut(start..end).ok_or(Errno::Eio)?;
        dst.copy_from_slice(data);
        Ok(data.len())
    }

    /// Hashes every loopback device slot deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(MAX_DEVS as u64);
        for dev in &self.devices {
            if let Some(backing) = dev.backing {
                hasher.write_u32(1);
                hasher.write_u64(backing.0);
            } else {
                hasher.write_u32(0);
            }
            hasher.write_u64(dev.backing_len);
            hasher.write_u64(dev.offset);
            hasher.write_u64(dev.sizelimit);
            hasher.write_u32(dev.flags);
            hasher.write_u32(dev.active_refs);
            hasher.write_u32(u32::from(dev.pending_autoclear));
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit deterministic hash of the current state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

const fn is_sector_aligned(val: u64) -> bool {
    matches!(val.checked_rem(SECTOR_SIZE_U64), Some(0))
}

fn checked_slice_start(slot: &LoopDevice, sector: u64, len: u64) -> Result<u64, Errno> {
    let rel_start = sector.checked_mul(SECTOR_SIZE_U64).ok_or(Errno::Einval)?;
    let rel_end = rel_start.checked_add(len).ok_or(Errno::Einval)?;
    if rel_end > slot.effective_size() {
        return Err(Errno::Einval);
    }
    slot.offset.checked_add(rel_start).ok_or(Errno::Einval)
}
