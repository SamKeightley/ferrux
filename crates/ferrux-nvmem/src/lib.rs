// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity NVMEM / OTP cell storage model for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`NvmemCell`]: non-overlapping byte-window cell descriptor with
//!   `offset`, `len`, `read_only`, `otp`, and `otp_locked` flags.
//! - [`NvmemDevice<SIZE, MAX_CELLS>`]: fixed-capacity backing byte window
//!   with bounds- and overlap-checked `define_cell`, `read_cell`, `write_cell`
//!   (auto-locking OTP cells on first write), and `lock_otp_cell`.
//! - Deterministic `hash_state` and `verify_invariants` helpers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default backing NVMEM window size in bytes.
pub const NVMEM_DEFAULT_SIZE: usize = 256;
/// Default maximum number of defined cells per [`NvmemDevice`].
pub const NVMEM_DEFAULT_CELLS: usize = 16;

/// Handle referencing a registered cell slot inside an [`NvmemDevice`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NvmemCellId(pub usize);

/// Metadata describing a contiguous NVMEM or OTP cell window.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmemCell {
    /// Starting byte offset in the device backing window.
    pub offset: usize,
    /// Cell length in bytes (always `>= 1`).
    pub len: usize,
    /// If `true`, all writes are rejected with [`Errno::Eacces`].
    pub read_only: bool,
    /// If `true`, cell is one-time programmable (write-once, lockable).
    pub otp: bool,
    /// Permanent lock flag set on first write to an OTP cell or via `lock_otp_cell`.
    pub otp_locked: bool,
}

impl NvmemCell {
    /// Returns the exclusive ending byte offset (`offset + len`) if representable.
    #[must_use]
    pub const fn end(&self) -> Option<usize> {
        self.offset.checked_add(self.len)
    }

    /// Returns `true` if `self` and `other` overlap on any byte offset.
    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        let (Some(a_end), Some(b_end)) = (self.end(), other.end()) else {
            return true;
        };
        self.offset < b_end && other.offset < a_end
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.offset).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_u32(u32::from(self.read_only));
        hasher.write_u32(u32::from(self.otp));
        hasher.write_u32(u32::from(self.otp_locked));
    }
}

/// Deterministic, fixed-capacity NVMEM / OTP storage device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvmemDevice<
    const SIZE: usize = NVMEM_DEFAULT_SIZE,
    const MAX_CELLS: usize = NVMEM_DEFAULT_CELLS,
> {
    storage: [u8; SIZE],
    cells: [Option<NvmemCell>; MAX_CELLS],
    cell_count: usize,
}

impl<const SIZE: usize, const MAX_CELLS: usize> Default for NvmemDevice<SIZE, MAX_CELLS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SIZE: usize, const MAX_CELLS: usize> NvmemDevice<SIZE, MAX_CELLS> {
    /// Constructs a zero-initialized NVMEM device with no defined cells.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            storage: [0u8; SIZE],
            cells: [None; MAX_CELLS],
            cell_count: 0,
        }
    }

    /// Constructs an NVMEM device pre-populated with factory image bytes.
    #[must_use]
    pub const fn with_initial(storage: [u8; SIZE]) -> Self {
        Self {
            storage,
            cells: [None; MAX_CELLS],
            cell_count: 0,
        }
    }

    /// Returns the total byte capacity of the backing window.
    #[must_use]
    pub const fn storage_len(&self) -> usize {
        SIZE
    }

    /// Returns the number of currently defined cells.
    #[must_use]
    pub const fn cell_count(&self) -> usize {
        self.cell_count
    }

    /// Registers a non-overlapping cell window inside the backing storage.
    ///
    /// Returns:
    /// - [`Errno::Einval`] if `len == 0`, the window exceeds `SIZE`, or it
    ///   overlaps an existing cell.
    /// - [`Errno::Enospc`] if the cell descriptor table is full.
    pub fn define_cell(
        &mut self,
        offset: usize,
        len: usize,
        read_only: bool,
        otp: bool,
    ) -> Result<NvmemCellId, Errno> {
        if len == 0 {
            return Err(Errno::Einval);
        }
        let end = offset.checked_add(len).ok_or(Errno::Einval)?;
        if end > SIZE {
            return Err(Errno::Einval);
        }
        let candidate = NvmemCell {
            offset,
            len,
            read_only,
            otp,
            otp_locked: false,
        };
        for existing in self.cells.iter().flatten() {
            if candidate.overlaps(existing) {
                return Err(Errno::Einval);
            }
        }
        for (idx, slot) in self.cells.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(candidate);
                self.cell_count = self.cell_count.saturating_add(1);
                return Ok(NvmemCellId(idx));
            }
        }
        Err(Errno::Enospc)
    }

    /// Returns the metadata descriptor for `id`.
    pub fn get_cell(&self, id: NvmemCellId) -> Result<NvmemCell, Errno> {
        self.cells
            .get(id.0)
            .copied()
            .flatten()
            .ok_or(Errno::Einval)
    }

    /// Reads the entire contents of cell `id` into `dst`.
    ///
    /// Returns the number of bytes copied (`cell.len`), or [`Errno::Einval`]
    /// if `id` is invalid or `dst` is shorter than `cell.len`.
    pub fn read_cell(&self, id: NvmemCellId, dst: &mut [u8]) -> Result<usize, Errno> {
        let cell = self.get_cell(id)?;
        if dst.len() < cell.len {
            return Err(Errno::Einval);
        }
        let end = cell.end().ok_or(Errno::Einval)?;
        let src = self.storage.get(cell.offset..end).ok_or(Errno::Einval)?;
        for (out, &b) in dst.iter_mut().zip(src.iter()) {
            *out = b;
        }
        Ok(cell.len)
    }

    /// Writes exactly `cell.len` bytes from `src` into cell `id`.
    ///
    /// Returns:
    /// - [`Errno::Einval`] if `id` is invalid or `src.len() != cell.len`.
    /// - [`Errno::Eacces`] if the cell is marked `read_only`.
    /// - [`Errno::Eperm`] if the cell is an already-locked OTP cell.
    ///
    /// Writing an unlocked OTP cell succeeds once and permanently sets
    /// `otp_locked = true`.
    pub fn write_cell(&mut self, id: NvmemCellId, src: &[u8]) -> Result<usize, Errno> {
        let cell_slot = self.cells.get_mut(id.0).ok_or(Errno::Einval)?;
        let cell = cell_slot.as_mut().ok_or(Errno::Einval)?;
        if cell.read_only {
            return Err(Errno::Eacces);
        }
        if cell.otp && cell.otp_locked {
            return Err(Errno::Eperm);
        }
        if src.len() != cell.len {
            return Err(Errno::Einval);
        }
        let end = cell.offset.checked_add(cell.len).ok_or(Errno::Einval)?;
        let dst = self.storage.get_mut(cell.offset..end).ok_or(Errno::Einval)?;
        for (out, &b) in dst.iter_mut().zip(src.iter()) {
            *out = b;
        }
        if cell.otp {
            cell.otp_locked = true;
        }
        Ok(cell.len)
    }

    /// Permanently locks an OTP cell so subsequent writes return [`Errno::Eperm`].
    ///
    /// Returns [`Errno::Einval`] if `id` is invalid or not an OTP cell.
    pub fn lock_otp_cell(&mut self, id: NvmemCellId) -> Result<(), Errno> {
        let cell_slot = self.cells.get_mut(id.0).ok_or(Errno::Einval)?;
        let cell = cell_slot.as_mut().ok_or(Errno::Einval)?;
        if !cell.otp {
            return Err(Errno::Einval);
        }
        cell.otp_locked = true;
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest over storage contents and cell metadata.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(u64::try_from(SIZE).unwrap_or(0));
        h.write_bytes(&self.storage);
        h.write_u64(u64::try_from(self.cell_count).unwrap_or(0));
        for (idx, slot) in self.cells.iter().enumerate() {
            if let Some(cell) = slot {
                h.write_u64(u64::try_from(idx).unwrap_or(0));
                cell.hash_into(&mut h);
            }
        }
        h.finish()
    }

    /// Verifies bounds, non-overlap, and `cell_count` consistency across all cells.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        let mut count = 0usize;
        for (idx_a, slot_a) in self.cells.iter().enumerate() {
            if let Some(a) = slot_a {
                count = count.saturating_add(1);
                let Some(a_end) = a.end() else {
                    return false;
                };
                if a.len == 0 || a_end > SIZE {
                    return false;
                }
                for (idx_b, slot_b) in self.cells.iter().enumerate() {
                    if idx_b > idx_a
                        && let Some(b) = slot_b
                        && a.overlaps(b)
                    {
                        return false;
                    }
                }
            }
        }
        count == self.cell_count
    }
}
