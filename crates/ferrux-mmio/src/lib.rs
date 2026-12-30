//! Deterministic, zero-allocation simulated MMIO register bank for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementation of:
//! - [`RegAccess`]: per-register access policy (`Rw`, `Ro`, `Wo`, `W1c` write-1-to-clear).
//! - [`AccessWidth`]: 8-, 16-, 32-, and 64-bit little-endian access widths.
//! - [`MmioBank`]: alignment- and bounds-checked register window enforcing `EINVAL`
//!   on unaligned/out-of-bounds offsets and `EACCES` on policy violations.
//! - Canonical [`DeterministicHasher`] state hashing via [`MmioBank::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default byte size of an [`MmioBank`] register window.
pub const DEFAULT_MMIO_SIZE: usize = 64;

/// Per-register (byte-granular) MMIO access policy.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum RegAccess {
    /// Read/write register.
    #[default]
    Rw = 0,
    /// Read-only register (writes fail with [`Errno::Eacces`]).
    Ro = 1,
    /// Write-only register (reads fail with [`Errno::Eacces`]).
    Wo = 2,
    /// Write-1-to-clear status register (reads normally; writing `1` bits clears them).
    W1c = 3,
}

/// Supported MMIO access widths in bytes.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(usize)]
pub enum AccessWidth {
    Byte = 1,
    Half = 2,
    Word = 4,
    Dword = 8,
}

impl AccessWidth {
    #[must_use]
    pub const fn bytes(self) -> usize {
        self as usize
    }
}

/// Fixed-size deterministic simulated MMIO register bank.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MmioBank<const SIZE: usize = DEFAULT_MMIO_SIZE> {
    bytes: [u8; SIZE],
    policies: [RegAccess; SIZE],
    read_count: u64,
    write_count: u64,
}

impl<const SIZE: usize> Default for MmioBank<SIZE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SIZE: usize> MmioBank<SIZE> {
    /// Creates a zero-initialized MMIO register bank with all bytes set to [`RegAccess::Rw`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0u8; SIZE],
            policies: [RegAccess::Rw; SIZE],
            read_count: 0,
            write_count: 0,
        }
    }

    #[must_use]
    pub const fn size(&self) -> usize {
        SIZE
    }

    #[must_use]
    pub const fn read_count(&self) -> u64 {
        self.read_count
    }

    #[must_use]
    pub const fn write_count(&self) -> u64 {
        self.write_count
    }

    /// Validates natural alignment and bounds for `(offset, width)`.
    const fn check_access(&self, offset: usize, width: AccessWidth) -> Result<usize, Errno> {
        let w = width.bytes();
        let rem = match offset.checked_rem(w) {
            Some(r) => r,
            None => return Err(Errno::Einval),
        };
        if rem != 0 {
            return Err(Errno::Einval);
        }
        let end = match offset.checked_add(w) {
            Some(e) => e,
            None => return Err(Errno::Einval),
        };
        if end > SIZE {
            return Err(Errno::Einval);
        }
        Ok(end)
    }

    /// Configures the [`RegAccess`] policy for an aligned register slot.
    pub fn set_policy(
        &mut self,
        offset: usize,
        width: AccessWidth,
        policy: RegAccess,
    ) -> Result<(), Errno> {
        let end = self.check_access(offset, width)?;
        let slice = self.policies.get_mut(offset..end).ok_or(Errno::Einval)?;
        slice.fill(policy);
        Ok(())
    }

    /// Directly loads backing bytes (bypassing access policy) for device/simulator setup.
    pub fn load_raw(&mut self, offset: usize, data: &[u8]) -> Result<(), Errno> {
        let end = offset.checked_add(data.len()).ok_or(Errno::Einval)?;
        if end > SIZE {
            return Err(Errno::Einval);
        }
        let dst = self.bytes.get_mut(offset..end).ok_or(Errno::Einval)?;
        dst.copy_from_slice(data);
        Ok(())
    }

    /// Directly inspects a little-endian register value (bypassing `Wo` policy).
    pub fn peek_raw(&self, offset: usize, width: AccessWidth) -> Result<u64, Errno> {
        let end = self.check_access(offset, width)?;
        let src = self.bytes.get(offset..end).ok_or(Errno::Einval)?;
        let mut arr = [0u8; 8];
        let dst = arr.get_mut(0..width.bytes()).ok_or(Errno::Einval)?;
        dst.copy_from_slice(src);
        Ok(u64::from_le_bytes(arr))
    }

    /// Performs a policy-, alignment-, and bounds-checked little-endian read.
    pub fn read(&mut self, offset: usize, width: AccessWidth) -> Result<u64, Errno> {
        let end = self.check_access(offset, width)?;
        let pol_slice = self.policies.get(offset..end).ok_or(Errno::Einval)?;
        for &p in pol_slice {
            if p == RegAccess::Wo {
                return Err(Errno::Eacces);
            }
        }
        let val = self.peek_raw(offset, width)?;
        self.read_count = self.read_count.saturating_add(1);
        Ok(val)
    }

    /// Performs a policy-, alignment-, and bounds-checked little-endian write.
    ///
    /// - Rejects unaligned or out-of-bounds accesses with [`Errno::Einval`].
    /// - Rejects writes touching any [`RegAccess::Ro`] byte with [`Errno::Eacces`].
    /// - Applies write-1-to-clear (`dst &= !val`) on [`RegAccess::W1c`] bytes.
    pub fn write(&mut self, offset: usize, width: AccessWidth, value: u64) -> Result<(), Errno> {
        let end = self.check_access(offset, width)?;
        let pol_slice = self.policies.get(offset..end).ok_or(Errno::Einval)?;
        for &p in pol_slice {
            if p == RegAccess::Ro {
                return Err(Errno::Eacces);
            }
        }

        let le = value.to_le_bytes();
        let val_bytes = le.get(0..width.bytes()).ok_or(Errno::Einval)?;
        let dst_slice = self.bytes.get_mut(offset..end).ok_or(Errno::Einval)?;

        for ((dst, &pol), &vb) in dst_slice
            .iter_mut()
            .zip(pol_slice.iter())
            .zip(val_bytes.iter())
        {
            match pol {
                RegAccess::Rw | RegAccess::Wo => *dst = vb,
                RegAccess::W1c => *dst &= !vb,
                RegAccess::Ro => return Err(Errno::Eacces),
            }
        }
        self.write_count = self.write_count.saturating_add(1);
        Ok(())
    }

    /// Reads an 8-bit register value.
    pub fn read_u8(&mut self, offset: usize) -> Result<u8, Errno> {
        self.read(offset, AccessWidth::Byte).map(|v| v as u8)
    }

    /// Reads a 16-bit little-endian register value.
    pub fn read_u16(&mut self, offset: usize) -> Result<u16, Errno> {
        self.read(offset, AccessWidth::Half).map(|v| v as u16)
    }

    /// Reads a 32-bit little-endian register value.
    pub fn read_u32(&mut self, offset: usize) -> Result<u32, Errno> {
        self.read(offset, AccessWidth::Word).map(|v| v as u32)
    }

    /// Reads a 64-bit little-endian register value.
    pub fn read_u64(&mut self, offset: usize) -> Result<u64, Errno> {
        self.read(offset, AccessWidth::Dword)
    }

    /// Writes an 8-bit register value.
    pub fn write_u8(&mut self, offset: usize, value: u8) -> Result<(), Errno> {
        self.write(offset, AccessWidth::Byte, u64::from(value))
    }

    /// Writes a 16-bit little-endian register value.
    pub fn write_u16(&mut self, offset: usize, value: u16) -> Result<(), Errno> {
        self.write(offset, AccessWidth::Half, u64::from(value))
    }

    /// Writes a 32-bit little-endian register value.
    pub fn write_u32(&mut self, offset: usize, value: u32) -> Result<(), Errno> {
        self.write(offset, AccessWidth::Word, u64::from(value))
    }

    /// Writes a 64-bit little-endian register value.
    pub fn write_u64(&mut self, offset: usize, value: u64) -> Result<(), Errno> {
        self.write(offset, AccessWidth::Dword, value)
    }

    /// Feeds the complete canonical bank state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(SIZE as u64);
        hasher.write_bytes(&self.bytes);
        for &pol in &self.policies {
            hasher.write_bytes(&[pol as u8]);
        }
        hasher.write_u64(self.read_count);
        hasher.write_u64(self.write_count);
    }

    /// Returns a deterministic 64-bit digest of the complete canonical state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
