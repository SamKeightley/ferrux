//! Deterministic, fixed-capacity Linux `regmap` register-map cache and bitfield helper.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - Fixed-size register bank [`Regmap`] supporting `read`, `write`, `update_bits`, `bulk_read`,
//!   and `bulk_write` with strict stride and bounds validation (`Errno::Einval`).
//! - Per-register [`RegFlags`] (`VOLATILE`, `READ_ONLY`, `WRITE_ONLY`) enforcing access rules
//!   (`Errno::Eacces` on illegal reads/writes) and writeback dirty-bit tracking with
//!   [`Regmap::sync_dirty`].
//! - Deterministic [`Regmap::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Per-register access and caching flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct RegFlags(u8);

impl RegFlags {
    /// Normal read/write cacheable register.
    pub const NONE: Self = Self(0);
    /// Volatile register: reads bypass cache and return backing value; writes write through.
    pub const VOLATILE: Self = Self(1 << 0);
    /// Read-only register: writes return [`Errno::Eacces`].
    pub const READ_ONLY: Self = Self(1 << 1);
    /// Write-only register: reads return [`Errno::Eacces`].
    pub const WRITE_ONLY: Self = Self(1 << 2);

    /// Constructs flags from a raw bitmask.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw bitmask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Combines two flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if the register is marked volatile.
    #[must_use]
    pub const fn is_volatile(self) -> bool {
        (self.0 & Self::VOLATILE.0) != 0
    }

    /// Returns `true` if the register is marked read-only.
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        (self.0 & Self::READ_ONLY.0) != 0
    }

    /// Returns `true` if the register is marked write-only.
    #[must_use]
    pub const fn is_write_only(self) -> bool {
        (self.0 & Self::WRITE_ONLY.0) != 0
    }
}

/// Internal register slot storing cached value, backing store value, flags, and dirty bit.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
struct RegEntry {
    value: u32,
    backed: u32,
    flags: RegFlags,
    dirty: bool,
}

impl RegEntry {
    const fn new() -> Self {
        Self {
            value: 0,
            backed: 0,
            flags: RegFlags::NONE,
            dirty: false,
        }
    }
}

/// Fixed-capacity deterministic register map with writeback caching and dirty-bit tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Regmap<const N: usize> {
    stride: u32,
    entries: [RegEntry; N],
}

impl<const N: usize> Default for Regmap<N> {
    fn default() -> Self {
        Self::with_default_stride()
    }
}

impl<const N: usize> Regmap<N> {
    /// Creates a new register map with a byte stride of `4`.
    #[must_use]
    pub const fn with_default_stride() -> Self {
        Self {
            stride: 4,
            entries: [RegEntry::new(); N],
        }
    }

    /// Creates a new register map with the specified positive byte `stride`.
    ///
    /// Returns [`Errno::Einval`] if `stride == 0`.
    pub const fn new(stride: u32) -> Result<Self, Errno> {
        if stride == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            stride,
            entries: [RegEntry::new(); N],
        })
    }

    /// Returns the number of registers in the map.
    #[must_use]
    pub const fn len(&self) -> usize {
        N
    }

    /// Returns `true` if the map has zero registers.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    /// Returns the byte stride between adjacent registers.
    #[must_use]
    pub const fn stride(&self) -> u32 {
        self.stride
    }

    fn reg_to_index(&self, reg: u32) -> Result<usize, Errno> {
        let rem = reg.checked_rem(self.stride).ok_or(Errno::Einval)?;
        if rem != 0 {
            return Err(Errno::Einval);
        }
        let idx_u32 = reg.checked_div(self.stride).ok_or(Errno::Einval)?;
        let idx = usize::try_from(idx_u32).map_err(|_| Errno::Einval)?;
        if idx >= N {
            return Err(Errno::Einval);
        }
        Ok(idx)
    }

    /// Configures access/caching flags for register offset `reg`.
    pub fn configure(&mut self, reg: u32, flags: RegFlags) -> Result<(), Errno> {
        let idx = self.reg_to_index(reg)?;
        let entry = self.entries.get_mut(idx).ok_or(Errno::Einval)?;
        entry.flags = flags;
        if flags.is_volatile() {
            entry.dirty = false;
        }
        Ok(())
    }

    /// Directly seeds the backing hardware register and cache value without altering dirty state.
    pub fn seed_hardware(&mut self, reg: u32, val: u32) -> Result<(), Errno> {
        let idx = self.reg_to_index(reg)?;
        let entry = self.entries.get_mut(idx).ok_or(Errno::Einval)?;
        entry.backed = val;
        entry.value = val;
        entry.dirty = false;
        Ok(())
    }

    /// Updates only the backing store value (simulating external hardware mutation).
    pub fn set_hardware_value(&mut self, reg: u32, val: u32) -> Result<(), Errno> {
        let idx = self.reg_to_index(reg)?;
        let entry = self.entries.get_mut(idx).ok_or(Errno::Einval)?;
        entry.backed = val;
        Ok(())
    }

    /// Returns the raw backing store value for register offset `reg`.
    pub fn backed_value(&self, reg: u32) -> Result<u32, Errno> {
        let idx = self.reg_to_index(reg)?;
        let entry = self.entries.get(idx).ok_or(Errno::Einval)?;
        Ok(entry.backed)
    }

    /// Reads register offset `reg`.
    ///
    /// Returns [`Errno::Einval`] on unaligned/out-of-bounds offset, or [`Errno::Eacces`] if the
    /// register is marked [`RegFlags::WRITE_ONLY`].
    pub fn read(&self, reg: u32) -> Result<u32, Errno> {
        let idx = self.reg_to_index(reg)?;
        let entry = self.entries.get(idx).ok_or(Errno::Einval)?;
        if entry.flags.is_write_only() {
            return Err(Errno::Eacces);
        }
        if entry.flags.is_volatile() {
            Ok(entry.backed)
        } else {
            Ok(entry.value)
        }
    }

    /// Writes `val` to register offset `reg`.
    ///
    /// Non-volatile registers update the cache and set the dirty bit; volatile registers write
    /// directly through to the backing store without setting dirty.
    ///
    /// Returns [`Errno::Einval`] on unaligned/out-of-bounds offset, or [`Errno::Eacces`] if the
    /// register is marked [`RegFlags::READ_ONLY`].
    pub fn write(&mut self, reg: u32, val: u32) -> Result<(), Errno> {
        let idx = self.reg_to_index(reg)?;
        let entry = self.entries.get_mut(idx).ok_or(Errno::Einval)?;
        if entry.flags.is_read_only() {
            return Err(Errno::Eacces);
        }
        entry.value = val;
        if entry.flags.is_volatile() {
            entry.backed = val;
            entry.dirty = false;
        } else {
            entry.dirty = true;
        }
        Ok(())
    }

    /// Atomically updates the bits selected by `mask` in register offset `reg` to `val & mask`.
    ///
    /// Returns the resulting register value. Rejects unaligned/out-of-bounds offsets with
    /// [`Errno::Einval`], and rejects [`RegFlags::READ_ONLY`] or [`RegFlags::WRITE_ONLY`]
    /// registers with [`Errno::Eacces`].
    pub fn update_bits(&mut self, reg: u32, mask: u32, val: u32) -> Result<u32, Errno> {
        let idx = self.reg_to_index(reg)?;
        let entry = self.entries.get_mut(idx).ok_or(Errno::Einval)?;
        if entry.flags.is_read_only() || entry.flags.is_write_only() {
            return Err(Errno::Eacces);
        }
        let current = if entry.flags.is_volatile() {
            entry.backed
        } else {
            entry.value
        };
        let next = (current & !mask) | (val & mask);
        entry.value = next;
        if entry.flags.is_volatile() {
            entry.backed = next;
            entry.dirty = false;
        } else {
            entry.dirty = true;
        }
        Ok(next)
    }

    /// Reads a contiguous range of registers starting at `start_reg` into `out`.
    ///
    /// Validates stride alignment, bounds, and read permissions across the entire range before
    /// modifying `out`.
    pub fn bulk_read(&self, start_reg: u32, out: &mut [u32]) -> Result<(), Errno> {
        let start = self.reg_to_index(start_reg)?;
        let end = start.checked_add(out.len()).ok_or(Errno::Einval)?;
        let slice = self.entries.get(start..end).ok_or(Errno::Einval)?;
        for entry in slice {
            if entry.flags.is_write_only() {
                return Err(Errno::Eacces);
            }
        }
        for (entry, dst) in slice.iter().zip(out.iter_mut()) {
            *dst = if entry.flags.is_volatile() {
                entry.backed
            } else {
                entry.value
            };
        }
        Ok(())
    }

    /// Writes a contiguous range of registers starting at `start_reg` from `vals`.
    ///
    /// Validates stride alignment, bounds, and write permissions across the entire range before
    /// mutating any register state.
    pub fn bulk_write(&mut self, start_reg: u32, vals: &[u32]) -> Result<(), Errno> {
        let start = self.reg_to_index(start_reg)?;
        let end = start.checked_add(vals.len()).ok_or(Errno::Einval)?;
        let slice = self.entries.get_mut(start..end).ok_or(Errno::Einval)?;
        for entry in slice.iter() {
            if entry.flags.is_read_only() {
                return Err(Errno::Eacces);
            }
        }
        for (entry, &val) in slice.iter_mut().zip(vals.iter()) {
            entry.value = val;
            if entry.flags.is_volatile() {
                entry.backed = val;
                entry.dirty = false;
            } else {
                entry.dirty = true;
            }
        }
        Ok(())
    }

    /// Returns `true` if register offset `reg` currently has an unflushed cached write.
    pub fn is_dirty(&self, reg: u32) -> Result<bool, Errno> {
        let idx = self.reg_to_index(reg)?;
        let entry = self.entries.get(idx).ok_or(Errno::Einval)?;
        Ok(entry.dirty)
    }

    /// Returns the total number of dirty registers waiting to be synced.
    #[must_use]
    pub fn dirty_count(&self) -> usize {
        self.entries.iter().filter(|e| e.dirty).count()
    }

    /// Flushes all dirty cached registers to their backing store and returns the flushed count.
    pub fn sync_dirty(&mut self) -> usize {
        let mut flushed = 0usize;
        for entry in &mut self.entries {
            if entry.dirty {
                entry.backed = entry.value;
                entry.dirty = false;
                flushed = flushed.saturating_add(1);
            }
        }
        flushed
    }

    /// Hashes the register map configuration, values, backing store, and dirty bits.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.stride);
        hasher.write_u64(N as u64);
        for entry in &self.entries {
            hasher.write_u32(entry.value);
            hasher.write_u32(entry.backed);
            hasher.write_u32(u32::from(entry.flags.bits()));
            hasher.write_u32(u32::from(entry.dirty));
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of the register map state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
