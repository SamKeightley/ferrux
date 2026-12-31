//! Deterministic, zero-allocation Linux UIO (Userspace I/O) device map and IRQ event counter model.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`UioMemType`] (`None`, `Phys`, `Logical`, `Virtual`) and [`UioMap`] enforcing non-zero
//!   `size`, page-aligned `offset`, and overflow-free `addr + size` (`Errno::Einval`).
//! - [`UioDevice`] tracking up to [`MAX_UIO_MAPS`] (5) memory maps, `irq_enabled`, monotonic
//!   `event_count`, and `last_read_count` with IRQ coalescing and `Errno::Eagain` semantics.
//! - Deterministic [`UioDevice::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum number of memory maps per UIO device (matching Linux `MAX_UIO_MAPS`).
pub const MAX_UIO_MAPS: usize = 5;
/// Standard page alignment required for UIO map offsets.
pub const UIO_PAGE_SIZE: u64 = 4096;

/// Memory backing classification for a UIO map region.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum UioMemType {
    #[default]
    None = 0,
    Phys = 1,
    Logical = 2,
    Virtual = 3,
}

/// Validated UIO memory map descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct UioMap {
    pub addr: u64,
    pub size: u64,
    pub offset: u64,
    pub memtype: UioMemType,
}

impl UioMap {
    /// Constructs and validates a UIO map descriptor.
    ///
    /// Rejects zero `size`, non-page-aligned `offset`, or overflowing `addr + size` with
    /// [`Errno::Einval`].
    pub const fn new(addr: u64, size: u64, offset: u64, memtype: UioMemType) -> Result<Self, Errno> {
        let map = Self {
            addr,
            size,
            offset,
            memtype,
        };
        match map.validate() {
            Ok(()) => Ok(map),
            Err(e) => Err(e),
        }
    }

    /// Validates non-zero `size`, page-aligned `offset`, and overflow-free `addr + size`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.size == 0 {
            return Err(Errno::Einval);
        }
        let Some(rem) = self.offset.checked_rem(UIO_PAGE_SIZE) else {
            return Err(Errno::Einval);
        };
        if rem != 0 {
            return Err(Errno::Einval);
        }
        if self.addr.checked_add(self.size).is_none() {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Fixed-capacity deterministic Linux UIO device model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UioDevice {
    maps: [Option<UioMap>; MAX_UIO_MAPS],
    irq_enabled: bool,
    event_count: u32,
    last_read_count: u32,
}

impl Default for UioDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl UioDevice {
    /// Creates a new UIO device with no maps, IRQs disabled, and zeroed event counters.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            maps: [None; MAX_UIO_MAPS],
            irq_enabled: false,
            event_count: 0,
            last_read_count: 0,
        }
    }

    /// Adds a validated memory map into the first free slot, returning its map index.
    ///
    /// Returns [`Errno::Einval`] if `map` fails validation, or [`Errno::Enospc`] if all
    /// [`MAX_UIO_MAPS`] slots are occupied.
    pub fn add_map(&mut self, map: UioMap) -> Result<usize, Errno> {
        map.validate()?;
        for (idx, slot) in self.maps.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(map);
                return Ok(idx);
            }
        }
        Err(Errno::Enospc)
    }

    /// Sets or replaces the memory map at `idx`.
    ///
    /// Returns [`Errno::Einval`] if `idx >= MAX_UIO_MAPS` or `map` fails validation.
    pub fn set_map(&mut self, idx: usize, map: UioMap) -> Result<(), Errno> {
        map.validate()?;
        let slot = self.maps.get_mut(idx).ok_or(Errno::Einval)?;
        *slot = Some(map);
        Ok(())
    }

    /// Returns the memory map at `idx`.
    ///
    /// Returns [`Errno::Einval`] if `idx >= MAX_UIO_MAPS`, or [`Errno::Enoent`] if unset.
    pub fn map(&self, idx: usize) -> Result<&UioMap, Errno> {
        let slot = self.maps.get(idx).ok_or(Errno::Einval)?;
        slot.as_ref().ok_or(Errno::Enoent)
    }

    /// Returns the number of populated memory map slots.
    #[must_use]
    pub fn map_count(&self) -> usize {
        self.maps.iter().filter(|m| m.is_some()).count()
    }

    /// Enables or disables IRQ event delivery.
    pub fn set_irq_enabled(&mut self, enabled: bool) {
        self.irq_enabled = enabled;
    }

    /// Returns whether IRQ event delivery is enabled.
    #[must_use]
    pub const fn irq_enabled(&self) -> bool {
        self.irq_enabled
    }

    /// Returns the monotonic IRQ event counter.
    #[must_use]
    pub const fn event_count(&self) -> u32 {
        self.event_count
    }

    /// Returns the last event count acknowledged via [`Self::read_event_count`].
    #[must_use]
    pub const fn last_read_count(&self) -> u32 {
        self.last_read_count
    }

    /// Simulates a hardware interrupt.
    ///
    /// Increments `event_count` and returns `true` when IRQs are enabled; otherwise leaves the
    /// counter unchanged and returns `false`.
    pub fn trigger_irq(&mut self) -> bool {
        if !self.irq_enabled {
            return false;
        }
        self.event_count = self.event_count.wrapping_add(1);
        true
    }

    /// Consumes pending coalesced IRQ events and returns the updated `event_count`.
    ///
    /// Returns [`Errno::Eagain`] if no new IRQ has occurred since the previous read.
    pub fn read_event_count(&mut self) -> Result<u32, Errno> {
        if self.event_count == self.last_read_count {
            return Err(Errno::Eagain);
        }
        self.last_read_count = self.event_count;
        Ok(self.event_count)
    }

    /// Deterministically hashes the UIO device state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.irq_enabled));
        hasher.write_u32(self.event_count);
        hasher.write_u32(self.last_read_count);
        for slot in &self.maps {
            match slot {
                None => hasher.write_u32(0),
                Some(m) => {
                    hasher.write_u32(1);
                    hasher.write_u64(m.addr);
                    hasher.write_u64(m.size);
                    hasher.write_u64(m.offset);
                    hasher.write_u32(u32::from(m.memtype as u8));
                }
            }
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of the device state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
