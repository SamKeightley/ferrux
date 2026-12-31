//! Deterministic, zero-allocation Linux SIOX (industrial shift-register I/O) bus frame and
//! watchdog counter model.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`SioxDevice`] enforcing bounded frame sizes (`1..=16`) and tracking status counter bits
//!   (`0..=3`, rotating `0..=15`) for link-alive detection.
//! - Fixed-capacity [`SioxBus`] supporting `register`, `sync_step`, `get_device`, and
//!   `set_output_len` with explicit `EEXIST`/`ENOENT`/`ENOSPC`/`EINVAL` errors.
//! - Deterministic [`SioxBus::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Minimum valid input or output frame length in bytes.
pub const SIOX_MIN_FRAME_BYTES: usize = 1;
/// Maximum valid input or output frame length in bytes.
pub const SIOX_MAX_FRAME_BYTES: usize = 16;
/// Bitmask extracting the 4-bit rotating link-alive counter (bits `0..=3`).
pub const SIOX_COUNTER_MASK: u8 = 0x0F;

/// Returns the 4-bit link-alive counter (`0..=15`) from a SIOX status byte.
#[must_use]
pub const fn status_counter(status: u8) -> u8 {
    status & SIOX_COUNTER_MASK
}

/// Returns `true` if `len` is within the valid SIOX frame size range (`1..=16`).
#[must_use]
pub const fn is_valid_frame_len(len: usize) -> bool {
    len >= SIOX_MIN_FRAME_BYTES && len <= SIOX_MAX_FRAME_BYTES
}

/// State of a single SIOX industrial I/O module on the shift-register bus.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SioxDevice {
    pub id: u8,
    pub in_bytes: usize,
    pub out_bytes: usize,
    pub status_prev: u8,
    pub status_curr: u8,
    pub watchdog_errors: u32,
    synced_once: bool,
}

impl SioxDevice {
    /// Creates a new SIOX device with validated input and output frame lengths (`1..=16`).
    pub const fn new(id: u8, in_bytes: usize, out_bytes: usize) -> Result<Self, Errno> {
        if !is_valid_frame_len(in_bytes) || !is_valid_frame_len(out_bytes) {
            return Err(Errno::Einval);
        }
        Ok(Self {
            id,
            in_bytes,
            out_bytes,
            status_prev: 0,
            status_curr: 0,
            watchdog_errors: 0,
            synced_once: false,
        })
    }

    /// Returns the current 4-bit status counter (`0..=15`).
    #[must_use]
    pub const fn counter(&self) -> u8 {
        status_counter(self.status_curr)
    }

    /// Returns `true` if at least one `sync_step` has been recorded for this device.
    #[must_use]
    pub const fn has_synced(&self) -> bool {
        self.synced_once
    }
}

/// Fixed-capacity deterministic SIOX bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SioxBus<const MAX_DEVICES: usize> {
    slots: [Option<SioxDevice>; MAX_DEVICES],
}

impl<const MAX_DEVICES: usize> Default for SioxBus<MAX_DEVICES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVICES: usize> SioxBus<MAX_DEVICES> {
    /// Creates an empty SIOX bus.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_DEVICES],
        }
    }

    /// Returns the number of registered devices.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no devices are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Registers a new SIOX device with bounded frame lengths (`1..=16`).
    ///
    /// Returns [`Errno::Einval`] for invalid frame lengths, [`Errno::Eexist`] for duplicate IDs,
    /// and [`Errno::Enospc`] when the bus table is full.
    pub fn register(&mut self, id: u8, in_bytes: usize, out_bytes: usize) -> Result<(), Errno> {
        let dev = SioxDevice::new(id, in_bytes, out_bytes)?;
        if self.slots.iter().flatten().any(|d| d.id == id) {
            return Err(Errno::Eexist);
        }
        let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) else {
            return Err(Errno::Enospc);
        };
        *slot = Some(dev);
        Ok(())
    }

    /// Returns a read-only reference to the device with `id`.
    pub fn get_device(&self, id: u8) -> Result<&SioxDevice, Errno> {
        self.slots
            .iter()
            .flatten()
            .find(|d| d.id == id)
            .ok_or(Errno::Enoent)
    }

    /// Updates the output frame length for device `id` (`1..=16`).
    pub fn set_output_len(&mut self, id: u8, out_bytes: usize) -> Result<(), Errno> {
        if !is_valid_frame_len(out_bytes) {
            return Err(Errno::Einval);
        }
        let Some(dev) = self.slots.iter_mut().flatten().find(|d| d.id == id) else {
            return Err(Errno::Enoent);
        };
        dev.out_bytes = out_bytes;
        Ok(())
    }

    /// Processes a bus sync status update for device `id`.
    ///
    /// On the first sync for a device, records `new_status` as the initial baseline and returns
    /// `Ok(true)`. On subsequent syncs, checks that bits `0..=3` incremented by 1 modulo 16; if
    /// stale or skipped, increments `watchdog_errors` and returns `Ok(false)`.
    pub fn sync_step(&mut self, id: u8, new_status: u8) -> Result<bool, Errno> {
        let Some(dev) = self.slots.iter_mut().flatten().find(|d| d.id == id) else {
            return Err(Errno::Enoent);
        };

        if !dev.synced_once {
            dev.status_prev = new_status;
            dev.status_curr = new_status;
            dev.synced_once = true;
            return Ok(true);
        }

        let expected = status_counter(dev.status_curr).wrapping_add(1) & SIOX_COUNTER_MASK;
        dev.status_prev = dev.status_curr;
        dev.status_curr = new_status;

        if status_counter(new_status) != expected {
            dev.watchdog_errors = dev.watchdog_errors.saturating_add(1);
            return Ok(false);
        }
        Ok(true)
    }

    /// Deterministically hashes all bus slots into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(MAX_DEVICES as u64);
        for slot in &self.slots {
            match slot {
                None => hasher.write_u32(0),
                Some(d) => {
                    hasher.write_u32(1);
                    hasher.write_u32(u32::from(d.id));
                    hasher.write_u64(d.in_bytes as u64);
                    hasher.write_u64(d.out_bytes as u64);
                    hasher.write_u32(u32::from(d.status_prev));
                    hasher.write_u32(u32::from(d.status_curr));
                    hasher.write_u32(d.watchdog_errors);
                    hasher.write_u32(u32::from(d.synced_once));
                }
            }
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of the bus state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
