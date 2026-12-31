//! Deterministic, zero-allocation Linux `rfkill` switch and event codec.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`RfkillEvent`]: 8-byte little-endian `struct rfkill_event` codec with
//!   type (`ALL`..=`NFC`), op (`ADD`..=`CHANGE_ALL`), and boolean flag validation.
//! - [`RfkillTable`]: fixed-capacity switch table supporting `add`, `del`,
//!   `set_soft`, `set_hard`, `change_all`, and `is_blocked` with `ENOENT`,
//!   `EEXIST`, `ENOSPC`, and `EINVAL` error reporting.
//! - Deterministic [`RfkillTable::hash_state`] helper.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of `struct rfkill_event`.
pub const RFKILL_EVENT_LEN: usize = 8;

/// Switch type matching all radio types (used in `CHANGE_ALL`).
pub const RFKILL_TYPE_ALL: u8 = 0;
/// Wi-Fi radio switch.
pub const RFKILL_TYPE_WLAN: u8 = 1;
/// Bluetooth radio switch.
pub const RFKILL_TYPE_BLUETOOTH: u8 = 2;
/// Ultra-wideband radio switch.
pub const RFKILL_TYPE_UWB: u8 = 3;
/// WiMAX radio switch.
pub const RFKILL_TYPE_WIMAX: u8 = 4;
/// Wireless WAN radio switch.
pub const RFKILL_TYPE_WWAN: u8 = 5;
/// GPS receiver switch.
pub const RFKILL_TYPE_GPS: u8 = 6;
/// FM radio switch.
pub const RFKILL_TYPE_FM: u8 = 7;
/// NFC radio switch.
pub const RFKILL_TYPE_NFC: u8 = 8;

/// Event operation: switch added.
pub const RFKILL_OP_ADD: u8 = 0;
/// Event operation: switch removed.
pub const RFKILL_OP_DEL: u8 = 1;
/// Event operation: switch state changed.
pub const RFKILL_OP_CHANGE: u8 = 2;
/// Event operation: change soft-block state for all switches of a type.
pub const RFKILL_OP_CHANGE_ALL: u8 = 3;

const fn validate_type(rf_type: u8, allow_all: bool) -> Result<(), Errno> {
    if rf_type > RFKILL_TYPE_NFC {
        return Err(Errno::Einval);
    }
    if !allow_all && rf_type == RFKILL_TYPE_ALL {
        return Err(Errno::Einval);
    }
    Ok(())
}

const fn validate_bool(val: u8) -> Result<(), Errno> {
    if val > 1 {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// 8-byte little-endian `struct rfkill_event`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct RfkillEvent {
    pub idx: u32,
    pub rf_type: u8,
    pub op: u8,
    pub soft: u8,
    pub hard: u8,
}

impl RfkillEvent {
    /// Constructs a new `rfkill` event.
    #[must_use]
    pub const fn new(idx: u32, rf_type: u8, op: u8, soft: u8, hard: u8) -> Self {
        Self {
            idx,
            rf_type,
            op,
            soft,
            hard,
        }
    }

    /// Validates `rf_type`, `op`, and boolean `soft`/`hard` flags (`0` or `1`).
    pub const fn validate(&self) -> Result<(), Errno> {
        if let Err(e) = validate_type(self.rf_type, true) {
            return Err(e);
        }
        if self.op > RFKILL_OP_CHANGE_ALL {
            return Err(Errno::Einval);
        }
        if let Err(e) = validate_bool(self.soft) {
            return Err(e);
        }
        validate_bool(self.hard)
    }

    /// Encodes the event into the first 8 bytes of `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let slice = dst.get_mut(0..RFKILL_EVENT_LEN).ok_or(Errno::Enospc)?;
        let idx_dst = slice.get_mut(0..4).ok_or(Errno::Enospc)?;
        idx_dst.copy_from_slice(&self.idx.to_le_bytes());
        let tail = slice.get_mut(4..8).ok_or(Errno::Enospc)?;
        tail.copy_from_slice(&[self.rf_type, self.op, self.soft, self.hard]);
        Ok(RFKILL_EVENT_LEN)
    }

    /// Decodes and validates an 8-byte little-endian `rfkill` event from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let slice = src.get(0..RFKILL_EVENT_LEN).ok_or(Errno::Einval)?;
        let mut idx_bytes = [0u8; 4];
        idx_bytes.copy_from_slice(slice.get(0..4).ok_or(Errno::Einval)?);
        let event = Self {
            idx: u32::from_le_bytes(idx_bytes),
            rf_type: *slice.get(4).ok_or(Errno::Einval)?,
            op: *slice.get(5).ok_or(Errno::Einval)?,
            soft: *slice.get(6).ok_or(Errno::Einval)?,
            hard: *slice.get(7).ok_or(Errno::Einval)?,
        };
        event.validate()?;
        Ok(event)
    }
}

/// Registered `rfkill` switch state.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RfkillEntry {
    pub idx: u32,
    pub rf_type: u8,
    pub soft: u8,
    pub hard: u8,
}

/// Fixed-capacity table tracking Linux `rfkill` switch states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RfkillTable<const MAX_SWITCHES: usize> {
    slots: [Option<RfkillEntry>; MAX_SWITCHES],
    count: usize,
}

impl<const MAX_SWITCHES: usize> Default for RfkillTable<MAX_SWITCHES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_SWITCHES: usize> RfkillTable<MAX_SWITCHES> {
    /// Creates an empty `rfkill` switch table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_SWITCHES],
            count: 0,
        }
    }

    /// Number of currently registered switches.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no switches are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn find_mut(&mut self, idx: u32) -> Result<&mut RfkillEntry, Errno> {
        self.slots
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|entry| entry.idx == idx)
            .ok_or(Errno::Enoent)
    }

    /// Looks up a registered switch by `idx`.
    pub fn get(&self, idx: u32) -> Result<&RfkillEntry, Errno> {
        self.slots
            .iter()
            .filter_map(Option::as_ref)
            .find(|entry| entry.idx == idx)
            .ok_or(Errno::Enoent)
    }

    /// Registers a new switch with the given `idx`, `rf_type`, and initial `soft`/`hard` flags.
    pub fn add(&mut self, idx: u32, rf_type: u8, soft: u8, hard: u8) -> Result<(), Errno> {
        validate_type(rf_type, false)?;
        validate_bool(soft)?;
        validate_bool(hard)?;
        if self.get(idx).is_ok() {
            return Err(Errno::Eexist);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        *slot = Some(RfkillEntry {
            idx,
            rf_type,
            soft,
            hard,
        });
        self.count = self.count.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    /// Removes the switch with identifier `idx`.
    pub fn del(&mut self, idx: u32) -> Result<(), Errno> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| matches!(s, Some(entry) if entry.idx == idx))
            .ok_or(Errno::Enoent)?;
        *slot = None;
        self.count = self.count.checked_sub(1).ok_or(Errno::Einval)?;
        Ok(())
    }

    /// Updates the soft-block flag (`0` or `1`) for switch `idx`.
    pub fn set_soft(&mut self, idx: u32, soft: u8) -> Result<(), Errno> {
        validate_bool(soft)?;
        let entry = self.find_mut(idx)?;
        entry.soft = soft;
        Ok(())
    }

    /// Updates the hard-block flag (`0` or `1`) for switch `idx`.
    pub fn set_hard(&mut self, idx: u32, hard: u8) -> Result<(), Errno> {
        validate_bool(hard)?;
        let entry = self.find_mut(idx)?;
        entry.hard = hard;
        Ok(())
    }

    /// Sets `soft` for all switches matching `rf_type` (or all switches for `RFKILL_TYPE_ALL`).
    ///
    /// Returns the number of switches updated.
    pub fn change_all(&mut self, rf_type: u8, soft: u8) -> Result<usize, Errno> {
        validate_type(rf_type, true)?;
        validate_bool(soft)?;
        let mut updated: usize = 0;
        for entry in self.slots.iter_mut().filter_map(Option::as_mut) {
            if rf_type == RFKILL_TYPE_ALL || entry.rf_type == rf_type {
                entry.soft = soft;
                updated = updated.checked_add(1).ok_or(Errno::Eoverflow)?;
            }
        }
        Ok(updated)
    }

    /// Returns `true` if switch `idx` is soft-blocked or hard-blocked.
    pub fn is_blocked(&self, idx: u32) -> Result<bool, Errno> {
        let entry = self.get(idx)?;
        Ok(entry.soft != 0 || entry.hard != 0)
    }

    /// Computes a deterministic FNV-1a digest of the switch table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.count as u64);
        for slot in &self.slots {
            match slot {
                None => hasher.write_bytes(&[0]),
                Some(entry) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_u32(entry.idx);
                    hasher.write_bytes(&[entry.rf_type, entry.soft, entry.hard]);
                }
            }
        }
        hasher.finish()
    }
}
