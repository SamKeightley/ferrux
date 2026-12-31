//! Deterministic, zero-allocation Linux backlight device model.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
const fn fnv1a_byte(mut hash: u64, byte: u8) -> u64 {
    hash ^= byte as u64;
    hash.wrapping_mul(FNV_PRIME)
}

#[inline]
fn fnv1a_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash = fnv1a_byte(hash, b);
    }
    hash
}

/// Linux backlight driver type (`enum backlight_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BacklightType {
    /// Direct hardware register backlight control.
    Raw = 0,
    /// Platform-specific backlight driver.
    Platform = 1,
    /// Firmware-mediated backlight control (e.g. ACPI).
    Firmware = 2,
}

/// Backlight blanking / power state (`FB_BLANK_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BacklightPower {
    /// Display active (`FB_BLANK_UNBLANK`).
    Unblank = 0,
    /// Normal active mode (`FB_BLANK_NORMAL`).
    Normal = 1,
    /// Vertical sync suspend (`FB_BLANK_VSYNC_SUSPEND`).
    VsyncSuspend = 2,
    /// Horizontal sync suspend (`FB_BLANK_HSYNC_SUSPEND`).
    HsyncSuspend = 3,
    /// Full powerdown (`FB_BLANK_POWERDOWN`).
    Powerdown = 4,
}

impl BacklightPower {
    /// Returns `true` when the backlight is allowed to emit light.
    pub const fn is_on(self) -> bool {
        matches!(self, Self::Unblank | Self::Normal)
    }
}

/// Deterministic Linux backlight device state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BacklightDev {
    /// Maximum supported brightness level (must be non-zero).
    pub max_brightness: u32,
    /// Requested target brightness level (`0..=max_brightness`).
    pub brightness: u32,
    /// Hardware-effective brightness level (`0` when blanked/powered down).
    pub actual_brightness: u32,
    /// Current power / blanking state.
    pub power: BacklightPower,
    /// Backlight driver class.
    pub bl_type: BacklightType,
}

impl BacklightDev {
    /// Creates a new validated [`BacklightDev`].
    ///
    /// Returns [`Errno::Einval`] if `max_brightness == 0`, or
    /// [`Errno::Erange`] if `initial_brightness > max_brightness`.
    pub const fn new(
        max_brightness: u32,
        initial_brightness: u32,
        power: BacklightPower,
        bl_type: BacklightType,
    ) -> Result<Self, Errno> {
        if max_brightness == 0 {
            return Err(Errno::Einval);
        }
        if initial_brightness > max_brightness {
            return Err(Errno::Erange);
        }
        let actual_brightness = if power.is_on() {
            initial_brightness
        } else {
            0
        };
        Ok(Self {
            max_brightness,
            brightness: initial_brightness,
            actual_brightness,
            power,
            bl_type,
        })
    }

    /// Sets requested brightness, enforcing `value <= max_brightness`.
    ///
    /// Updates `actual_brightness` according to the current power state and returns it.
    pub const fn set_brightness(&mut self, value: u32) -> Result<u32, Errno> {
        if value > self.max_brightness {
            return Err(Errno::Erange);
        }
        self.brightness = value;
        self.actual_brightness = self.effective_brightness();
        Ok(self.actual_brightness)
    }

    /// Updates power state and recomputes `actual_brightness`.
    pub const fn set_power(&mut self, power: BacklightPower) -> u32 {
        self.power = power;
        self.actual_brightness = self.effective_brightness();
        self.actual_brightness
    }

    /// Returns the effective brightness (`0` when suspended or powered down).
    pub const fn effective_brightness(&self) -> u32 {
        if self.power.is_on() {
            self.brightness
        } else {
            0
        }
    }

    /// Scales `effective_brightness()` to an integer percentage (`0..=100`).
    pub const fn scale_percent(&self) -> u8 {
        let Some(scaled) = (self.effective_brightness() as u64)
            .saturating_mul(100)
            .checked_div(self.max_brightness as u64)
        else {
            return 0;
        };
        if scaled > 100 { 100 } else { scaled as u8 }
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the backlight state.
    pub fn hash_state(&self) -> u64 {
        let mut hash = FNV_OFFSET_BASIS;
        hash = fnv1a_bytes(hash, &self.max_brightness.to_le_bytes());
        hash = fnv1a_bytes(hash, &self.brightness.to_le_bytes());
        hash = fnv1a_bytes(hash, &self.actual_brightness.to_le_bytes());
        hash = fnv1a_byte(hash, self.power as u8);
        hash = fnv1a_byte(hash, self.bl_type as u8);
        hash
    }
}
