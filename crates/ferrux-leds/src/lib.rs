// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity Linux LED class device and trigger registry
//! for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`LedTrigger`]: `None`, `Heartbeat`, `Timer`, `Disk`, and `Panic`.
//! - [`LedBlink`]: deterministic software blink phase sampler (`delay_on_ms`,
//!   `delay_off_ms`).
//! - [`LedDevice`] and [`LedRegistry`]: bounded device table with `register`
//!   (`EEXIST` duplicate, `ENOSPC` full), `unregister`, `set_brightness`
//!   (clamped to `max_brightness`), `set_trigger`, `set_blink`,
//!   `sample_blink_state`, and deterministic `hash_state`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default maximum number of registered LED devices in [`LedRegistry`].
pub const LED_MAX_DEVICES: usize = 32;
/// Maximum byte length of an LED class device name.
pub const LED_MAX_NAME_LEN: usize = 32;

/// Software trigger bound to an [`LedDevice`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum LedTrigger {
    /// Manual brightness control only.
    #[default]
    None,
    /// System heartbeat pulse trigger.
    Heartbeat,
    /// Periodic software blink timer trigger.
    Timer,
    /// Block I/O disk activity trigger.
    Disk,
    /// Kernel panic indicator trigger.
    Panic,
}

impl LedTrigger {
    const fn tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Heartbeat => 1,
            Self::Timer => 2,
            Self::Disk => 3,
            Self::Panic => 4,
        }
    }
}

/// Software blink timing configuration.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct LedBlink {
    /// Duration the LED stays on in milliseconds.
    pub delay_on_ms: u32,
    /// Duration the LED stays off in milliseconds.
    pub delay_off_ms: u32,
}

impl LedBlink {
    /// Deterministically evaluates whether the LED is lit at `elapsed_ms`.
    #[must_use]
    pub const fn sample_state(self, elapsed_ms: u64) -> bool {
        if self.delay_on_ms == 0 {
            return false;
        }
        if self.delay_off_ms == 0 {
            return true;
        }
        let on_ms = self.delay_on_ms as u64;
        let off_ms = self.delay_off_ms as u64;
        let period = on_ms.saturating_add(off_ms);
        let phase = match elapsed_ms.checked_rem(period) {
            Some(p) => p,
            None => 0,
        };
        phase < on_ms
    }

    fn hash_into(self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.delay_on_ms);
        hasher.write_u32(self.delay_off_ms);
    }
}

/// Registered Linux LED class device descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct LedDevice {
    name: [u8; LED_MAX_NAME_LEN],
    name_len: usize,
    /// Maximum supported brightness level (`> 0`).
    pub max_brightness: u32,
    /// Current brightness level (`0..=max_brightness`).
    pub brightness: u32,
    /// Bound trigger mode.
    pub trigger: LedTrigger,
    /// Optional software blink configuration.
    pub blink: Option<LedBlink>,
}

impl LedDevice {
    /// Returns the device name bytes.
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        self.name.get(..self.name_len).unwrap_or(&[])
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.name_len as u64);
        hasher.write_bytes(self.name_bytes());
        hasher.write_u32(self.max_brightness);
        hasher.write_u32(self.brightness);
        hasher.write_bytes(&[self.trigger.tag()]);
        match self.blink {
            Some(b) => {
                hasher.write_bytes(&[1]);
                b.hash_into(hasher);
            }
            None => hasher.write_bytes(&[0]),
        }
    }
}

/// Deterministic, fixed-capacity LED class device registry.
#[derive(Debug)]
pub struct LedRegistry<const N: usize = LED_MAX_DEVICES> {
    devices: [Option<LedDevice>; N],
    len: usize,
}

impl<const N: usize> Default for LedRegistry<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LedRegistry<N> {
    /// Creates an empty LED device registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            devices: [const { None }; N],
            len: 0,
        }
    }

    /// Number of currently registered LED devices.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no LED devices are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum number of devices the registry can hold.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    fn find_index(&self, name: &[u8]) -> Option<usize> {
        for (idx, slot) in self.devices.iter().enumerate() {
            if let Some(dev) = slot
                && dev.name_bytes() == name
            {
                return Some(idx);
            }
        }
        None
    }

    /// Registers a new LED device with initial brightness `0` and [`LedTrigger::None`].
    pub fn register(&mut self, name: &[u8], max_brightness: u32) -> Result<(), Errno> {
        if name.is_empty() || name.len() > LED_MAX_NAME_LEN || max_brightness == 0 {
            return Err(Errno::Einval);
        }
        if self.find_index(name).is_some() {
            return Err(Errno::Eexist);
        }
        let mut name_buf = [0u8; LED_MAX_NAME_LEN];
        if let Some(dst) = name_buf.get_mut(..name.len()) {
            dst.copy_from_slice(name);
        }
        let dev = LedDevice {
            name: name_buf,
            name_len: name.len(),
            max_brightness,
            brightness: 0,
            trigger: LedTrigger::None,
            blink: None,
        };
        for slot in &mut self.devices {
            if slot.is_none() {
                *slot = Some(dev);
                self.len = self.len.saturating_add(1);
                return Ok(());
            }
        }
        Err(Errno::Enospc)
    }

    /// Unregisters and returns the LED device matching `name`.
    pub fn unregister(&mut self, name: &[u8]) -> Result<LedDevice, Errno> {
        let idx = self.find_index(name).ok_or(Errno::Enoent)?;
        let slot = self.devices.get_mut(idx).ok_or(Errno::Enoent)?;
        let dev = slot.take().ok_or(Errno::Enoent)?;
        self.len = self.len.saturating_sub(1);
        Ok(dev)
    }

    /// Returns a reference to the LED device matching `name`, if registered.
    #[must_use]
    pub fn get(&self, name: &[u8]) -> Option<&LedDevice> {
        let idx = self.find_index(name)?;
        self.devices.get(idx).and_then(Option::as_ref)
    }

    /// Sets the brightness of `name`, clamping to `max_brightness`.
    ///
    /// Returns the effective clamped brightness stored.
    pub fn set_brightness(&mut self, name: &[u8], brightness: u32) -> Result<u32, Errno> {
        let idx = self.find_index(name).ok_or(Errno::Enoent)?;
        let dev = self
            .devices
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        let clamped = brightness.min(dev.max_brightness);
        dev.brightness = clamped;
        Ok(clamped)
    }

    /// Binds a trigger mode to `name`, clearing blink parameters unless `Timer` is selected.
    pub fn set_trigger(&mut self, name: &[u8], trigger: LedTrigger) -> Result<(), Errno> {
        let idx = self.find_index(name).ok_or(Errno::Enoent)?;
        let dev = self
            .devices
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        dev.trigger = trigger;
        if trigger != LedTrigger::Timer {
            dev.blink = None;
        }
        Ok(())
    }

    /// Configures software blink timings on `name` (binding [`LedTrigger::Timer`]).
    pub fn set_blink(
        &mut self,
        name: &[u8],
        delay_on_ms: u32,
        delay_off_ms: u32,
    ) -> Result<(), Errno> {
        let idx = self.find_index(name).ok_or(Errno::Enoent)?;
        let dev = self
            .devices
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        dev.trigger = LedTrigger::Timer;
        dev.blink = Some(LedBlink {
            delay_on_ms,
            delay_off_ms,
        });
        Ok(())
    }

    /// Evaluates whether the LED `name` is illuminated at `elapsed_ms`.
    ///
    /// Uses configured [`LedBlink`] timing when present, otherwise returns `brightness > 0`.
    pub fn sample_blink_state(&self, name: &[u8], elapsed_ms: u64) -> Result<bool, Errno> {
        let dev = self.get(name).ok_or(Errno::Enoent)?;
        match dev.blink {
            Some(blink) => Ok(blink.sample_state(elapsed_ms)),
            None => Ok(dev.brightness > 0),
        }
    }

    /// Computes a deterministic 64-bit FNV-1a digest over all registry slots.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.len as u64);
        for slot in &self.devices {
            match slot {
                Some(dev) => {
                    hasher.write_bytes(&[1]);
                    dev.hash_into(&mut hasher);
                }
                None => hasher.write_bytes(&[0]),
            }
        }
        hasher.finish()
    }

    /// Checks structural invariants across all registered LED devices.
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        let mut count = 0usize;
        for dev in self.devices.iter().flatten() {
            count = count.saturating_add(1);
            if dev.name_len == 0 || dev.name_len > LED_MAX_NAME_LEN {
                return Err("device name length out of bounds");
            }
            if dev.max_brightness == 0 {
                return Err("max_brightness must be non-zero");
            }
            if dev.brightness > dev.max_brightness {
                return Err("brightness exceeds max_brightness");
            }
        }
        if count != self.len {
            return Err("device count mismatch");
        }
        Ok(())
    }
}
