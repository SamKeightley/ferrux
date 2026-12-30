#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, fixed-capacity pin controller and pinmux state machine.
//!
//! Tracks per-pin electrical configuration (`PullBias`, `DriveStrength`,
//! `open_drain`), exclusive ownership with function assignment (`EBUSY` on
//! conflict), atomic group muxing with rollback-free preflight validation,
//! group release, and deterministic FNV-1a state hashing.

use ferrux_types::{DeterministicHasher, Errno};

/// Pin identifier within a controller.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PinId(pub u32);

/// Opaque device/consumer owner identifier.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerId(pub u32);

/// Multiplexer function selector assigned to a pin.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FunctionId(pub u16);

/// Internal pull resistor configuration for a pin.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub enum PullBias {
    #[default]
    None,
    PullUp,
    PullDown,
}

impl PullBias {
    const fn tag(self) -> u32 {
        match self {
            Self::None => 0,
            Self::PullUp => 1,
            Self::PullDown => 2,
        }
    }
}

/// Output drive strength level for a pin.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DriveStrength(pub u8);

/// Electrical configuration applied to an individual pin.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct PinConfig {
    pub pull: PullBias,
    pub drive_strength: DriveStrength,
    pub open_drain: bool,
}

impl PinConfig {
    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u32(self.pull.tag());
        h.write_u32(u32::from(self.drive_strength.0));
        h.write_u32(u32::from(self.open_drain));
    }
}

/// Current state snapshot of a single pin.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PinState {
    pub pin: PinId,
    pub owner: Option<OwnerId>,
    pub function: Option<FunctionId>,
    pub config: PinConfig,
}

impl PinState {
    const fn new(pin: PinId) -> Self {
        Self {
            pin,
            owner: None,
            function: None,
            config: PinConfig {
                pull: PullBias::None,
                drive_strength: DriveStrength(0),
                open_drain: false,
            },
        }
    }

    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u32(self.pin.0);
        match self.owner {
            None => h.write_u32(0),
            Some(o) => {
                h.write_u32(1);
                h.write_u32(o.0);
            }
        }
        match self.function {
            None => h.write_u32(0),
            Some(f) => {
                h.write_u32(1);
                h.write_u32(u32::from(f.0));
            }
        }
        self.config.write_hash(h);
    }
}

/// Deterministic, fixed-capacity pin controller managing exclusive pinmux
/// ownership, atomic group mux selection, and per-pin electrical config.
#[derive(Debug)]
pub struct PinCtrl<const MAX_PINS: usize = 64> {
    pins: [Option<PinState>; MAX_PINS],
    len: usize,
}

impl<const MAX_PINS: usize> Default for PinCtrl<MAX_PINS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PINS: usize> PinCtrl<MAX_PINS> {
    /// Creates an empty fixed-capacity pin controller.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pins: [const { None }; MAX_PINS],
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_PINS
    }

    fn find_index(&self, pin: PinId) -> Option<usize> {
        self.pins
            .iter()
            .position(|slot| matches!(slot, Some(p) if p.pin == pin))
    }

    /// Registers a new pin in the controller with default electrical config.
    pub fn register_pin(&mut self, pin: PinId) -> Result<(), Errno> {
        if self.find_index(pin).is_some() {
            return Err(Errno::Eexist);
        }
        let free_idx = self
            .pins
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Enospc)?;
        if let Some(slot) = self.pins.get_mut(free_idx) {
            *slot = Some(PinState::new(pin));
            self.len = self.len.saturating_add(1);
        }
        Ok(())
    }

    /// Returns a snapshot of `pin`'s current state.
    pub fn pin_state(&self, pin: PinId) -> Result<PinState, Errno> {
        let idx = self.find_index(pin).ok_or(Errno::Enoent)?;
        self.pins
            .get(idx)
            .and_then(|s| *s)
            .ok_or(Errno::Enoent)
    }

    /// Exclusively claims `pin` for `owner` and assigns `func`.
    ///
    /// Returns `Errno::Ebusy` if `pin` is already owned by another consumer.
    pub fn request_pin(
        &mut self,
        pin: PinId,
        owner: OwnerId,
        func: FunctionId,
    ) -> Result<(), Errno> {
        let idx = self.find_index(pin).ok_or(Errno::Enoent)?;
        let entry = self
            .pins
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        if let Some(existing) = entry.owner
            && existing != owner
        {
            return Err(Errno::Ebusy);
        }
        entry.owner = Some(owner);
        entry.function = Some(func);
        Ok(())
    }

    /// Releases `pin` owned by `owner`, clearing its mux function assignment.
    pub fn release_pin(&mut self, pin: PinId, owner: OwnerId) -> Result<(), Errno> {
        let idx = self.find_index(pin).ok_or(Errno::Enoent)?;
        let entry = self
            .pins
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        if entry.owner != Some(owner) {
            return Err(Errno::Eperm);
        }
        entry.owner = None;
        entry.function = None;
        Ok(())
    }

    /// Updates electrical configuration for `pin`.
    ///
    /// If `pin` is owned, only its current `owner` may modify its configuration
    /// (others receive `Errno::Ebusy`). Unowned pins may be pre-configured.
    pub fn set_pin_config(
        &mut self,
        pin: PinId,
        owner: OwnerId,
        config: PinConfig,
    ) -> Result<(), Errno> {
        let idx = self.find_index(pin).ok_or(Errno::Enoent)?;
        let entry = self
            .pins
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        if let Some(existing) = entry.owner
            && existing != owner
        {
            return Err(Errno::Ebusy);
        }
        entry.config = config;
        Ok(())
    }

    /// Atomically muxes every pin in `group` to `func` under `owner`.
    ///
    /// Validates all pins (existence, no duplicates, no conflict with another
    /// owner) before mutating any pin state.
    pub fn select_group_mux(
        &mut self,
        owner: OwnerId,
        func: FunctionId,
        group: &[PinId],
    ) -> Result<(), Errno> {
        if group.is_empty() {
            return Err(Errno::Einval);
        }
        // Preflight pass: verify every pin exists, has no duplicate in `group`,
        // and does not conflict with another owner.
        for (i, &pin) in group.iter().enumerate() {
            let start = i.saturating_add(1);
            if let Some(rest) = group.get(start..)
                && rest.contains(&pin)
            {
                return Err(Errno::Einval);
            }
            let idx = self.find_index(pin).ok_or(Errno::Enoent)?;
            let entry = self
                .pins
                .get(idx)
                .and_then(Option::as_ref)
                .ok_or(Errno::Enoent)?;
            if let Some(existing) = entry.owner
                && existing != owner
            {
                return Err(Errno::Ebusy);
            }
        }
        // Commit pass: guaranteed conflict-free.
        for &pin in group {
            if let Some(idx) = self.find_index(pin)
                && let Some(entry) = self.pins.get_mut(idx).and_then(Option::as_mut)
            {
                entry.owner = Some(owner);
                entry.function = Some(func);
            }
        }
        Ok(())
    }

    /// Atomically releases every pin in `group` owned by `owner`.
    ///
    /// Returns `Errno::Eperm` without mutating any pin if any pin in `group`
    /// is not currently owned by `owner`.
    pub fn release_group(&mut self, owner: OwnerId, group: &[PinId]) -> Result<(), Errno> {
        if group.is_empty() {
            return Err(Errno::Einval);
        }
        for &pin in group {
            let idx = self.find_index(pin).ok_or(Errno::Enoent)?;
            let entry = self
                .pins
                .get(idx)
                .and_then(Option::as_ref)
                .ok_or(Errno::Enoent)?;
            if entry.owner != Some(owner) {
                return Err(Errno::Eperm);
            }
        }
        for &pin in group {
            if let Some(idx) = self.find_index(pin)
                && let Some(entry) = self.pins.get_mut(idx).and_then(Option::as_mut)
            {
                entry.owner = None;
                entry.function = None;
            }
        }
        Ok(())
    }

    /// Computes a deterministic, insertion-order-independent FNV-1a 64-bit hash
    /// over all registered pins ordered strictly by ascending `PinId`.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(u64::try_from(self.len).unwrap_or(u64::MAX));

        let mut last_pin: Option<u32> = None;
        loop {
            let mut next_pin: Option<&PinState> = None;
            for p in self.pins.iter().flatten() {
                let after = match last_pin {
                    None => true,
                    Some(prev) => p.pin.0 > prev,
                };
                if after {
                    let take = match next_pin {
                        None => true,
                        Some(best) => p.pin.0 < best.pin.0,
                    };
                    if take {
                        next_pin = Some(p);
                    }
                }
            }
            let Some(p) = next_pin else {
                break;
            };
            p.write_hash(&mut h);
            last_pin = Some(p.pin.0);
        }
        h.finish()
    }
}
