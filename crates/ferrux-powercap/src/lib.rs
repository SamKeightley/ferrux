#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default maximum number of powercap zones in a [`PowercapTable`].
pub const DEFAULT_MAX_ZONES: usize = 16;
/// Default maximum number of constraints stored per [`PowerZone`].
pub const DEFAULT_MAX_CONSTRAINTS: usize = 4;

/// Computes the elapsed energy between two counter readings modulo `max_range`.
///
/// Returns `Err(Errno::Einval)` if `max_range == 0` or if either reading is `>= max_range`.
pub const fn energy_delta(prev: u64, curr: u64, max_range: u64) -> Result<u64, Errno> {
    if max_range == 0 || prev >= max_range || curr >= max_range {
        return Err(Errno::Einval);
    }
    if curr >= prev {
        Ok(curr.saturating_sub(prev))
    } else {
        Ok(max_range.saturating_sub(prev).saturating_add(curr))
    }
}

/// Power limit constraint within a [`PowerZone`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PowerConstraint {
    pub id: u8,
    pub power_limit_uw: u64,
    pub time_window_us: u64,
    pub max_power_uw: u64,
    pub enabled: bool,
}

impl PowerConstraint {
    /// Validates `max_power_uw > 0` (`EINVAL`) and `power_limit_uw <= max_power_uw` (`ERANGE`).
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.max_power_uw == 0 {
            return Err(Errno::Einval);
        }
        if self.power_limit_uw > self.max_power_uw {
            return Err(Errno::Erange);
        }
        Ok(())
    }

    /// Deterministically hashes all fields of this constraint.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[self.id, u8::from(self.enabled)]);
        hasher.write_u64(self.power_limit_uw);
        hasher.write_u64(self.time_window_us);
        hasher.write_u64(self.max_power_uw);
    }
}

/// Single Linux powercap/RAPL zone with a wraparound energy counter and fixed constraint slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerZone<const C: usize = DEFAULT_MAX_CONSTRAINTS> {
    pub zone_id: u32,
    pub max_energy_range_uj: u64,
    pub energy_uj: u64,
    pub enabled: bool,
    constraints: [Option<PowerConstraint>; C],
    constraint_count: usize,
}

impl<const C: usize> PowerZone<C> {
    /// Returns the number of configured constraints on this zone.
    #[must_use]
    pub const fn constraint_count(&self) -> usize {
        self.constraint_count
    }

    /// Looks up a constraint by ID on this zone.
    #[must_use]
    pub fn get_constraint(&self, constraint_id: u8) -> Option<PowerConstraint> {
        self.constraints
            .iter()
            .take(self.constraint_count)
            .flatten()
            .find(|c| c.id == constraint_id)
            .copied()
    }

    /// Deterministically hashes this zone's state and all configured constraints.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.zone_id);
        hasher.write_u64(self.max_energy_range_uj);
        hasher.write_u64(self.energy_uj);
        hasher.write_bytes(&[u8::from(self.enabled)]);
        hasher.write_u64(self.constraint_count as u64);
        let mut idx = 0usize;
        while idx < self.constraint_count {
            if let Some(Some(c)) = self.constraints.get(idx) {
                c.hash_state(hasher);
            }
            idx = idx.saturating_add(1);
        }
    }
}

/// Deterministic, fixed-capacity table of powercap/RAPL zones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowercapTable<
    const Z: usize = DEFAULT_MAX_ZONES,
    const C: usize = DEFAULT_MAX_CONSTRAINTS,
> {
    zones: [Option<PowerZone<C>>; Z],
    len: usize,
}

impl<const Z: usize, const C: usize> Default for PowercapTable<Z, C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const Z: usize, const C: usize> PowercapTable<Z, C> {
    /// Creates an empty powercap table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            zones: core::array::from_fn(|_| None),
            len: 0,
        }
    }

    /// Returns the number of registered zones.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no zones are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn find_zone_mut(&mut self, zone_id: u32) -> Result<&mut PowerZone<C>, Errno> {
        self.zones
            .iter_mut()
            .take(self.len)
            .flatten()
            .find(|z| z.zone_id == zone_id)
            .ok_or(Errno::Enoent)
    }

    /// Looks up a registered zone by ID.
    #[must_use]
    pub fn get_zone(&self, zone_id: u32) -> Option<&PowerZone<C>> {
        self.zones
            .iter()
            .take(self.len)
            .flatten()
            .find(|z| z.zone_id == zone_id)
    }

    /// Registers a new powercap zone.
    pub fn register_zone(
        &mut self,
        zone_id: u32,
        max_energy_range_uj: u64,
        enabled: bool,
    ) -> Result<(), Errno> {
        if max_energy_range_uj == 0 {
            return Err(Errno::Einval);
        }
        if self.get_zone(zone_id).is_some() {
            return Err(Errno::Eexist);
        }
        if self.len >= Z {
            return Err(Errno::Enospc);
        }
        let slot_idx = self.len;
        if let Some(slot) = self.zones.get_mut(slot_idx) {
            *slot = Some(PowerZone {
                zone_id,
                max_energy_range_uj,
                energy_uj: 0,
                enabled,
                constraints: [None; C],
                constraint_count: 0,
            });
        }
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Enables or disables a zone, returning `Errno::Enoent` if missing.
    pub fn set_zone_enabled(&mut self, zone_id: u32, enabled: bool) -> Result<(), Errno> {
        let zone = self.find_zone_mut(zone_id)?;
        zone.enabled = enabled;
        Ok(())
    }

    /// Adds or updates a constraint on `zone_id`, validating `power_limit_uw <= max_power_uw`.
    pub fn set_constraint(
        &mut self,
        zone_id: u32,
        constraint: PowerConstraint,
    ) -> Result<(), Errno> {
        constraint.validate()?;
        let zone = self.find_zone_mut(zone_id)?;

        if let Some(existing) = zone
            .constraints
            .iter_mut()
            .take(zone.constraint_count)
            .flatten()
            .find(|c| c.id == constraint.id)
        {
            *existing = constraint;
            return Ok(());
        }

        if zone.constraint_count >= C {
            return Err(Errno::Enospc);
        }
        let slot_idx = zone.constraint_count;
        if let Some(slot) = zone.constraints.get_mut(slot_idx) {
            *slot = Some(constraint);
        }
        zone.constraint_count = zone.constraint_count.saturating_add(1);
        Ok(())
    }

    /// Gets a constraint by ID from `zone_id`.
    #[must_use]
    pub fn get_constraint(&self, zone_id: u32, constraint_id: u8) -> Option<PowerConstraint> {
        self.get_zone(zone_id)?.get_constraint(constraint_id)
    }

    /// Advances a zone's energy counter by `delta_uj`, wrapping modulo `max_energy_range_uj`.
    pub fn update_energy(&mut self, zone_id: u32, delta_uj: u64) -> Result<u64, Errno> {
        let zone = self.find_zone_mut(zone_id)?;
        let range = u128::from(zone.max_energy_range_uj);
        if range == 0 {
            return Err(Errno::Einval);
        }
        let next = u128::from(zone.energy_uj)
            .saturating_add(u128::from(delta_uj))
            .checked_rem(range)
            .ok_or(Errno::Einval)?;
        zone.energy_uj = next as u64;
        Ok(zone.energy_uj)
    }

    /// Deterministically hashes the table length and all registered zones.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(zone)) = self.zones.get(idx) {
                zone.hash_state(hasher);
            }
            idx = idx.saturating_add(1);
        }
    }
}
