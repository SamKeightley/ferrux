// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity thermal zone & cooling device subsystem for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - Millicelsius (`i32`) temperature modeling with [`TripPoint`] entries
//!   ([`TripType::Active`], [`TripType::Passive`], [`TripType::Hot`],
//!   [`TripType::Critical`]), hysteresis release, and monotonic temperature
//!   validation.
//! - [`CoolingDevice`] bindings with state clamping (`0..=max_state`).
//! - [`ThermalSubsystem::evaluate_zone`] returning triggered trip points,
//!   recommended cooling states, and latching critical shutdown on
//!   [`TripType::Critical`].
//! - Deterministic [`ThermalSubsystem::hash_state`] and
//!   [`ThermalSubsystem::verify_invariants`] helpers for DST.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use ferrux_types::{DeterministicHasher, Errno};

/// Temperature represented in millicelsius (1 °C = 1000 m°C).
pub type MilliCelsius = i32;

/// Maximum byte length of a thermal zone or cooling device name.
pub const THERMAL_MAX_NAME_LEN: usize = 32;
/// Maximum number of concurrent thermal zones.
pub const THERMAL_MAX_ZONES: usize = 8;
/// Maximum number of trip points per thermal zone.
pub const THERMAL_MAX_TRIPS: usize = 8;
/// Maximum number of concurrent cooling devices.
pub const THERMAL_MAX_COOLING_DEVICES: usize = 8;
/// Maximum number of zone-trip-to-cooling-device bindings.
pub const THERMAL_MAX_BINDINGS: usize = 16;

/// Validated fixed-capacity thermal object name (non-empty, no NUL bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ThermalName {
    bytes: [u8; THERMAL_MAX_NAME_LEN],
    len: usize,
}

impl PartialOrd for ThermalName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ThermalName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl ThermalName {
    /// Validates and constructs a [`ThermalName`] from raw bytes.
    pub fn new(name: &[u8]) -> Result<Self, Errno> {
        if name.is_empty() || name.len() > THERMAL_MAX_NAME_LEN {
            return Err(Errno::Einval);
        }
        let mut bytes = [0u8; THERMAL_MAX_NAME_LEN];
        for (idx, &b) in name.iter().enumerate() {
            if b == 0 {
                return Err(Errno::Einval);
            }
            let slot = bytes.get_mut(idx).ok_or(Errno::Einval)?;
            *slot = b;
        }
        Ok(Self {
            bytes,
            len: name.len(),
        })
    }

    /// Returns the valid name prefix as a byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    fn verify_invariants(&self) -> bool {
        if self.len == 0 || self.len > THERMAL_MAX_NAME_LEN {
            return false;
        }
        for (idx, &b) in self.bytes.iter().enumerate() {
            if idx < self.len {
                if b == 0 {
                    return false;
                }
            } else if b != 0 {
                return false;
            }
        }
        true
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_bytes(self.as_bytes());
    }
}

/// Linux-style thermal trip point classification.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TripType {
    Active,
    Passive,
    Hot,
    Critical,
}

impl TripType {
    const fn tag(self) -> u32 {
        match self {
            Self::Active => 1,
            Self::Passive => 2,
            Self::Hot => 3,
            Self::Critical => 4,
        }
    }
}

/// Thermal trip point with trigger temperature and hysteresis band.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TripPoint {
    pub id: u32,
    pub trip_type: TripType,
    pub temp_mc: MilliCelsius,
    pub hysteresis_mc: MilliCelsius,
    pub active: bool,
}

impl TripPoint {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.id);
        hasher.write_u32(self.trip_type.tag());
        hasher.write_u32(self.temp_mc.cast_unsigned());
        hasher.write_u32(self.hysteresis_mc.cast_unsigned());
        hasher.write_u32(u32::from(self.active));
    }
}

/// Registered cooling device with clamped operating state (`0..=max_state`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CoolingDevice {
    pub id: u32,
    pub name: ThermalName,
    pub max_state: u32,
    pub cur_state: u32,
}

impl CoolingDevice {
    fn set_clamped(&mut self, requested: u32) -> u32 {
        let clamped = requested.min(self.max_state);
        self.cur_state = clamped;
        clamped
    }

    fn verify_invariants(&self) -> bool {
        self.id > 0 && self.cur_state <= self.max_state && self.name.verify_invariants()
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.id);
        self.name.hash_into(hasher);
        hasher.write_u32(self.max_state);
        hasher.write_u32(self.cur_state);
    }
}

/// Binding linking a `(zone_id, trip_id)` to a cooling device and target state range.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CoolingBinding {
    pub zone_id: u32,
    pub trip_id: u32,
    pub cdev_id: u32,
    pub lower_state: u32,
    pub upper_state: u32,
}

impl CoolingBinding {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.zone_id);
        hasher.write_u32(self.trip_id);
        hasher.write_u32(self.cdev_id);
        hasher.write_u32(self.lower_state);
        hasher.write_u32(self.upper_state);
    }
}

/// Recommended cooling device state returned by [`ThermalSubsystem::evaluate_zone`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CoolingAction {
    pub cdev_id: u32,
    pub recommended_state: u32,
}

/// Evaluation outcome for a single thermal zone update.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ZoneEvalResult {
    pub zone_id: u32,
    pub temp_mc: MilliCelsius,
    triggered_trips: [u32; THERMAL_MAX_TRIPS],
    triggered_count: usize,
    pub critical_shutdown: bool,
    actions: [CoolingAction; THERMAL_MAX_COOLING_DEVICES],
    action_count: usize,
}

impl ZoneEvalResult {
    /// Returns the IDs of all currently active/triggered trip points in this zone.
    #[must_use]
    pub fn triggered_ids(&self) -> &[u32] {
        self.triggered_trips.get(..self.triggered_count).unwrap_or(&[])
    }

    /// Returns the recommended (and applied) cooling actions for bound devices.
    #[must_use]
    pub fn cooling_actions(&self) -> &[CoolingAction] {
        self.actions.get(..self.action_count).unwrap_or(&[])
    }
}

/// Single thermal zone containing monotonically ordered trip points.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ThermalZone {
    id: u32,
    name: ThermalName,
    temp_mc: MilliCelsius,
    critical_latched: bool,
    next_trip_id: u32,
    trips: [Option<TripPoint>; THERMAL_MAX_TRIPS],
}

impl ThermalZone {
    const fn new(id: u32, name: ThermalName, temp_mc: MilliCelsius) -> Self {
        Self {
            id,
            name,
            temp_mc,
            critical_latched: false,
            next_trip_id: 1,
            trips: [None; THERMAL_MAX_TRIPS],
        }
    }

    fn add_trip(
        &mut self,
        trip_type: TripType,
        temp_mc: MilliCelsius,
        hysteresis_mc: MilliCelsius,
    ) -> Result<u32, Errno> {
        if hysteresis_mc < 0 {
            return Err(Errno::Einval);
        }
        let mut last_temp: Option<MilliCelsius> = None;
        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.trips.iter().enumerate() {
            match slot {
                Some(t) => last_temp = Some(t.temp_mc),
                None => {
                    if free_idx.is_none() {
                        free_idx = Some(idx);
                    }
                }
            }
        }
        if let Some(prev) = last_temp
            && temp_mc <= prev
        {
            return Err(Errno::Einval);
        }
        let idx = free_idx.ok_or(Errno::Enospc)?;
        let id = self.next_trip_id;
        self.next_trip_id = self.next_trip_id.checked_add(1).ok_or(Errno::Enospc)?;
        let slot = self.trips.get_mut(idx).ok_or(Errno::Enospc)?;
        *slot = Some(TripPoint {
            id,
            trip_type,
            temp_mc,
            hysteresis_mc,
            active: false,
        });
        Ok(id)
    }

    fn has_trip(&self, trip_id: u32) -> bool {
        self.trips
            .iter()
            .filter_map(Option::as_ref)
            .any(|t| t.id == trip_id)
    }

    fn verify_invariants(&self) -> bool {
        if self.id == 0 || self.next_trip_id == 0 || !self.name.verify_invariants() {
            return false;
        }
        let mut prev_temp: Option<MilliCelsius> = None;
        for trip in self.trips.iter().filter_map(Option::as_ref) {
            if trip.id == 0 || trip.id >= self.next_trip_id || trip.hysteresis_mc < 0 {
                return false;
            }
            if let Some(prev) = prev_temp
                && trip.temp_mc <= prev
            {
                return false;
            }
            prev_temp = Some(trip.temp_mc);
        }
        true
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.id);
        self.name.hash_into(hasher);
        hasher.write_u32(self.temp_mc.cast_unsigned());
        hasher.write_u32(u32::from(self.critical_latched));
        hasher.write_u32(self.next_trip_id);
        for slot in &self.trips {
            match slot {
                None => hasher.write_u32(0),
                Some(trip) => {
                    hasher.write_u32(1);
                    trip.hash_into(hasher);
                }
            }
        }
    }
}

/// Deterministic fixed-capacity thermal subsystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThermalSubsystem {
    next_zone_id: u32,
    next_cdev_id: u32,
    zones: [Option<ThermalZone>; THERMAL_MAX_ZONES],
    cdevs: [Option<CoolingDevice>; THERMAL_MAX_COOLING_DEVICES],
    bindings: [Option<CoolingBinding>; THERMAL_MAX_BINDINGS],
}

impl Default for ThermalSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl ThermalSubsystem {
    /// Creates an empty [`ThermalSubsystem`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_zone_id: 1,
            next_cdev_id: 1,
            zones: [None; THERMAL_MAX_ZONES],
            cdevs: [None; THERMAL_MAX_COOLING_DEVICES],
            bindings: [None; THERMAL_MAX_BINDINGS],
        }
    }

    /// Registers a new thermal zone with an initial temperature in millicelsius.
    pub fn add_zone(
        &mut self,
        name: &[u8],
        initial_temp_mc: MilliCelsius,
    ) -> Result<u32, Errno> {
        let validated = ThermalName::new(name)?;
        for z in self.zones.iter().filter_map(Option::as_ref) {
            if z.name == validated {
                return Err(Errno::Eexist);
            }
        }
        let mut free_idx = None;
        for (idx, slot) in self.zones.iter().enumerate() {
            if slot.is_none() {
                free_idx = Some(idx);
                break;
            }
        }
        let idx = free_idx.ok_or(Errno::Enospc)?;
        let id = self.next_zone_id;
        self.next_zone_id = self.next_zone_id.checked_add(1).ok_or(Errno::Enospc)?;
        let slot = self.zones.get_mut(idx).ok_or(Errno::Enospc)?;
        *slot = Some(ThermalZone::new(id, validated, initial_temp_mc));
        Ok(id)
    }

    /// Adds a monotonically ordered trip point to `zone_id`.
    pub fn add_trip(
        &mut self,
        zone_id: u32,
        trip_type: TripType,
        temp_mc: MilliCelsius,
        hysteresis_mc: MilliCelsius,
    ) -> Result<u32, Errno> {
        for zone in self.zones.iter_mut().filter_map(Option::as_mut) {
            if zone.id == zone_id {
                return zone.add_trip(trip_type, temp_mc, hysteresis_mc);
            }
        }
        Err(Errno::Enoent)
    }

    /// Registers a cooling device with maximum operating state `max_state`.
    pub fn register_cooling_device(
        &mut self,
        name: &[u8],
        max_state: u32,
    ) -> Result<u32, Errno> {
        let validated = ThermalName::new(name)?;
        for c in self.cdevs.iter().filter_map(Option::as_ref) {
            if c.name == validated {
                return Err(Errno::Eexist);
            }
        }
        let mut free_idx = None;
        for (idx, slot) in self.cdevs.iter().enumerate() {
            if slot.is_none() {
                free_idx = Some(idx);
                break;
            }
        }
        let idx = free_idx.ok_or(Errno::Enospc)?;
        let id = self.next_cdev_id;
        self.next_cdev_id = self.next_cdev_id.checked_add(1).ok_or(Errno::Enospc)?;
        let slot = self.cdevs.get_mut(idx).ok_or(Errno::Enospc)?;
        *slot = Some(CoolingDevice {
            id,
            name: validated,
            max_state,
            cur_state: 0,
        });
        Ok(id)
    }

    /// Sets a cooling device's state, clamping it to `0..=max_state`.
    pub fn set_cooling_state(
        &mut self,
        cdev_id: u32,
        requested_state: u32,
    ) -> Result<u32, Errno> {
        for cdev in self.cdevs.iter_mut().filter_map(Option::as_mut) {
            if cdev.id == cdev_id {
                return Ok(cdev.set_clamped(requested_state));
            }
        }
        Err(Errno::Enoent)
    }

    /// Returns the current operating state of `cdev_id`.
    pub fn cooling_state(&self, cdev_id: u32) -> Result<u32, Errno> {
        for cdev in self.cdevs.iter().filter_map(Option::as_ref) {
            if cdev.id == cdev_id {
                return Ok(cdev.cur_state);
            }
        }
        Err(Errno::Enoent)
    }

    /// Binds a `(zone_id, trip_id)` to a cooling device with state range `lower_state..=upper_state`.
    ///
    /// Upper/lower states are clamped to the cooling device's `max_state`.
    pub fn bind_cooling_device(
        &mut self,
        zone_id: u32,
        trip_id: u32,
        cdev_id: u32,
        lower_state: u32,
        upper_state: u32,
    ) -> Result<(), Errno> {
        let trip_exists = self
            .zones
            .iter()
            .filter_map(Option::as_ref)
            .any(|z| z.id == zone_id && z.has_trip(trip_id));
        if !trip_exists {
            return Err(Errno::Enoent);
        }
        let max_state = self
            .cdevs
            .iter()
            .filter_map(Option::as_ref)
            .find(|c| c.id == cdev_id)
            .map(|c| c.max_state)
            .ok_or(Errno::Enoent)?;

        let clamped_lower = lower_state.min(max_state);
        let clamped_upper = upper_state.min(max_state);
        if clamped_lower > clamped_upper {
            return Err(Errno::Einval);
        }

        let mut free_idx = None;
        for (idx, slot) in self.bindings.iter().enumerate() {
            if slot.is_none() {
                free_idx = Some(idx);
                break;
            }
        }
        let idx = free_idx.ok_or(Errno::Enospc)?;
        let slot = self.bindings.get_mut(idx).ok_or(Errno::Enospc)?;
        *slot = Some(CoolingBinding {
            zone_id,
            trip_id,
            cdev_id,
            lower_state: clamped_lower,
            upper_state: clamped_upper,
        });
        Ok(())
    }

    /// Updates `zone_id` with `temp_mc`, evaluates trip hysteresis and critical latch,
    /// updates bound cooling devices, and returns the evaluation summary.
    pub fn evaluate_zone(
        &mut self,
        zone_id: u32,
        temp_mc: MilliCelsius,
    ) -> Result<ZoneEvalResult, Errno> {
        let mut triggered_trips = [0u32; THERMAL_MAX_TRIPS];
        let mut triggered_count: usize = 0;

        let zone = self
            .zones
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|z| z.id == zone_id)
            .ok_or(Errno::Enoent)?;

        zone.temp_mc = temp_mc;
        for trip in zone.trips.iter_mut().filter_map(Option::as_mut) {
            if !trip.active {
                if temp_mc >= trip.temp_mc {
                    trip.active = true;
                }
            } else {
                let release = trip.temp_mc.saturating_sub(trip.hysteresis_mc);
                if temp_mc < release {
                    trip.active = false;
                }
            }

            if trip.active {
                if trip.trip_type == TripType::Critical {
                    zone.critical_latched = true;
                }
                if let Some(dst) = triggered_trips.get_mut(triggered_count) {
                    *dst = trip.id;
                    triggered_count = triggered_count.saturating_add(1);
                }
            }
        }
        let critical_shutdown = zone.critical_latched;

        let mut actions = [CoolingAction {
            cdev_id: 0,
            recommended_state: 0,
        }; THERMAL_MAX_COOLING_DEVICES];
        let mut action_count: usize = 0;

        for cdev in self.cdevs.iter_mut().filter_map(Option::as_mut) {
            let mut bound_to_zone = false;
            let mut target_state: u32 = 0;

            for binding in self.bindings.iter().filter_map(Option::as_ref) {
                if binding.zone_id == zone_id && binding.cdev_id == cdev.id {
                    bound_to_zone = true;
                    let is_active = triggered_trips
                        .iter()
                        .take(triggered_count)
                        .any(|&tid| tid == binding.trip_id);
                    if is_active {
                        target_state = target_state.max(binding.upper_state);
                    }
                }
            }

            if bound_to_zone {
                let applied = cdev.set_clamped(target_state);
                if let Some(dst) = actions.get_mut(action_count) {
                    *dst = CoolingAction {
                        cdev_id: cdev.id,
                        recommended_state: applied,
                    };
                    action_count = action_count.saturating_add(1);
                }
            }
        }

        Ok(ZoneEvalResult {
            zone_id,
            temp_mc,
            triggered_trips,
            triggered_count,
            critical_shutdown,
            actions,
            action_count,
        })
    }

    /// Returns whether `zone_id` has latched a critical thermal shutdown.
    pub fn is_critical_latched(&self, zone_id: u32) -> Result<bool, Errno> {
        for zone in self.zones.iter().filter_map(Option::as_ref) {
            if zone.id == zone_id {
                return Ok(zone.critical_latched);
            }
        }
        Err(Errno::Enoent)
    }

    /// Verifies invariants across all zones, cooling devices, and bindings.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.next_zone_id == 0 || self.next_cdev_id == 0 {
            return false;
        }
        for z in self.zones.iter().filter_map(Option::as_ref) {
            if !z.verify_invariants() || z.id >= self.next_zone_id {
                return false;
            }
        }
        for c in self.cdevs.iter().filter_map(Option::as_ref) {
            if !c.verify_invariants() || c.id >= self.next_cdev_id {
                return false;
            }
        }
        for b in self.bindings.iter().filter_map(Option::as_ref) {
            if b.lower_state > b.upper_state {
                return false;
            }
        }
        true
    }

    /// Computes a deterministic 64-bit FNV-1a state digest of the thermal subsystem.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.next_zone_id);
        hasher.write_u32(self.next_cdev_id);
        for slot in &self.zones {
            match slot {
                None => hasher.write_u32(0),
                Some(z) => {
                    hasher.write_u32(1);
                    z.hash_into(&mut hasher);
                }
            }
        }
        for slot in &self.cdevs {
            match slot {
                None => hasher.write_u32(0),
                Some(c) => {
                    hasher.write_u32(1);
                    c.hash_into(&mut hasher);
                }
            }
        }
        for slot in &self.bindings {
            match slot {
                None => hasher.write_u32(0),
                Some(b) => {
                    hasher.write_u32(1);
                    b.hash_into(&mut hasher);
                }
            }
        }
        hasher.finish()
    }
}
