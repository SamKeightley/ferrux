//! Deterministic, fixed-capacity hardware monitoring (`hwmon`) sensor registry.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap management of
//! hardware telemetry sensors with optional `min`/`max`/`crit` thresholds,
//! latched alarm flags, snapshot export, and deterministic state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default maximum number of sensors stored in [`HwmonRegistry`].
pub const DEFAULT_MAX_SENSORS: usize = 32;

/// Unique identifier for a registered sensor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SensorId(pub u32);

/// Hardware monitoring sensor category.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum SensorKind {
    /// Temperature (e.g. millidegrees Celsius).
    Temp,
    /// Voltage (e.g. millivolts).
    Voltage,
    /// Electrical current (e.g. milliamps).
    Current,
    /// Fan speed (e.g. RPM).
    Fan,
    /// Power consumption (e.g. microwatts).
    Power,
}

impl SensorKind {
    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::Temp => 1,
            Self::Voltage => 2,
            Self::Current => 3,
            Self::Fan => 4,
            Self::Power => 5,
        }
    }
}

/// Optional alarm thresholds for a sensor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct Thresholds {
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub crit: Option<i64>,
}

impl Thresholds {
    /// Validates threshold ordering (`min <= max <= crit` when pairs are present).
    pub fn validate(&self) -> Result<(), Errno> {
        if let (Some(min), Some(max)) = (self.min, self.max)
            && min > max
        {
            return Err(Errno::Einval);
        }
        if let (Some(max), Some(crit)) = (self.max, self.crit)
            && max > crit
        {
            return Err(Errno::Einval);
        }
        if let (Some(min), Some(crit)) = (self.min, self.crit)
            && min > crit
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hash_opt_i64(self.min, hasher);
        hash_opt_i64(self.max, hasher);
        hash_opt_i64(self.crit, hasher);
    }
}

fn hash_opt_i64(val: Option<i64>, hasher: &mut DeterministicHasher) {
    match val {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&v.to_le_bytes());
        }
        None => hasher.write_bytes(&[0]),
    }
}

/// Latched alarm state for a sensor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct AlarmFlags {
    pub min_alarm: bool,
    pub max_alarm: bool,
    pub crit_alarm: bool,
}

impl AlarmFlags {
    /// Returns `true` if any alarm bit is latched.
    #[must_use]
    pub const fn any(&self) -> bool {
        self.min_alarm || self.max_alarm || self.crit_alarm
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[
            u8::from(self.min_alarm),
            u8::from(self.max_alarm),
            u8::from(self.crit_alarm),
        ]);
    }
}

/// Snapshot/state entry for a single registered sensor.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SensorEntry {
    pub id: SensorId,
    pub kind: SensorKind,
    pub reading: i64,
    pub has_reading: bool,
    pub thresholds: Thresholds,
    pub alarms: AlarmFlags,
}

impl SensorEntry {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.id.0);
        hasher.write_bytes(&[self.kind.tag(), u8::from(self.has_reading)]);
        hasher.write_bytes(&self.reading.to_le_bytes());
        self.thresholds.hash_into(hasher);
        self.alarms.hash_into(hasher);
    }
}

/// Fixed-capacity deterministic hardware monitoring sensor registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HwmonRegistry<const MAX_SENSORS: usize = DEFAULT_MAX_SENSORS> {
    slots: [Option<SensorEntry>; MAX_SENSORS],
    count: usize,
}

impl<const MAX_SENSORS: usize> Default for HwmonRegistry<MAX_SENSORS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_SENSORS: usize> HwmonRegistry<MAX_SENSORS> {
    /// Creates an empty sensor registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_SENSORS],
            count: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_SENSORS
    }

    /// Registers a new sensor with validated thresholds.
    ///
    /// Returns [`Errno::Einval`] for invalid threshold ordering,
    /// [`Errno::Eexist`] if `id` is already registered, or [`Errno::Enospc`]
    /// when the registry is at capacity.
    pub fn register_sensor(
        &mut self,
        id: SensorId,
        kind: SensorKind,
        thresholds: Thresholds,
    ) -> Result<(), Errno> {
        thresholds.validate()?;
        if self.sensor(id).is_some() {
            return Err(Errno::Eexist);
        }
        if self.count >= MAX_SENSORS {
            return Err(Errno::Enospc);
        }
        let slot = self.slots.get_mut(self.count).ok_or(Errno::Enospc)?;
        *slot = Some(SensorEntry {
            id,
            kind,
            reading: 0,
            has_reading: false,
            thresholds,
            alarms: AlarmFlags::default(),
        });
        self.count = self.count.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    /// Looks up a registered sensor by [`SensorId`].
    #[must_use]
    pub fn sensor(&self, id: SensorId) -> Option<&SensorEntry> {
        for idx in 0..self.count {
            if let Some(Some(entry)) = self.slots.get(idx)
                && entry.id == id
            {
                return Some(entry);
            }
        }
        None
    }

    /// Updates a sensor's reading, evaluates thresholds, and latches any triggered alarms.
    pub fn update_reading(&mut self, id: SensorId, reading: i64) -> Result<AlarmFlags, Errno> {
        for idx in 0..self.count {
            if let Some(Some(entry)) = self.slots.get_mut(idx)
                && entry.id == id
            {
                entry.reading = reading;
                entry.has_reading = true;
                if let Some(min) = entry.thresholds.min
                    && reading < min
                {
                    entry.alarms.min_alarm = true;
                }
                if let Some(max) = entry.thresholds.max
                    && reading > max
                {
                    entry.alarms.max_alarm = true;
                }
                if let Some(crit) = entry.thresholds.crit
                    && reading >= crit
                {
                    entry.alarms.crit_alarm = true;
                }
                return Ok(entry.alarms);
            }
        }
        Err(Errno::Enoent)
    }

    /// Clears all latched alarm flags for `id`.
    pub fn clear_alarm(&mut self, id: SensorId) -> Result<(), Errno> {
        for idx in 0..self.count {
            if let Some(Some(entry)) = self.slots.get_mut(idx)
                && entry.id == id
            {
                entry.alarms = AlarmFlags::default();
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    /// Copies all registered sensors into `out`, returning the number written.
    ///
    /// Returns [`Errno::Enospc`] if `out` cannot hold every registered sensor.
    pub fn snapshot(&self, out: &mut [SensorEntry]) -> Result<usize, Errno> {
        if out.len() < self.count {
            return Err(Errno::Enospc);
        }
        for idx in 0..self.count {
            let entry = self
                .slots
                .get(idx)
                .and_then(|s| s.as_ref())
                .copied()
                .ok_or(Errno::Eio)?;
            let dst = out.get_mut(idx).ok_or(Errno::Enospc)?;
            *dst = entry;
        }
        Ok(self.count)
    }

    /// Computes a deterministic FNV-1a digest of all registered sensors and state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.count as u64);
        for idx in 0..self.count {
            if let Some(Some(entry)) = self.slots.get(idx) {
                entry.hash_into(&mut hasher);
            }
        }
        hasher.finish()
    }
}
