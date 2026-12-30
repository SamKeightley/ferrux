//! Deterministic, fixed-capacity Linux device-mapper (`dm`) block target mapper.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - [`TargetKind`]: `Linear`, `Striped`, `Zero`, and `Error` targets.
//! - [`DmTable`]: contiguous, non-overlapping sector range validation and lookup.
//! - [`DmDevice`]: `load_table`, `suspend`, `resume` (atomic swap of inactive
//!   table to active), `map_sector`, and deterministic [`DmDevice::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default maximum number of targets per [`DmTable`].
pub const DEFAULT_MAX_TARGETS: usize = 16;
/// Maximum number of underlying devices per `Striped` target.
pub const MAX_STRIPE_DEVS: usize = 8;

/// Underlying block device identifier.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevId(pub u32);

/// One leg (device + base sector offset) of a `Striped` target.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct StripeLeg {
    pub dev: DevId,
    pub start_sector: u64,
}

/// Device-mapper target mapping kind.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TargetKind {
    /// Maps logical sectors linearly onto `dev` starting at `start_sector`.
    Linear { dev: DevId, start_sector: u64 },
    /// Stripes logical sectors across `dev_count` devices in `chunk_sectors`-sized chunks.
    Striped {
        devs: [Option<StripeLeg>; MAX_STRIPE_DEVS],
        dev_count: usize,
        chunk_sectors: u64,
    },
    /// Always reads zeros and discards writes.
    Zero,
    /// Always returns an I/O error.
    Error,
}

impl TargetKind {
    /// Constructs a validated `Striped` target from a slice of [`StripeLeg`]s.
    pub fn striped(legs: &[StripeLeg], chunk_sectors: u64) -> Result<Self, Errno> {
        if legs.is_empty() || legs.len() > MAX_STRIPE_DEVS || chunk_sectors == 0 {
            return Err(Errno::Einval);
        }
        let mut devs = [None; MAX_STRIPE_DEVS];
        for (idx, &leg) in legs.iter().enumerate() {
            let slot = devs.get_mut(idx).ok_or(Errno::Einval)?;
            *slot = Some(leg);
        }
        Ok(Self::Striped {
            devs,
            dev_count: legs.len(),
            chunk_sectors,
        })
    }

    fn validate(&self) -> Result<(), Errno> {
        if let Self::Striped {
            devs,
            dev_count,
            chunk_sectors,
        } = self
        {
            if *dev_count == 0 || *dev_count > MAX_STRIPE_DEVS || *chunk_sectors == 0 {
                return Err(Errno::Einval);
            }
            for idx in 0..*dev_count {
                let slot = devs.get(idx).ok_or(Errno::Einval)?;
                if slot.is_none() {
                    return Err(Errno::Einval);
                }
            }
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        match self {
            Self::Linear { dev, start_sector } => {
                hasher.write_bytes(&[0]);
                hasher.write_u32(dev.0);
                hasher.write_u64(*start_sector);
            }
            Self::Striped {
                devs,
                dev_count,
                chunk_sectors,
            } => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(*dev_count as u64);
                hasher.write_u64(*chunk_sectors);
                for idx in 0..*dev_count {
                    if let Some(Some(leg)) = devs.get(idx) {
                        hasher.write_u32(leg.dev.0);
                        hasher.write_u64(leg.start_sector);
                    }
                }
            }
            Self::Zero => {
                hasher.write_bytes(&[2]);
            }
            Self::Error => {
                hasher.write_bytes(&[3]);
            }
        }
    }
}

/// One sector-range entry in a [`DmTable`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DmTarget {
    pub start: u64,
    pub len: u64,
    pub kind: TargetKind,
}

impl DmTarget {
    /// Returns the exclusive end sector (`start + len`), checking overflow.
    pub fn end(&self) -> Result<u64, Errno> {
        self.start.checked_add(self.len).ok_or(Errno::Eoverflow)
    }

    fn validate(&self) -> Result<u64, Errno> {
        if self.len == 0 {
            return Err(Errno::Einval);
        }
        self.kind.validate()?;
        self.end()
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.start);
        hasher.write_u64(self.len);
        self.kind.hash_into(hasher);
    }
}

/// Result of mapping a logical sector through an active [`DmTable`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum MapOutcome {
    /// Sector mapped to a physical `(dev, physical_sector)` pair.
    Mapped { dev: DevId, physical_sector: u64 },
    /// Sector backed by a `Zero` target.
    Zero,
    /// Sector backed by an `Error` target.
    Error,
}

/// Validated, contiguous, non-overlapping table of device-mapper targets.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DmTable<const MAX_TARGETS: usize = DEFAULT_MAX_TARGETS> {
    targets: [Option<DmTarget>; MAX_TARGETS],
    count: usize,
    total_sectors: u64,
}

impl<const MAX_TARGETS: usize> DmTable<MAX_TARGETS> {
    /// Builds a validated table from `entries`.
    ///
    /// Entries must start at sector `0`, be strictly contiguous and
    /// non-overlapping (`entry.start == previous_end`), and contain at most
    /// `MAX_TARGETS` items.
    pub fn from_targets(entries: &[DmTarget]) -> Result<Self, Errno> {
        if entries.is_empty() {
            return Err(Errno::Einval);
        }
        if entries.len() > MAX_TARGETS {
            return Err(Errno::Enospc);
        }
        let mut targets = [None; MAX_TARGETS];
        let mut expected_start: u64 = 0;

        for (idx, &entry) in entries.iter().enumerate() {
            if entry.start != expected_start {
                return Err(Errno::Einval);
            }
            let end = entry.validate()?;
            let slot = targets.get_mut(idx).ok_or(Errno::Enospc)?;
            *slot = Some(entry);
            expected_start = end;
        }

        Ok(Self {
            targets,
            count: entries.len(),
            total_sectors: expected_start,
        })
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
    pub const fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    /// Maps a logical `sector` to a [`MapOutcome`], returning [`Errno::Enxio`] if out of bounds.
    pub fn lookup(&self, sector: u64) -> Result<MapOutcome, Errno> {
        if sector >= self.total_sectors {
            return Err(Errno::Enxio);
        }
        for idx in 0..self.count {
            let target = match self.targets.get(idx).copied().flatten() {
                Some(t) => t,
                None => return Err(Errno::Eio),
            };
            let end = target.end()?;
            if sector >= target.start && sector < end {
                let rel = sector.checked_sub(target.start).ok_or(Errno::Eoverflow)?;
                return match target.kind {
                    TargetKind::Linear { dev, start_sector } => {
                        let physical_sector =
                            start_sector.checked_add(rel).ok_or(Errno::Eoverflow)?;
                        Ok(MapOutcome::Mapped {
                            dev,
                            physical_sector,
                        })
                    }
                    TargetKind::Striped {
                        devs,
                        dev_count,
                        chunk_sectors,
                    } => {
                        let dev_count_u64 = u64::try_from(dev_count).map_err(|_| Errno::Eoverflow)?;
                        let stripe_idx = rel.checked_div(chunk_sectors).ok_or(Errno::Einval)?;
                        let offset_in_chunk =
                            rel.checked_rem(chunk_sectors).ok_or(Errno::Einval)?;
                        let leg_u64 = stripe_idx.checked_rem(dev_count_u64).ok_or(Errno::Einval)?;
                        let leg_idx = usize::try_from(leg_u64).map_err(|_| Errno::Eoverflow)?;
                        let stripe_row = stripe_idx.checked_div(dev_count_u64).ok_or(Errno::Einval)?;
                        let leg = devs
                            .get(leg_idx)
                            .copied()
                            .flatten()
                            .ok_or(Errno::Eio)?;
                        let row_sector = stripe_row
                            .checked_mul(chunk_sectors)
                            .ok_or(Errno::Eoverflow)?;
                        let physical_sector = leg
                            .start_sector
                            .checked_add(row_sector)
                            .ok_or(Errno::Eoverflow)?
                            .checked_add(offset_in_chunk)
                            .ok_or(Errno::Eoverflow)?;
                        Ok(MapOutcome::Mapped {
                            dev: leg.dev,
                            physical_sector,
                        })
                    }
                    TargetKind::Zero => Ok(MapOutcome::Zero),
                    TargetKind::Error => Ok(MapOutcome::Error),
                };
            }
        }
        Err(Errno::Enxio)
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.count as u64);
        hasher.write_u64(self.total_sectors);
        for idx in 0..self.count {
            if let Some(Some(t)) = self.targets.get(idx) {
                t.hash_into(hasher);
            }
        }
    }
}

/// Deterministic device-mapper device supporting active/inactive table swap.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DmDevice<const MAX_TARGETS: usize = DEFAULT_MAX_TARGETS> {
    id: u32,
    active: Option<DmTable<MAX_TARGETS>>,
    inactive: Option<DmTable<MAX_TARGETS>>,
    suspended: bool,
}

impl<const MAX_TARGETS: usize> DmDevice<MAX_TARGETS> {
    /// Creates a new device-mapper node with no loaded table.
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self {
            id,
            active: None,
            inactive: None,
            suspended: false,
        }
    }

    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    #[must_use]
    pub const fn is_suspended(&self) -> bool {
        self.suspended
    }

    #[must_use]
    pub const fn active_table(&self) -> Option<&DmTable<MAX_TARGETS>> {
        self.active.as_ref()
    }

    #[must_use]
    pub const fn inactive_table(&self) -> Option<&DmTable<MAX_TARGETS>> {
        self.inactive.as_ref()
    }

    /// Validates and stages a new inactive target table without modifying the active table.
    pub fn load_table(&mut self, entries: &[DmTarget]) -> Result<(), Errno> {
        let table = DmTable::from_targets(entries)?;
        self.inactive = Some(table);
        Ok(())
    }

    /// Suspends I/O mapping on this device.
    pub fn suspend(&mut self) -> Result<(), Errno> {
        self.suspended = true;
        Ok(())
    }

    /// Resumes the device, atomically swapping any staged inactive table into active.
    ///
    /// Returns `Ok(true)` if an inactive table was promoted, or `Ok(false)` if
    /// the previous active table remained in place.
    pub fn resume(&mut self) -> Result<bool, Errno> {
        let swapped = if let Some(next) = self.inactive.take() {
            self.active = Some(next);
            true
        } else {
            false
        };
        self.suspended = false;
        Ok(swapped)
    }

    /// Maps a logical sector through the active table.
    ///
    /// Returns [`Errno::Eagain`] while suspended, or [`Errno::Enxio`] if no
    /// active table is loaded or `sector` is out of range.
    pub fn map_sector(&self, sector: u64) -> Result<MapOutcome, Errno> {
        if self.suspended {
            return Err(Errno::Eagain);
        }
        let table = self.active.as_ref().ok_or(Errno::Enxio)?;
        table.lookup(sector)
    }

    /// Computes a deterministic FNV-1a digest of the device and both tables.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.id);
        hasher.write_bytes(&[u8::from(self.suspended)]);
        match &self.active {
            Some(t) => {
                hasher.write_bytes(&[1]);
                t.hash_into(&mut hasher);
            }
            None => hasher.write_bytes(&[0]),
        }
        match &self.inactive {
            Some(t) => {
                hasher.write_bytes(&[1]);
                t.hash_into(&mut hasher);
            }
            None => hasher.write_bytes(&[0]),
        }
        hasher.finish()
    }
}
