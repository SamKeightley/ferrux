#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default fixed capacity of an [`OppTable`].
pub const DEFAULT_OPP_CAPACITY: usize = 32;

/// Single Linux Operating Performance Point (frequency/voltage pair and flags).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct OppEntry {
    pub rate_hz: u64,
    pub voltage_uv: u32,
    pub turbo: bool,
    pub suspend: bool,
    pub enabled: bool,
}

impl OppEntry {
    /// Constructs a new enabled non-turbo, non-suspend OPP entry.
    #[must_use]
    pub const fn new(rate_hz: u64, voltage_uv: u32) -> Self {
        Self {
            rate_hz,
            voltage_uv,
            turbo: false,
            suspend: false,
            enabled: true,
        }
    }

    /// Deterministically hashes all fields of this entry.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.rate_hz);
        hasher.write_u32(self.voltage_uv);
        hasher.write_bytes(&[
            u8::from(self.turbo),
            u8::from(self.suspend),
            u8::from(self.enabled),
        ]);
    }
}

/// Deterministic, fixed-capacity OPP table kept sorted ascending by `rate_hz`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OppTable<const N: usize = DEFAULT_OPP_CAPACITY> {
    entries: [Option<OppEntry>; N],
    len: usize,
}

impl<const N: usize> Default for OppTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> OppTable<N> {
    /// Creates an empty OPP table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            len: 0,
        }
    }

    /// Returns the number of stored OPP entries (enabled or disabled).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the table stores no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed maximum number of entries.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Inserts `entry` keeping the table sorted by `rate_hz` ascending.
    ///
    /// Returns:
    /// - `Err(Errno::Einval)` if `rate_hz == 0` or `voltage_uv == 0`.
    /// - `Err(Errno::Eexist)` if an entry with the same `rate_hz` already exists.
    /// - `Err(Errno::Enospc)` if the table is at capacity `N`.
    pub fn add(&mut self, entry: OppEntry) -> Result<(), Errno> {
        if entry.rate_hz == 0 || entry.voltage_uv == 0 {
            return Err(Errno::Einval);
        }

        let mut insert_idx = self.len;
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(existing)) = self.entries.get(idx) {
                if existing.rate_hz == entry.rate_hz {
                    return Err(Errno::Eexist);
                }
                if insert_idx == self.len && existing.rate_hz > entry.rate_hz {
                    insert_idx = idx;
                }
            }
            idx = idx.saturating_add(1);
        }

        if self.len >= N {
            return Err(Errno::Enospc);
        }

        let mut shift = self.len;
        while shift > insert_idx {
            let prev_idx = shift.saturating_sub(1);
            let prev = self.entries.get(prev_idx).copied().flatten();
            if let Some(slot) = self.entries.get_mut(shift) {
                *slot = prev;
            }
            shift = prev_idx;
        }

        if let Some(slot) = self.entries.get_mut(insert_idx) {
            *slot = Some(entry);
        }
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Finds an enabled entry matching `rate_hz` exactly.
    #[must_use]
    pub fn find_exact(&self, rate_hz: u64) -> Option<OppEntry> {
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(entry)) = self.entries.get(idx)
                && entry.rate_hz == rate_hz
            {
                return entry.enabled.then_some(*entry);
            }
            idx = idx.saturating_add(1);
        }
        None
    }

    /// Finds the smallest enabled entry with `entry.rate_hz >= rate_hz`.
    #[must_use]
    pub fn find_ceil(&self, rate_hz: u64) -> Option<OppEntry> {
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(entry)) = self.entries.get(idx)
                && entry.enabled
                && entry.rate_hz >= rate_hz
            {
                return Some(*entry);
            }
            idx = idx.saturating_add(1);
        }
        None
    }

    /// Finds the largest enabled entry with `entry.rate_hz <= rate_hz`.
    #[must_use]
    pub fn find_floor(&self, rate_hz: u64) -> Option<OppEntry> {
        let mut best: Option<OppEntry> = None;
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(entry)) = self.entries.get(idx) {
                if entry.rate_hz > rate_hz {
                    break;
                }
                if entry.enabled {
                    best = Some(*entry);
                }
            }
            idx = idx.saturating_add(1);
        }
        best
    }

    /// Enables or disables the entry at `rate_hz`, returning `Errno::Enoent` if missing.
    pub fn set_enabled(&mut self, rate_hz: u64, enabled: bool) -> Result<(), Errno> {
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(entry)) = self.entries.get_mut(idx)
                && entry.rate_hz == rate_hz
            {
                entry.enabled = enabled;
                return Ok(());
            }
            idx = idx.saturating_add(1);
        }
        Err(Errno::Enoent)
    }

    /// Removes and returns the entry at `rate_hz`, returning `Errno::Enoent` if missing.
    pub fn remove(&mut self, rate_hz: u64) -> Result<OppEntry, Errno> {
        let mut found: Option<(usize, OppEntry)> = None;
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(entry)) = self.entries.get(idx)
                && entry.rate_hz == rate_hz
            {
                found = Some((idx, *entry));
                break;
            }
            idx = idx.saturating_add(1);
        }

        let Some((pos, removed)) = found else {
            return Err(Errno::Enoent);
        };

        let last = self.len.saturating_sub(1);
        let mut shift = pos;
        while shift < last {
            let next_idx = shift.saturating_add(1);
            let next_val = self.entries.get(next_idx).copied().flatten();
            if let Some(slot) = self.entries.get_mut(shift) {
                *slot = next_val;
            }
            shift = next_idx;
        }
        if let Some(slot) = self.entries.get_mut(last) {
            *slot = None;
        }
        self.len = last;
        Ok(removed)
    }

    /// Deterministically hashes the table length and every stored entry in sorted order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(entry)) = self.entries.get(idx) {
                entry.hash_state(hasher);
            }
            idx = idx.saturating_add(1);
        }
    }
}
