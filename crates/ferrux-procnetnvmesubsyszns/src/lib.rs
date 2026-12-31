//! Deterministic, zero-allocation parser and lookup table for Linux NVMe-oF
//! subsystem-level Zoned Namespaces (ZNS) zone capacity and max-open /
//! max-active policy records.
//!
//! Each data row contains six ASCII whitespace-separated fields:
//! `subnqn nsid zone_cap_kb max_open max_active state`.
//! An optional header line `SubNQN  Nsid  ZoneCapKB  MaxOpen  MaxActive  State`
//! is permitted only as the first non-empty line.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`SubsysZnsTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = [
    "SubNQN",
    "Nsid",
    "ZoneCapKB",
    "MaxOpen",
    "MaxActive",
    "State",
];

/// A single NVMe-oF subsystem-level ZNS zone capacity and policy entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubsysZnsEntry<'a> {
    /// Subsystem NVMe Qualified Name borrowed directly from the input buffer.
    pub subnqn: &'a str,
    /// Namespace identifier.
    pub nsid: u32,
    /// Zone capacity in kibibytes.
    pub zone_cap_kb: u64,
    /// Maximum concurrently open zones allowed.
    pub max_open: u32,
    /// Maximum concurrently active zones allowed.
    pub max_active: u32,
    /// Policy state token borrowed directly from the input buffer.
    pub state: &'a str,
}

impl SubsysZnsEntry<'_> {
    const EMPTY: Self = Self {
        subnqn: "",
        nsid: 0,
        zone_cap_kb: 0,
        max_open: 0,
        max_active: 0,
        state: "",
    };
}

/// Fixed-capacity, zero-allocation table of [`SubsysZnsEntry`] records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubsysZnsTable<'a> {
    entries: [SubsysZnsEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> SubsysZnsTable<'a> {
    /// Creates an empty subsystem-level ZNS policy table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [SubsysZnsEntry::EMPTY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a subsystem-level ZNS policy table from `input`.
    ///
    /// Blank lines and `\r\n` line endings are tolerated. An optional header
    /// line (`SubNQN  Nsid  ZoneCapKB  MaxOpen  MaxActive  State`) is accepted
    /// only as the first non-empty line; duplicate or misplaced headers return
    /// [`Errno::Einval`]. If more than [`MAX_ENTRIES`] rows are present,
    /// [`Errno::Eoverflow`] is returned.
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] for malformed rows, wrong column counts,
    /// integer parse failures, or duplicate/misplaced headers, and
    /// [`Errno::Eoverflow`] when the row count exceeds [`MAX_ENTRIES`].
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let mut table = Self::new();
        let mut saw_non_empty = false;

        for raw_line in input.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim_ascii();
            if line.is_empty() {
                continue;
            }

            if is_header_line(line) {
                if saw_non_empty {
                    return Err(Errno::Einval);
                }
                saw_non_empty = true;
                continue;
            }

            saw_non_empty = true;
            let entry = parse_row(line)?;
            let slot = table.entries.get_mut(table.len).ok_or(Errno::Eoverflow)?;
            *slot = entry;
            table.len = table.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        }

        Ok(table)
    }

    /// Returns the number of parsed entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the table contains no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the parsed entries as a slice in input order.
    #[must_use]
    pub fn as_slice(&self) -> &[SubsysZnsEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, SubsysZnsEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `subnqn`, if present.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<SubsysZnsEntry<'a>> {
        self.iter().copied().find(|entry| entry.subnqn == subnqn)
    }

    /// Returns the first entry matching `nsid`, if present.
    #[must_use]
    pub fn find_by_nsid(&self, nsid: u32) -> Option<SubsysZnsEntry<'a>> {
        self.iter().copied().find(|entry| entry.nsid == nsid)
    }

    /// Returns the first entry matching `state`, if present.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<SubsysZnsEntry<'a>> {
        self.iter().copied().find(|entry| entry.state == state)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        self.iter().filter(|entry| entry.subnqn == subnqn).count()
    }

    /// Counts entries matching `nsid`.
    #[must_use]
    pub fn count_by_nsid(&self, nsid: u32) -> usize {
        self.iter().filter(|entry| entry.nsid == nsid).count()
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.iter().filter(|entry| entry.state == state).count()
    }

    /// Returns the saturating sum of `zone_cap_kb` across all entries.
    #[must_use]
    pub fn total_zone_cap_kb(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.iter() {
            total = total.saturating_add(entry.zone_cap_kb);
        }
        total
    }
}

impl Default for SubsysZnsTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

fn is_header_line(line: &str) -> bool {
    let mut parts = line.split_ascii_whitespace();
    for expected in HEADER_TOKENS {
        if parts.next() != Some(expected) {
            return false;
        }
    }
    parts.next().is_none()
}

fn parse_row(line: &str) -> Result<SubsysZnsEntry<'_>, Errno> {
    let mut parts = line.split_ascii_whitespace();
    let subnqn = parts.next().ok_or(Errno::Einval)?;
    let nsid_tok = parts.next().ok_or(Errno::Einval)?;
    let zone_cap_tok = parts.next().ok_or(Errno::Einval)?;
    let max_open_tok = parts.next().ok_or(Errno::Einval)?;
    let max_active_tok = parts.next().ok_or(Errno::Einval)?;
    let state = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let zone_cap_kb = zone_cap_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let max_open = max_open_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let max_active = max_active_tok.parse::<u32>().map_err(|_| Errno::Einval)?;

    Ok(SubsysZnsEntry {
        subnqn,
        nsid,
        zone_cap_kb,
        max_open,
        max_active,
        state,
    })
}
