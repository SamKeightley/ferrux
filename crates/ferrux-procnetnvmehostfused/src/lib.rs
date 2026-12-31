//! Deterministic, zero-allocation parser and lookup table for Linux NVMe-oF
//! host fused compare-and-write counter and miscompare records.
//!
//! Each data row contains six ASCII whitespace-separated fields:
//! `hostnqn nsid fused_ops matched miscompares state`.
//! An optional header line `HostNQN  Nsid  FusedOps  Matched  Miscompares  State`
//! is permitted only as the first non-empty line.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`HostFusedTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = [
    "HostNQN",
    "Nsid",
    "FusedOps",
    "Matched",
    "Miscompares",
    "State",
];

/// A single NVMe-oF host fused compare-and-write counter and miscompare entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostFusedEntry<'a> {
    /// Host NVMe Qualified Name borrowed directly from the input buffer.
    pub hostnqn: &'a str,
    /// Namespace identifier.
    pub nsid: u32,
    /// Cumulative fused compare-and-write operations executed.
    pub fused_ops: u64,
    /// Cumulative compare operations that matched.
    pub matched: u64,
    /// Cumulative compare operations that miscompared.
    pub miscompares: u64,
    /// Entry state token borrowed directly from the input buffer.
    pub state: &'a str,
}

impl HostFusedEntry<'_> {
    const EMPTY: Self = Self {
        hostnqn: "",
        nsid: 0,
        fused_ops: 0,
        matched: 0,
        miscompares: 0,
        state: "",
    };
}

/// Fixed-capacity, zero-allocation table of [`HostFusedEntry`] records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostFusedTable<'a> {
    entries: [HostFusedEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> HostFusedTable<'a> {
    /// Creates an empty host fused compare-and-write table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [HostFusedEntry::EMPTY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a host fused compare-and-write table from `input`.
    ///
    /// Blank lines and `\r\n` line endings are tolerated. An optional header
    /// line (`HostNQN  Nsid  FusedOps  Matched  Miscompares  State`) is
    /// accepted only as the first non-empty line; duplicate or misplaced
    /// headers return [`Errno::Einval`]. If more than [`MAX_ENTRIES`] rows are
    /// present, [`Errno::Eoverflow`] is returned.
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
    pub fn as_slice(&self) -> &[HostFusedEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, HostFusedEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `hostnqn`, if present.
    #[must_use]
    pub fn find_by_hostnqn(&self, hostnqn: &str) -> Option<HostFusedEntry<'a>> {
        self.iter().copied().find(|entry| entry.hostnqn == hostnqn)
    }

    /// Returns the first entry matching `nsid`, if present.
    #[must_use]
    pub fn find_by_nsid(&self, nsid: u32) -> Option<HostFusedEntry<'a>> {
        self.iter().copied().find(|entry| entry.nsid == nsid)
    }

    /// Returns the first entry matching `state`, if present.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<HostFusedEntry<'a>> {
        self.iter().copied().find(|entry| entry.state == state)
    }

    /// Counts entries matching `hostnqn`.
    #[must_use]
    pub fn count_by_hostnqn(&self, hostnqn: &str) -> usize {
        self.iter().filter(|entry| entry.hostnqn == hostnqn).count()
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

    /// Returns the saturating sum of `fused_ops` across all entries.
    #[must_use]
    pub fn total_fused_ops(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.iter() {
            total = total.saturating_add(entry.fused_ops);
        }
        total
    }

    /// Returns the saturating sum of `matched` across all entries.
    #[must_use]
    pub fn total_matched(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.iter() {
            total = total.saturating_add(entry.matched);
        }
        total
    }

    /// Returns the saturating sum of `miscompares` across all entries.
    #[must_use]
    pub fn total_miscompares(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.iter() {
            total = total.saturating_add(entry.miscompares);
        }
        total
    }
}

impl Default for HostFusedTable<'_> {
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

fn parse_row(line: &str) -> Result<HostFusedEntry<'_>, Errno> {
    let mut parts = line.split_ascii_whitespace();
    let hostnqn = parts.next().ok_or(Errno::Einval)?;
    let nsid_tok = parts.next().ok_or(Errno::Einval)?;
    let fused_tok = parts.next().ok_or(Errno::Einval)?;
    let matched_tok = parts.next().ok_or(Errno::Einval)?;
    let miscompares_tok = parts.next().ok_or(Errno::Einval)?;
    let state = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let fused_ops = fused_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let matched = matched_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let miscompares = miscompares_tok.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(HostFusedEntry {
        hostnqn,
        nsid,
        fused_ops,
        matched,
        miscompares,
        state,
    })
}
