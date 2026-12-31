//! Deterministic, zero-allocation parser and lookup table for Linux NVMe-oF
//! host Verify command counter and mismatch records.
//!
//! Each data row contains six ASCII whitespace-separated fields:
//! `hostnqn nsid verify_ops blocks_checked mismatches state`.
//! An optional header line `HostNQN  Nsid  VerifyOps  Blocks  Mismatches  State`
//! is permitted only as the first non-empty line.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`HostVerifyTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = [
    "HostNQN",
    "Nsid",
    "VerifyOps",
    "Blocks",
    "Mismatches",
    "State",
];

/// A single NVMe-oF host Verify command counter and mismatch entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostVerifyEntry<'a> {
    /// Host NVMe Qualified Name borrowed directly from the input buffer.
    pub hostnqn: &'a str,
    /// Namespace identifier.
    pub nsid: u32,
    /// Cumulative Verify operations executed.
    pub verify_ops: u64,
    /// Cumulative blocks checked.
    pub blocks_checked: u64,
    /// Cumulative verification mismatches detected.
    pub mismatches: u64,
    /// Entry state token borrowed directly from the input buffer.
    pub state: &'a str,
}

impl HostVerifyEntry<'_> {
    const EMPTY: Self = Self {
        hostnqn: "",
        nsid: 0,
        verify_ops: 0,
        blocks_checked: 0,
        mismatches: 0,
        state: "",
    };
}

/// Fixed-capacity, zero-allocation table of [`HostVerifyEntry`] records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostVerifyTable<'a> {
    entries: [HostVerifyEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> HostVerifyTable<'a> {
    /// Creates an empty host Verify table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [HostVerifyEntry::EMPTY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a host Verify counter table from `input`.
    ///
    /// Blank lines and `\r\n` line endings are tolerated. An optional header
    /// line (`HostNQN  Nsid  VerifyOps  Blocks  Mismatches  State`) is accepted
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
    pub fn as_slice(&self) -> &[HostVerifyEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, HostVerifyEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `hostnqn`, if present.
    #[must_use]
    pub fn find_by_hostnqn(&self, hostnqn: &str) -> Option<HostVerifyEntry<'a>> {
        self.iter().copied().find(|entry| entry.hostnqn == hostnqn)
    }

    /// Returns the first entry matching `nsid`, if present.
    #[must_use]
    pub fn find_by_nsid(&self, nsid: u32) -> Option<HostVerifyEntry<'a>> {
        self.iter().copied().find(|entry| entry.nsid == nsid)
    }

    /// Returns the first entry matching `state`, if present.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<HostVerifyEntry<'a>> {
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

    /// Returns the saturating sum of `verify_ops` across all entries.
    #[must_use]
    pub fn total_verify_ops(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.iter() {
            total = total.saturating_add(entry.verify_ops);
        }
        total
    }

    /// Returns the saturating sum of `blocks_checked` across all entries.
    #[must_use]
    pub fn total_blocks_checked(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.iter() {
            total = total.saturating_add(entry.blocks_checked);
        }
        total
    }

    /// Returns the saturating sum of `mismatches` across all entries.
    #[must_use]
    pub fn total_mismatches(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.iter() {
            total = total.saturating_add(entry.mismatches);
        }
        total
    }
}

impl Default for HostVerifyTable<'_> {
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

fn parse_row(line: &str) -> Result<HostVerifyEntry<'_>, Errno> {
    let mut parts = line.split_ascii_whitespace();
    let hostnqn = parts.next().ok_or(Errno::Einval)?;
    let nsid_tok = parts.next().ok_or(Errno::Einval)?;
    let verify_tok = parts.next().ok_or(Errno::Einval)?;
    let blocks_tok = parts.next().ok_or(Errno::Einval)?;
    let mismatches_tok = parts.next().ok_or(Errno::Einval)?;
    let state = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let verify_ops = verify_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let blocks_checked = blocks_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let mismatches = mismatches_tok.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(HostVerifyEntry {
        hostnqn,
        nsid,
        verify_ops,
        blocks_checked,
        mismatches,
        state,
    })
}
