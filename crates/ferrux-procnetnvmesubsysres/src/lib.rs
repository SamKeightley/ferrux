//! Deterministic, zero-allocation parser and lookup table for Linux NVMe-oF
//! subsystem-level persistent reservation policy and persist-through-power-loss
//! (PTPL) records.
//!
//! Each data row contains six ASCII whitespace-separated fields:
//! `subnqn nsid pr_type ptpl max_keys state`.
//! An optional header line `SubNQN  Nsid  PrType  Ptpl  MaxKeys  State` is
//! permitted only as the first non-empty line.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`SubsysResTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = ["SubNQN", "Nsid", "PrType", "Ptpl", "MaxKeys", "State"];

/// A single NVMe-oF subsystem-level persistent reservation policy entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubsysResEntry<'a> {
    /// Subsystem NVMe Qualified Name borrowed directly from the input buffer.
    pub subnqn: &'a str,
    /// Namespace identifier.
    pub nsid: u32,
    /// Persistent reservation type token borrowed from the input buffer.
    pub pr_type: &'a str,
    /// Whether persist-through-power-loss (PTPL) is enabled.
    pub ptpl: bool,
    /// Maximum supported reservation keys.
    pub max_keys: u16,
    /// Policy state token borrowed from the input buffer.
    pub state: &'a str,
}

impl SubsysResEntry<'_> {
    const EMPTY: Self = Self {
        subnqn: "",
        nsid: 0,
        pr_type: "",
        ptpl: false,
        max_keys: 0,
        state: "",
    };
}

/// Fixed-capacity, zero-allocation table of [`SubsysResEntry`] records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubsysResTable<'a> {
    entries: [SubsysResEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> SubsysResTable<'a> {
    /// Creates an empty subsystem reservation policy table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [SubsysResEntry::EMPTY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a subsystem-level persistent reservation policy table from `input`.
    ///
    /// Blank lines and `\r\n` line endings are tolerated. An optional header
    /// line (`SubNQN  Nsid  PrType  Ptpl  MaxKeys  State`) is accepted only
    /// as the first non-empty line; duplicate or misplaced headers return
    /// [`Errno::Einval`]. The `ptpl` column accepts `0`/`1`, `false`/`true`,
    /// `no`/`yes`, or `off`/`on` (ASCII case-insensitive). If more than
    /// [`MAX_ENTRIES`] rows are present, [`Errno::Eoverflow`] is returned.
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] for malformed rows, wrong column counts,
    /// invalid boolean/integer tokens, or duplicate/misplaced headers, and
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
    pub fn as_slice(&self) -> &[SubsysResEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, SubsysResEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `subnqn`, if present.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<SubsysResEntry<'a>> {
        self.iter().copied().find(|entry| entry.subnqn == subnqn)
    }

    /// Returns the first entry matching `nsid`, if present.
    #[must_use]
    pub fn find_by_nsid(&self, nsid: u32) -> Option<SubsysResEntry<'a>> {
        self.iter().copied().find(|entry| entry.nsid == nsid)
    }

    /// Returns the first entry matching `pr_type`, if present.
    #[must_use]
    pub fn find_by_pr_type(&self, pr_type: &str) -> Option<SubsysResEntry<'a>> {
        self.iter().copied().find(|entry| entry.pr_type == pr_type)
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

    /// Counts entries matching `pr_type`.
    #[must_use]
    pub fn count_by_pr_type(&self, pr_type: &str) -> usize {
        self.iter().filter(|entry| entry.pr_type == pr_type).count()
    }

    /// Counts entries with persist-through-power-loss (`ptpl`) enabled.
    #[must_use]
    pub fn ptpl_enabled_count(&self) -> usize {
        self.iter().filter(|entry| entry.ptpl).count()
    }
}

impl Default for SubsysResTable<'_> {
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

fn parse_bool(token: &str) -> Result<bool, Errno> {
    if token == "1"
        || token.eq_ignore_ascii_case("true")
        || token.eq_ignore_ascii_case("yes")
        || token.eq_ignore_ascii_case("on")
    {
        Ok(true)
    } else if token == "0"
        || token.eq_ignore_ascii_case("false")
        || token.eq_ignore_ascii_case("no")
        || token.eq_ignore_ascii_case("off")
    {
        Ok(false)
    } else {
        Err(Errno::Einval)
    }
}

fn parse_row(line: &str) -> Result<SubsysResEntry<'_>, Errno> {
    let mut parts = line.split_ascii_whitespace();
    let subnqn = parts.next().ok_or(Errno::Einval)?;
    let nsid_tok = parts.next().ok_or(Errno::Einval)?;
    let pr_type = parts.next().ok_or(Errno::Einval)?;
    let ptpl_tok = parts.next().ok_or(Errno::Einval)?;
    let max_keys_tok = parts.next().ok_or(Errno::Einval)?;
    let state = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let ptpl = parse_bool(ptpl_tok)?;
    let max_keys = max_keys_tok.parse::<u16>().map_err(|_| Errno::Einval)?;

    Ok(SubsysResEntry {
        subnqn,
        nsid,
        pr_type,
        ptpl,
        max_keys,
        state,
    })
}
