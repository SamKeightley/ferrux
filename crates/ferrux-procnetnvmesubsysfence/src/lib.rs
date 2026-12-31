//! Deterministic, zero-allocation parser and lookup table for Linux NVMe-oF
//! subsystem-level I/O fencing policy and quorum epoch records.
//!
//! Each data row contains six ASCII whitespace-separated fields:
//! `subnqn min_epoch quorum_req fenced_hosts grace_ms state`.
//! An optional header line `SubNQN  MinEpoch  Quorum  Fenced  GraceMs  State`
//! is permitted only as the first non-empty line.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`SubsysFenceTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = ["SubNQN", "MinEpoch", "Quorum", "Fenced", "GraceMs", "State"];

/// A single NVMe-oF subsystem-level I/O fencing policy and quorum epoch entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubsysFenceEntry<'a> {
    /// Subsystem NVMe Qualified Name borrowed directly from the input buffer.
    pub subnqn: &'a str,
    /// Minimum accepted fencing epoch (parsed from decimal or `0x`/`0X` hex).
    pub min_epoch: u64,
    /// Whether quorum confirmation is required before fencing.
    pub quorum_req: bool,
    /// Number of currently fenced hosts in this subsystem.
    pub fenced_hosts: u16,
    /// Grace period in milliseconds before fencing triggers.
    pub grace_ms: u32,
    /// Policy state token borrowed directly from the input buffer.
    pub state: &'a str,
}

impl SubsysFenceEntry<'_> {
    const EMPTY: Self = Self {
        subnqn: "",
        min_epoch: 0,
        quorum_req: false,
        fenced_hosts: 0,
        grace_ms: 0,
        state: "",
    };
}

/// Fixed-capacity, zero-allocation table of [`SubsysFenceEntry`] records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubsysFenceTable<'a> {
    entries: [SubsysFenceEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> SubsysFenceTable<'a> {
    /// Creates an empty subsystem fencing policy table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [SubsysFenceEntry::EMPTY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a subsystem-level I/O fencing policy table from `input`.
    ///
    /// Blank lines and `\r\n` line endings are tolerated. An optional header
    /// line (`SubNQN  MinEpoch  Quorum  Fenced  GraceMs  State`) is accepted
    /// only as the first non-empty line; duplicate or misplaced headers return
    /// [`Errno::Einval`]. The `min_epoch` column accepts decimal or `0x`/`0X`-
    /// prefixed hexadecimal `u64` values, and `quorum_req` accepts `0`/`1`,
    /// `false`/`true`, `no`/`yes`, or `off`/`on` (ASCII case-insensitive). If
    /// more than [`MAX_ENTRIES`] rows are present, [`Errno::Eoverflow`] is
    /// returned.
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
    pub fn as_slice(&self) -> &[SubsysFenceEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, SubsysFenceEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `subnqn`, if present.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<SubsysFenceEntry<'a>> {
        self.iter().copied().find(|entry| entry.subnqn == subnqn)
    }

    /// Returns the first entry matching `quorum_req`, if present.
    #[must_use]
    pub fn find_by_quorum_req(&self, quorum_req: bool) -> Option<SubsysFenceEntry<'a>> {
        self.iter()
            .copied()
            .find(|entry| entry.quorum_req == quorum_req)
    }

    /// Returns the first entry matching `state`, if present.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<SubsysFenceEntry<'a>> {
        self.iter().copied().find(|entry| entry.state == state)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        self.iter().filter(|entry| entry.subnqn == subnqn).count()
    }

    /// Counts entries matching `quorum_req`.
    #[must_use]
    pub fn count_by_quorum_req(&self, quorum_req: bool) -> usize {
        self.iter()
            .filter(|entry| entry.quorum_req == quorum_req)
            .count()
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.iter().filter(|entry| entry.state == state).count()
    }

    /// Returns the saturating sum of `fenced_hosts` across all entries.
    #[must_use]
    pub fn total_fenced_hosts(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.iter() {
            total = total.saturating_add(u64::from(entry.fenced_hosts));
        }
        total
    }
}

impl Default for SubsysFenceTable<'_> {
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

fn parse_u64_dec_or_hex(token: &str) -> Result<u64, Errno> {
    if let Some(hex) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        if hex.is_empty() {
            return Err(Errno::Einval);
        }
        u64::from_str_radix(hex, 16).map_err(|_| Errno::Einval)
    } else {
        token.parse::<u64>().map_err(|_| Errno::Einval)
    }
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

fn parse_row(line: &str) -> Result<SubsysFenceEntry<'_>, Errno> {
    let mut parts = line.split_ascii_whitespace();
    let subnqn = parts.next().ok_or(Errno::Einval)?;
    let epoch_tok = parts.next().ok_or(Errno::Einval)?;
    let quorum_tok = parts.next().ok_or(Errno::Einval)?;
    let fenced_tok = parts.next().ok_or(Errno::Einval)?;
    let grace_tok = parts.next().ok_or(Errno::Einval)?;
    let state = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }

    let min_epoch = parse_u64_dec_or_hex(epoch_tok)?;
    let quorum_req = parse_bool(quorum_tok)?;
    let fenced_hosts = fenced_tok.parse::<u16>().map_err(|_| Errno::Einval)?;
    let grace_ms = grace_tok.parse::<u32>().map_err(|_| Errno::Einval)?;

    Ok(SubsysFenceEntry {
        subnqn,
        min_epoch,
        quorum_req,
        fenced_hosts,
        grace_ms,
        state,
    })
}
