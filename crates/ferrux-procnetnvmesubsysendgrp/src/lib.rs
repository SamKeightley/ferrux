//! Deterministic, zero-allocation Linux NVMe-oF subsystem Endurance Group policy table parser.
//!
//! Parses fixed-capacity tables (up to [`MAX_ENTRIES`] rows) containing:
//! `subnqn ctrl_id endgrp_id cap_gb warn_pct state`
//! with an optional first-line header:
//! `SubNQN  Ctrl  EndGrpId  CapGB  WarnPct  State`

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of endurance group policy entries stored in a single [`NvmeSubsysEndGrpTable`].
pub const MAX_ENTRIES: usize = 64;

const COLUMN_COUNT: usize = 6;
const MAX_PERCENT: u8 = 100;

/// A single parsed NVMe-oF subsystem Endurance Group policy entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeSubsysEndGrpEntry<'a> {
    /// NVMe subsystem NQN (borrowed from input).
    pub subnqn: &'a str,
    /// NVMe controller identifier.
    pub ctrl_id: u16,
    /// Endurance group identifier.
    pub endgrp_id: u16,
    /// Configured endurance group capacity in gigabytes.
    pub cap_gb: u64,
    /// Warning threshold percentage (`0..=100`).
    pub warn_pct: u8,
    /// Endurance group policy state label (borrowed from input).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmeSubsysEndGrpEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysEndGrpTable<'a> {
    entries: [NvmeSubsysEndGrpEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> NvmeSubsysEndGrpTable<'a> {
    /// Creates an empty [`NvmeSubsysEndGrpTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [NvmeSubsysEndGrpEntry {
                subnqn: "",
                ctrl_id: 0,
                endgrp_id: 0,
                cap_gb: 0,
                warn_pct: 0,
                state: "",
            }; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a Linux NVMe-oF subsystem Endurance Group policy table from text.
    ///
    /// Accepts an optional first-line header (`SubNQN  Ctrl  EndGrpId  CapGB  WarnPct  State`),
    /// tolerates blank lines and CRLF line endings, validates `warn_pct <= 100`, rejects duplicate
    /// or misplaced headers and malformed rows with [`Errno::Einval`], and rejects inputs
    /// exceeding [`MAX_ENTRIES`] rows with [`Errno::Eoverflow`].
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] on malformed rows, invalid numeric fields, `warn_pct` above 100,
    /// empty string fields, or duplicate/misplaced header lines. Returns [`Errno::Eoverflow`] when
    /// more than [`MAX_ENTRIES`] data rows are present.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let mut table = Self::new();
        let mut seen_non_empty = false;

        for raw_line in input.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            let cols = split_exact_columns(line)?;

            if is_header(&cols) {
                if seen_non_empty {
                    return Err(Errno::Einval);
                }
                seen_non_empty = true;
                continue;
            }

            seen_non_empty = true;

            let entry = parse_entry(&cols)?;
            let Some(slot) = table.entries.get_mut(table.len) else {
                return Err(Errno::Eoverflow);
            };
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

    /// Returns the parsed entries as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[NvmeSubsysEndGrpEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns the entry at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&NvmeSubsysEndGrpEntry<'a>> {
        self.as_slice().get(index)
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmeSubsysEndGrpEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `subnqn`, if any.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&NvmeSubsysEndGrpEntry<'a>> {
        self.as_slice().iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Returns the first entry matching `ctrl_id`, if any.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&NvmeSubsysEndGrpEntry<'a>> {
        self.as_slice()
            .iter()
            .find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Returns the first entry matching `state`, if any.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmeSubsysEndGrpEntry<'a>> {
        self.as_slice().iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.subnqn == subnqn)
            .count()
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.ctrl_id == ctrl_id)
            .count()
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.state == state)
            .count()
    }
}

impl Default for NvmeSubsysEndGrpTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

fn split_exact_columns(line: &str) -> Result<[&str; COLUMN_COUNT], Errno> {
    let mut cols = [""; COLUMN_COUNT];
    let mut iter = line.split_ascii_whitespace();

    for slot in &mut cols {
        let Some(token) = iter.next() else {
            return Err(Errno::Einval);
        };
        *slot = token;
    }

    if iter.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(cols)
}

fn is_header(cols: &[&str; COLUMN_COUNT]) -> bool {
    let [c0, c1, c2, c3, c4, c5] = *cols;
    c0.eq_ignore_ascii_case("SubNQN")
        && c1.eq_ignore_ascii_case("Ctrl")
        && c2.eq_ignore_ascii_case("EndGrpId")
        && c3.eq_ignore_ascii_case("CapGB")
        && c4.eq_ignore_ascii_case("WarnPct")
        && c5.eq_ignore_ascii_case("State")
}

fn parse_percent(raw: &str) -> Result<u8, Errno> {
    let value = raw.parse::<u8>().map_err(|_| Errno::Einval)?;
    if value > MAX_PERCENT {
        return Err(Errno::Einval);
    }
    Ok(value)
}

fn parse_entry<'a>(cols: &[&'a str; COLUMN_COUNT]) -> Result<NvmeSubsysEndGrpEntry<'a>, Errno> {
    let [
        subnqn_raw,
        ctrl_raw,
        endgrp_raw,
        cap_gb_raw,
        warn_pct_raw,
        state_raw,
    ] = *cols;

    if subnqn_raw.is_empty() || state_raw.is_empty() {
        return Err(Errno::Einval);
    }

    let ctrl_id = ctrl_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let endgrp_id = endgrp_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let cap_gb = cap_gb_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let warn_pct = parse_percent(warn_pct_raw)?;

    Ok(NvmeSubsysEndGrpEntry {
        subnqn: subnqn_raw,
        ctrl_id,
        endgrp_id,
        cap_gb,
        warn_pct,
        state: state_raw,
    })
}
