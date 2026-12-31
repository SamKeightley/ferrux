//! Zero-allocation parser for Linux NVMe-oF controller Flexible Data Placement (FDP) tables.
//!
//! Expected row format (whitespace-delimited, optional first-line header):
//!
//! ```text
//! Ctrl   EndGrpId  ReclaimGroups  Handles  MediaBytes   State
//! nvme0  1         16             64       10737418240  enabled
//! ```

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a parsed [`CtrlFdpTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_COLS: [&str; 6] = [
    "ctrl",
    "endgrpid",
    "reclaimgroups",
    "handles",
    "mediabytes",
    "state",
];

/// A single parsed NVMe-oF controller FDP entry borrowing strings from the input buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CtrlFdpEntry<'a> {
    /// Controller identifier (e.g., `"nvme0"`).
    pub ctrl_id: &'a str,
    /// Endurance Group identifier.
    pub endgrp_id: u16,
    /// Number of FDP reclaim groups.
    pub reclaim_groups: u32,
    /// Number of FDP placement handles.
    pub handles: u32,
    /// Total media bytes written.
    pub media_bytes: u64,
    /// Operational state (e.g., `"enabled"`, `"disabled"`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`CtrlFdpEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlFdpTable<'a> {
    entries: [CtrlFdpEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for CtrlFdpTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> CtrlFdpTable<'a> {
    /// Creates an empty [`CtrlFdpTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [CtrlFdpEntry {
                ctrl_id: "",
                endgrp_id: 0,
                reclaim_groups: 0,
                handles: 0,
                media_bytes: 0,
                state: "",
            }; MAX_ENTRIES],
            len: 0,
        }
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
    pub fn as_slice(&self) -> &[CtrlFdpEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, CtrlFdpEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: &str) -> Option<&CtrlFdpEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: &str) -> usize {
        self.iter().filter(|entry| entry.ctrl_id == ctrl_id).count()
    }

    /// Returns the first entry matching `endgrp_id`.
    #[must_use]
    pub fn find_by_endgrp_id(&self, endgrp_id: u16) -> Option<&CtrlFdpEntry<'a>> {
        self.iter().find(|entry| entry.endgrp_id == endgrp_id)
    }

    /// Counts entries matching `endgrp_id`.
    #[must_use]
    pub fn count_by_endgrp_id(&self, endgrp_id: u16) -> usize {
        self.iter()
            .filter(|entry| entry.endgrp_id == endgrp_id)
            .count()
    }

    /// Returns the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&CtrlFdpEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.iter().filter(|entry| entry.state == state).count()
    }
}

fn is_header(cols: &[&str; 6]) -> bool {
    cols.iter()
        .zip(HEADER_COLS.iter())
        .all(|(col, expected)| col.eq_ignore_ascii_case(expected))
}

fn split_six(line: &str) -> Result<[&str; 6], Errno> {
    let mut parts = line.split_ascii_whitespace();
    let c0 = parts.next().ok_or(Errno::Einval)?;
    let c1 = parts.next().ok_or(Errno::Einval)?;
    let c2 = parts.next().ok_or(Errno::Einval)?;
    let c3 = parts.next().ok_or(Errno::Einval)?;
    let c4 = parts.next().ok_or(Errno::Einval)?;
    let c5 = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }
    Ok([c0, c1, c2, c3, c4, c5])
}

fn parse_u16_dec(s: &str) -> Result<u16, Errno> {
    s.parse::<u16>().map_err(|_| Errno::Einval)
}

fn parse_u32_dec(s: &str) -> Result<u32, Errno> {
    s.parse::<u32>().map_err(|_| Errno::Einval)
}

fn parse_u64_dec(s: &str) -> Result<u64, Errno> {
    s.parse::<u64>().map_err(|_| Errno::Einval)
}

/// Parses a Linux NVMe-oF controller FDP table into a fixed-capacity [`CtrlFdpTable`].
///
/// Blank lines and trailing `\r` (CRLF) line endings are ignored.
/// An optional header line (`Ctrl EndGrpId ReclaimGroups Handles MediaBytes State`,
/// case-insensitive) is allowed only as the first non-blank line. Duplicate or misplaced
/// headers return [`Errno::Einval`]. More than [`MAX_ENTRIES`] data rows returns
/// [`Errno::Eoverflow`].
///
/// # Errors
///
/// Returns [`Errno::Einval`] for malformed rows, wrong column counts, invalid integer fields,
/// or duplicate/misplaced headers. Returns [`Errno::Eoverflow`] if more than [`MAX_ENTRIES`]
/// entries are present.
pub fn parse_ctrl_fdp_table<'a>(input: &'a str) -> Result<CtrlFdpTable<'a>, Errno> {
    let mut table = CtrlFdpTable::new();
    let mut saw_header = false;
    let mut saw_non_blank = false;

    for raw_line in input.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        let cols = split_six(line)?;
        if is_header(&cols) {
            if saw_non_blank || saw_header {
                return Err(Errno::Einval);
            }
            saw_header = true;
            saw_non_blank = true;
            continue;
        }

        saw_non_blank = true;

        let entry = CtrlFdpEntry {
            ctrl_id: cols[0],
            endgrp_id: parse_u16_dec(cols[1])?,
            reclaim_groups: parse_u32_dec(cols[2])?,
            handles: parse_u32_dec(cols[3])?,
            media_bytes: parse_u64_dec(cols[4])?,
            state: cols[5],
        };

        let slot = table.entries.get_mut(table.len).ok_or(Errno::Eoverflow)?;
        *slot = entry;
        table.len = table.len.checked_add(1).ok_or(Errno::Eoverflow)?;
    }

    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_and_rows() {
        let input = "\
Ctrl   EndGrpId  ReclaimGroups  Handles  MediaBytes   State
nvme0  1         16             64       10737418240  enabled
nvme1  2         8              32       21474836480  disabled
";
        let table = parse_ctrl_fdp_table(input).expect("valid table");
        assert_eq!(table.len(), 2);
        assert_eq!(
            table.as_slice().first(),
            Some(&CtrlFdpEntry {
                ctrl_id: "nvme0",
                endgrp_id: 1,
                reclaim_groups: 16,
                handles: 64,
                media_bytes: 10_737_418_240,
                state: "enabled",
            })
        );
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
Ctrl EndGrpId ReclaimGroups Handles MediaBytes State
Ctrl EndGrpId ReclaimGroups Handles MediaBytes State
";
        assert_eq!(parse_ctrl_fdp_table(dup), Err(Errno::Einval));

        let misplaced = "\
nvme0 1 16 64 1024 enabled
Ctrl EndGrpId ReclaimGroups Handles MediaBytes State
";
        assert_eq!(parse_ctrl_fdp_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut s = String::new();
        for i in 0..=MAX_ENTRIES {
            use core::fmt::Write as _;
            writeln!(s, "nvme0 {i} 8 32 4096 enabled").unwrap();
        }
        assert_eq!(parse_ctrl_fdp_table(&s), Err(Errno::Eoverflow));
    }
}
