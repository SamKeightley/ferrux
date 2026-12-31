//! Zero-allocation parser for Linux NVMe-oF port-level NVM Set tables.
//!
//! Expected row format (whitespace-delimited, optional first-line header):
//!
//! ```text
//! Port  Ctrl  NvmSetId  EndGrpId  CapGB  State
//! 1     nvme0 1         1         1024   online
//! ```

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a parsed [`PortNvmSetTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_COLS: [&str; 6] = ["port", "ctrl", "nvmsetid", "endgrpid", "capgb", "state"];

/// A single parsed NVMe-oF port-level NVM Set entry borrowing strings from the input buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortNvmSetEntry<'a> {
    /// Port identifier (e.g., `"1"`).
    pub port_id: &'a str,
    /// Controller identifier (e.g., `"nvme0"`).
    pub ctrl_id: &'a str,
    /// NVM Set identifier.
    pub nvmset_id: u16,
    /// Endurance Group identifier.
    pub endgrp_id: u16,
    /// NVM Set capacity in gigabytes.
    pub cap_gb: u64,
    /// Operational state (e.g., `"online"`, `"offline"`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`PortNvmSetEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortNvmSetTable<'a> {
    entries: [PortNvmSetEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for PortNvmSetTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> PortNvmSetTable<'a> {
    /// Creates an empty [`PortNvmSetTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [PortNvmSetEntry {
                port_id: "",
                ctrl_id: "",
                nvmset_id: 0,
                endgrp_id: 0,
                cap_gb: 0,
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
    pub fn as_slice(&self) -> &[PortNvmSetEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, PortNvmSetEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `port_id`.
    #[must_use]
    pub fn find_by_port_id(&self, port_id: &str) -> Option<&PortNvmSetEntry<'a>> {
        self.iter().find(|entry| entry.port_id == port_id)
    }

    /// Counts entries matching `port_id`.
    #[must_use]
    pub fn count_by_port_id(&self, port_id: &str) -> usize {
        self.iter().filter(|entry| entry.port_id == port_id).count()
    }

    /// Returns the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: &str) -> Option<&PortNvmSetEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: &str) -> usize {
        self.iter().filter(|entry| entry.ctrl_id == ctrl_id).count()
    }

    /// Returns the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&PortNvmSetEntry<'a>> {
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

fn parse_u64_dec(s: &str) -> Result<u64, Errno> {
    s.parse::<u64>().map_err(|_| Errno::Einval)
}

/// Parses a Linux NVMe-oF port-level NVM Set table into a fixed-capacity [`PortNvmSetTable`].
///
/// Blank lines and trailing `\r` (CRLF) line endings are ignored.
/// An optional header line (`Port Ctrl NvmSetId EndGrpId CapGB State`, case-insensitive)
/// is allowed only as the first non-blank line. Duplicate or misplaced headers return
/// [`Errno::Einval`]. More than [`MAX_ENTRIES`] data rows returns [`Errno::Eoverflow`].
///
/// # Errors
///
/// Returns [`Errno::Einval`] for malformed rows, wrong column counts, invalid integer fields,
/// or duplicate/misplaced headers. Returns [`Errno::Eoverflow`] if more than [`MAX_ENTRIES`]
/// entries are present.
pub fn parse_port_nvm_set_table<'a>(input: &'a str) -> Result<PortNvmSetTable<'a>, Errno> {
    let mut table = PortNvmSetTable::new();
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

        let entry = PortNvmSetEntry {
            port_id: cols[0],
            ctrl_id: cols[1],
            nvmset_id: parse_u16_dec(cols[2])?,
            endgrp_id: parse_u16_dec(cols[3])?,
            cap_gb: parse_u64_dec(cols[4])?,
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
Port  Ctrl   NvmSetId  EndGrpId  CapGB  State
1     nvme0  1         1         1024   online
2     nvme1  2         1         2048   offline
";
        let table = parse_port_nvm_set_table(input).expect("valid table");
        assert_eq!(table.len(), 2);
        assert_eq!(
            table.as_slice().first(),
            Some(&PortNvmSetEntry {
                port_id: "1",
                ctrl_id: "nvme0",
                nvmset_id: 1,
                endgrp_id: 1,
                cap_gb: 1024,
                state: "online",
            })
        );
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
Port Ctrl NvmSetId EndGrpId CapGB State
Port Ctrl NvmSetId EndGrpId CapGB State
";
        assert_eq!(parse_port_nvm_set_table(dup), Err(Errno::Einval));

        let misplaced = "\
1 nvme0 1 1 1024 online
Port Ctrl NvmSetId EndGrpId CapGB State
";
        assert_eq!(parse_port_nvm_set_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut s = String::new();
        for i in 0..=MAX_ENTRIES {
            use core::fmt::Write as _;
            writeln!(s, "{i} nvme0 {i} 1 512 online").unwrap();
        }
        assert_eq!(parse_port_nvm_set_table(&s), Err(Errno::Eoverflow));
    }
}
