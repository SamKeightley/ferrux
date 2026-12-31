//! Zero-allocation parser and lookup table for Linux NVMe-oF port-level
//! Firmware Download/Commit tables.
//!
//! Each data row has six whitespace-separated fields:
//!
//! ```text
//! port_id ctrl_id slot version progress_pct state
//! ```
//!
//! An optional header line
//! `Port  Ctrl  Slot  Version  ProgressPct  State` is accepted only as the
//! first non-empty line. Duplicate or misplaced header lines are rejected with
//! [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`NvmePortFwUpdateTable`].
pub const MAX_ENTRIES: usize = 64;

/// A single parsed NVMe-oF port-level Firmware Download/Commit entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmePortFwUpdateEntry<'a> {
    /// NVMe-oF target port identifier (`port_id`).
    pub port_id: u16,
    /// Controller identifier (`ctrl_id`).
    pub ctrl_id: u16,
    /// Firmware slot index (`slot`).
    pub slot: u8,
    /// Firmware revision/version string (`version`).
    pub version: &'a str,
    /// Completion percentage in `0..=100` (`progress_pct`).
    pub progress_pct: u8,
    /// Update state (for example `downloading`, `committed`, or `failed`).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmePortFwUpdateEntry`] rows
/// borrowed directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortFwUpdateTable<'a> {
    entries: [NvmePortFwUpdateEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl Default for NvmePortFwUpdateTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> NvmePortFwUpdateTable<'a> {
    /// Creates an empty [`NvmePortFwUpdateTable`].
    #[must_use]
    pub const fn new() -> Self {
        const EMPTY: NvmePortFwUpdateEntry<'static> = NvmePortFwUpdateEntry {
            port_id: 0,
            ctrl_id: 0,
            slot: 0,
            version: "",
            progress_pct: 0,
            state: "",
        };
        Self {
            entries: [EMPTY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a complete table from `input`.
    ///
    /// Tolerates blank lines and `\r\n` line endings. Accepts the header line
    /// `Port  Ctrl  Slot  Version  ProgressPct  State` only as the first
    /// non-empty line.
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] for malformed rows, invalid integer fields,
    /// `progress_pct > 100`, extra columns, or duplicate/misplaced header
    /// lines. Returns [`Errno::Eoverflow`] when more than [`MAX_ENTRIES`] data
    /// rows appear.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let mut table = Self::new();
        let mut saw_non_empty = false;

        for raw_line in input.split('\n') {
            let line = raw_line.trim_end_matches('\r').trim();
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
            let entry = parse_entry(line)?;
            table.push(entry)?;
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
    pub fn entries(&self) -> &[NvmePortFwUpdateEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmePortFwUpdateEntry<'a>> {
        self.entries().iter()
    }

    /// Returns the first entry whose `port_id` matches.
    #[must_use]
    pub fn find_by_port_id(&self, port_id: u16) -> Option<&NvmePortFwUpdateEntry<'a>> {
        self.entries().iter().find(|entry| entry.port_id == port_id)
    }

    /// Returns the first entry whose `ctrl_id` matches.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&NvmePortFwUpdateEntry<'a>> {
        self.entries().iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Returns the first entry whose `state` matches exactly.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmePortFwUpdateEntry<'a>> {
        self.entries().iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `port_id`.
    #[must_use]
    pub fn count_by_port_id(&self, port_id: u16) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.port_id == port_id {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.ctrl_id == ctrl_id {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.state == state {
                count = count.saturating_add(1);
            }
        }
        count
    }

    fn push(&mut self, entry: NvmePortFwUpdateEntry<'a>) -> Result<(), Errno> {
        let next_len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Eoverflow)?;
        *slot = entry;
        self.len = next_len;
        Ok(())
    }
}

fn is_header_line(line: &str) -> bool {
    let mut fields = line.split_ascii_whitespace();
    matches!(
        (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ),
        (
            Some("Port"),
            Some("Ctrl"),
            Some("Slot"),
            Some("Version"),
            Some("ProgressPct"),
            Some("State"),
            None,
        )
    )
}

fn parse_entry(line: &str) -> Result<NvmePortFwUpdateEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let port_id_str = fields.next().ok_or(Errno::Einval)?;
    let ctrl_id_str = fields.next().ok_or(Errno::Einval)?;
    let slot_str = fields.next().ok_or(Errno::Einval)?;
    let version = fields.next().ok_or(Errno::Einval)?;
    let progress_pct_str = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = parse_u16(port_id_str)?;
    let ctrl_id = parse_u16(ctrl_id_str)?;
    let slot = parse_u8(slot_str)?;
    let progress_pct = parse_u8(progress_pct_str)?;
    if progress_pct > 100 {
        return Err(Errno::Einval);
    }

    Ok(NvmePortFwUpdateEntry {
        port_id,
        ctrl_id,
        slot,
        version,
        progress_pct,
        state,
    })
}

fn parse_u8(token: &str) -> Result<u8, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u8>().map_err(|_| Errno::Einval)
}

fn parse_u16(token: &str) -> Result<u16, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u16>().map_err(|_| Errno::Einval)
}
