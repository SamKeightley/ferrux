//! Zero-allocation parser and lookup table for Linux NVMe-oF subsystem-level
//! Error Information log policy tables.
//!
//! Each data row has six whitespace-separated fields:
//!
//! ```text
//! subnqn ctrl_id max_entries total_errors overflow_count state
//! ```
//!
//! An optional header line
//! `SubNQN  Ctrl  MaxEntries  TotalErrors  Overflow  State` is accepted only as
//! the first non-empty line. Duplicate or misplaced header lines are rejected
//! with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`NvmeSubsysErrorLogTable`].
pub const MAX_ENTRIES: usize = 64;

/// A single parsed NVMe-oF subsystem-level Error Information log policy entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeSubsysErrorLogEntry<'a> {
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Controller identifier (`ctrl_id`).
    pub ctrl_id: u16,
    /// Configured error log ring capacity (`max_entries`).
    pub max_entries: u32,
    /// Total recorded error count (`total_errors`).
    pub total_errors: u64,
    /// Count of dropped/overflowed error entries (`overflow_count`).
    pub overflow_count: u64,
    /// Policy state (for example `active`, `wrapped`, or `disabled`).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmeSubsysErrorLogEntry`] rows
/// borrowed directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysErrorLogTable<'a> {
    entries: [NvmeSubsysErrorLogEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl Default for NvmeSubsysErrorLogTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> NvmeSubsysErrorLogTable<'a> {
    /// Creates an empty [`NvmeSubsysErrorLogTable`].
    #[must_use]
    pub const fn new() -> Self {
        const EMPTY: NvmeSubsysErrorLogEntry<'static> = NvmeSubsysErrorLogEntry {
            subnqn: "",
            ctrl_id: 0,
            max_entries: 0,
            total_errors: 0,
            overflow_count: 0,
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
    /// `SubNQN  Ctrl  MaxEntries  TotalErrors  Overflow  State` only as the
    /// first non-empty line.
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] for malformed rows, invalid integer fields,
    /// extra columns, or duplicate/misplaced header lines. Returns
    /// [`Errno::Eoverflow`] when more than [`MAX_ENTRIES`] data rows appear.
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
    pub fn entries(&self) -> &[NvmeSubsysErrorLogEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmeSubsysErrorLogEntry<'a>> {
        self.entries().iter()
    }

    /// Returns the first entry whose `subnqn` matches exactly.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&NvmeSubsysErrorLogEntry<'a>> {
        self.entries().iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Returns the first entry whose `ctrl_id` matches.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&NvmeSubsysErrorLogEntry<'a>> {
        self.entries().iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Returns the first entry whose `state` matches exactly.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmeSubsysErrorLogEntry<'a>> {
        self.entries().iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.subnqn == subnqn {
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

    fn push(&mut self, entry: NvmeSubsysErrorLogEntry<'a>) -> Result<(), Errno> {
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
            Some("SubNQN"),
            Some("Ctrl"),
            Some("MaxEntries"),
            Some("TotalErrors"),
            Some("Overflow"),
            Some("State"),
            None,
        )
    )
}

fn parse_entry(line: &str) -> Result<NvmeSubsysErrorLogEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let ctrl_id_str = fields.next().ok_or(Errno::Einval)?;
    let max_entries_str = fields.next().ok_or(Errno::Einval)?;
    let total_errors_str = fields.next().ok_or(Errno::Einval)?;
    let overflow_count_str = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let ctrl_id = parse_u16(ctrl_id_str)?;
    let max_entries = parse_u32(max_entries_str)?;
    let total_errors = parse_u64(total_errors_str)?;
    let overflow_count = parse_u64(overflow_count_str)?;

    Ok(NvmeSubsysErrorLogEntry {
        subnqn,
        ctrl_id,
        max_entries,
        total_errors,
        overflow_count,
        state,
    })
}

fn parse_u16(token: &str) -> Result<u16, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u16>().map_err(|_| Errno::Einval)
}

fn parse_u32(token: &str) -> Result<u32, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u32>().map_err(|_| Errno::Einval)
}

fn parse_u64(token: &str) -> Result<u64, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u64>().map_err(|_| Errno::Einval)
}
