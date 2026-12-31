//! Zero-allocation parser and lookup table for Linux NVMe-oF host Error
//! Information log tables.
//!
//! Each data row has six whitespace-separated fields:
//!
//! ```text
//! hostnqn ctrl_id error_count sq_id cmd_id status_field
//! ```
//!
//! An optional header line `HostNQN  Ctrl  ErrorCount  SqId  CmdId  Status`
//! is accepted only as the first non-empty line. Duplicate or misplaced header
//! lines are rejected with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`NvmeHostErrorLogTable`].
pub const MAX_ENTRIES: usize = 64;

/// A single parsed NVMe-oF host Error Information log entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeHostErrorLogEntry<'a> {
    /// Host NVMe Qualified Name (`hostnqn`).
    pub hostnqn: &'a str,
    /// Controller identifier (`ctrl_id`).
    pub ctrl_id: u16,
    /// Monotonic error counter (`error_count`).
    pub error_count: u64,
    /// Submission Queue identifier (`sq_id`).
    pub sq_id: u16,
    /// Command identifier (`cmd_id`).
    pub cmd_id: u16,
    /// Status field string (for example `0x0002` or `invalid_field`).
    pub status_field: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmeHostErrorLogEntry`] rows
/// borrowed directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeHostErrorLogTable<'a> {
    entries: [NvmeHostErrorLogEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl Default for NvmeHostErrorLogTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> NvmeHostErrorLogTable<'a> {
    /// Creates an empty [`NvmeHostErrorLogTable`].
    #[must_use]
    pub const fn new() -> Self {
        const EMPTY: NvmeHostErrorLogEntry<'static> = NvmeHostErrorLogEntry {
            hostnqn: "",
            ctrl_id: 0,
            error_count: 0,
            sq_id: 0,
            cmd_id: 0,
            status_field: "",
        };
        Self {
            entries: [EMPTY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a complete table from `input`.
    ///
    /// Tolerates blank lines and `\r\n` line endings. Accepts the header line
    /// `HostNQN  Ctrl  ErrorCount  SqId  CmdId  Status` only as the first
    /// non-empty line.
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
    pub fn entries(&self) -> &[NvmeHostErrorLogEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmeHostErrorLogEntry<'a>> {
        self.entries().iter()
    }

    /// Returns the first entry whose `hostnqn` matches exactly.
    #[must_use]
    pub fn find_by_hostnqn(&self, hostnqn: &str) -> Option<&NvmeHostErrorLogEntry<'a>> {
        self.entries().iter().find(|entry| entry.hostnqn == hostnqn)
    }

    /// Returns the first entry whose `ctrl_id` matches.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&NvmeHostErrorLogEntry<'a>> {
        self.entries().iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Returns the first entry whose `status_field` matches exactly.
    #[must_use]
    pub fn find_by_status_field(&self, status_field: &str) -> Option<&NvmeHostErrorLogEntry<'a>> {
        self.entries()
            .iter()
            .find(|entry| entry.status_field == status_field)
    }

    /// Counts entries matching `hostnqn`.
    #[must_use]
    pub fn count_by_hostnqn(&self, hostnqn: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.hostnqn == hostnqn {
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

    /// Counts entries matching `status_field`.
    #[must_use]
    pub fn count_by_status_field(&self, status_field: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.status_field == status_field {
                count = count.saturating_add(1);
            }
        }
        count
    }

    fn push(&mut self, entry: NvmeHostErrorLogEntry<'a>) -> Result<(), Errno> {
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
            Some("HostNQN"),
            Some("Ctrl"),
            Some("ErrorCount"),
            Some("SqId"),
            Some("CmdId"),
            Some("Status"),
            None,
        )
    )
}

fn parse_entry(line: &str) -> Result<NvmeHostErrorLogEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let hostnqn = fields.next().ok_or(Errno::Einval)?;
    let ctrl_id_str = fields.next().ok_or(Errno::Einval)?;
    let error_count_str = fields.next().ok_or(Errno::Einval)?;
    let sq_id_str = fields.next().ok_or(Errno::Einval)?;
    let cmd_id_str = fields.next().ok_or(Errno::Einval)?;
    let status_field = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let ctrl_id = parse_u16(ctrl_id_str)?;
    let error_count = parse_u64(error_count_str)?;
    let sq_id = parse_u16(sq_id_str)?;
    let cmd_id = parse_u16(cmd_id_str)?;

    Ok(NvmeHostErrorLogEntry {
        hostnqn,
        ctrl_id,
        error_count,
        sq_id,
        cmd_id,
        status_field,
    })
}

fn parse_u16(token: &str) -> Result<u16, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u16>().map_err(|_| Errno::Einval)
}

fn parse_u64(token: &str) -> Result<u64, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u64>().map_err(|_| Errno::Einval)
}
