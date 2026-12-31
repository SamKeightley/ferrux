//! Zero-allocation parser and lookup table for Linux NVMe-oF subsystem-level
//! SMART/Health log policy tables.
//!
//! Each data row has six whitespace-separated fields:
//!
//! ```text
//! subnqn ctrl_id temp_warn_c avail_spare_thresh_pct critical_warnings state
//! ```
//!
//! An optional header line
//! `SubNQN  Ctrl  TempWarnC  AvailSpareThreshPct  CritWarn  State` is accepted
//! only as the first non-empty line. Duplicate or misplaced header lines are
//! rejected with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`NvmeSubsysSmartLogTable`].
pub const MAX_ENTRIES: usize = 64;

/// A single parsed NVMe-oF subsystem-level SMART/Health log policy entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeSubsysSmartLogEntry<'a> {
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Controller identifier (`ctrl_id`).
    pub ctrl_id: u16,
    /// Warning temperature threshold in degrees Celsius (`temp_warn_c`).
    pub temp_warn_c: u16,
    /// Available spare warning threshold percentage in `0..=100`
    /// (`avail_spare_thresh_pct`).
    pub avail_spare_thresh_pct: u8,
    /// Critical warning bitmask/count (`critical_warnings`).
    pub critical_warnings: u8,
    /// Health policy state (for example `healthy`, `warning`, or `critical`).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmeSubsysSmartLogEntry`] rows
/// borrowed directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysSmartLogTable<'a> {
    entries: [NvmeSubsysSmartLogEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl Default for NvmeSubsysSmartLogTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> NvmeSubsysSmartLogTable<'a> {
    /// Creates an empty [`NvmeSubsysSmartLogTable`].
    #[must_use]
    pub const fn new() -> Self {
        const EMPTY: NvmeSubsysSmartLogEntry<'static> = NvmeSubsysSmartLogEntry {
            subnqn: "",
            ctrl_id: 0,
            temp_warn_c: 0,
            avail_spare_thresh_pct: 0,
            critical_warnings: 0,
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
    /// `SubNQN  Ctrl  TempWarnC  AvailSpareThreshPct  CritWarn  State` only as
    /// the first non-empty line.
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] for malformed rows, invalid integer fields,
    /// `avail_spare_thresh_pct > 100`, extra columns, or duplicate/misplaced
    /// header lines. Returns [`Errno::Eoverflow`] when more than
    /// [`MAX_ENTRIES`] data rows appear.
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
    pub fn entries(&self) -> &[NvmeSubsysSmartLogEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmeSubsysSmartLogEntry<'a>> {
        self.entries().iter()
    }

    /// Returns the first entry whose `subnqn` matches exactly.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&NvmeSubsysSmartLogEntry<'a>> {
        self.entries().iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Returns the first entry whose `ctrl_id` matches.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&NvmeSubsysSmartLogEntry<'a>> {
        self.entries().iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Returns the first entry whose `state` matches exactly.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmeSubsysSmartLogEntry<'a>> {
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

    fn push(&mut self, entry: NvmeSubsysSmartLogEntry<'a>) -> Result<(), Errno> {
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
            Some("TempWarnC"),
            Some("AvailSpareThreshPct"),
            Some("CritWarn"),
            Some("State"),
            None,
        )
    )
}

fn parse_entry(line: &str) -> Result<NvmeSubsysSmartLogEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let ctrl_id_str = fields.next().ok_or(Errno::Einval)?;
    let temp_warn_c_str = fields.next().ok_or(Errno::Einval)?;
    let avail_spare_thresh_pct_str = fields.next().ok_or(Errno::Einval)?;
    let critical_warnings_str = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let ctrl_id = parse_u16(ctrl_id_str)?;
    let temp_warn_c = parse_u16(temp_warn_c_str)?;
    let avail_spare_thresh_pct = parse_u8(avail_spare_thresh_pct_str)?;
    if avail_spare_thresh_pct > 100 {
        return Err(Errno::Einval);
    }
    let critical_warnings = parse_u8(critical_warnings_str)?;

    Ok(NvmeSubsysSmartLogEntry {
        subnqn,
        ctrl_id,
        temp_warn_c,
        avail_spare_thresh_pct,
        critical_warnings,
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
