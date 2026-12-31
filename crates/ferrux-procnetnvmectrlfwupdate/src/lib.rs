//! Zero-allocation parser and lookup table for Linux NVMe-oF controller
//! Firmware Download/Commit tables.
//!
//! Each data row has six whitespace-separated fields:
//!
//! ```text
//! ctrl_id slot version active_slot errors state
//! ```
//!
//! An optional header line
//! `Ctrl  Slot  Version  ActiveSlot  Errors  State` is accepted only as the
//! first non-empty line. Duplicate or misplaced header lines are rejected with
//! [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`NvmeCtrlFwUpdateTable`].
pub const MAX_ENTRIES: usize = 64;

/// A single parsed NVMe-oF controller Firmware Download/Commit entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeCtrlFwUpdateEntry<'a> {
    /// Controller identifier (`ctrl_id`).
    pub ctrl_id: u16,
    /// Target firmware slot index (`slot`).
    pub slot: u8,
    /// Firmware revision/version string (`version`).
    pub version: &'a str,
    /// Currently active firmware slot index (`active_slot`).
    pub active_slot: u8,
    /// Cumulative firmware update error count (`errors`).
    pub errors: u64,
    /// Update state (for example `downloading`, `committed`, or `failed`).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmeCtrlFwUpdateEntry`] rows
/// borrowed directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlFwUpdateTable<'a> {
    entries: [NvmeCtrlFwUpdateEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl Default for NvmeCtrlFwUpdateTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> NvmeCtrlFwUpdateTable<'a> {
    /// Creates an empty [`NvmeCtrlFwUpdateTable`].
    #[must_use]
    pub const fn new() -> Self {
        const EMPTY: NvmeCtrlFwUpdateEntry<'static> = NvmeCtrlFwUpdateEntry {
            ctrl_id: 0,
            slot: 0,
            version: "",
            active_slot: 0,
            errors: 0,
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
    /// `Ctrl  Slot  Version  ActiveSlot  Errors  State` only as the first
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
    pub fn entries(&self) -> &[NvmeCtrlFwUpdateEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmeCtrlFwUpdateEntry<'a>> {
        self.entries().iter()
    }

    /// Returns the first entry whose `ctrl_id` matches.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&NvmeCtrlFwUpdateEntry<'a>> {
        self.entries().iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Returns the first entry whose `slot` matches.
    #[must_use]
    pub fn find_by_slot(&self, slot: u8) -> Option<&NvmeCtrlFwUpdateEntry<'a>> {
        self.entries().iter().find(|entry| entry.slot == slot)
    }

    /// Returns the first entry whose `state` matches exactly.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmeCtrlFwUpdateEntry<'a>> {
        self.entries().iter().find(|entry| entry.state == state)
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

    /// Counts entries matching `slot`.
    #[must_use]
    pub fn count_by_slot(&self, slot: u8) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.slot == slot {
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

    fn push(&mut self, entry: NvmeCtrlFwUpdateEntry<'a>) -> Result<(), Errno> {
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
            Some("Ctrl"),
            Some("Slot"),
            Some("Version"),
            Some("ActiveSlot"),
            Some("Errors"),
            Some("State"),
            None,
        )
    )
}

fn parse_entry(line: &str) -> Result<NvmeCtrlFwUpdateEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let ctrl_id_str = fields.next().ok_or(Errno::Einval)?;
    let slot_str = fields.next().ok_or(Errno::Einval)?;
    let version = fields.next().ok_or(Errno::Einval)?;
    let active_slot_str = fields.next().ok_or(Errno::Einval)?;
    let errors_str = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let ctrl_id = parse_u16(ctrl_id_str)?;
    let slot = parse_u8(slot_str)?;
    let active_slot = parse_u8(active_slot_str)?;
    let errors = parse_u64(errors_str)?;

    Ok(NvmeCtrlFwUpdateEntry {
        ctrl_id,
        slot,
        version,
        active_slot,
        errors,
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

fn parse_u64(token: &str) -> Result<u64, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u64>().map_err(|_| Errno::Einval)
}
