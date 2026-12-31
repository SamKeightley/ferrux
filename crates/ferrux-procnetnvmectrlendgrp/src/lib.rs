//! Deterministic, zero-allocation Linux NVMe-oF controller Endurance Group table parser.
//!
//! Parses fixed-capacity tables (up to [`MAX_ENTRIES`] rows) containing:
//! `ctrl_id endgrp_id pct_used avail_spare_pct media_errors state`
//! with an optional first-line header:
//! `Ctrl  EndGrpId  PctUsed  AvailSparePct  MediaErrors  State`

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of endurance group entries stored in a single [`NvmeCtrlEndGrpTable`].
pub const MAX_ENTRIES: usize = 64;

const COLUMN_COUNT: usize = 6;
const MAX_PERCENT: u8 = 100;

/// A single parsed NVMe-oF controller Endurance Group entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeCtrlEndGrpEntry<'a> {
    /// NVMe controller identifier.
    pub ctrl_id: u16,
    /// Endurance group identifier.
    pub endgrp_id: u16,
    /// Percentage of endurance group life used (`0..=100`).
    pub pct_used: u8,
    /// Available spare percentage (`0..=100`).
    pub avail_spare_pct: u8,
    /// Cumulative media and data integrity error count.
    pub media_errors: u64,
    /// Endurance group state label (borrowed from input).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmeCtrlEndGrpEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlEndGrpTable<'a> {
    entries: [NvmeCtrlEndGrpEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> NvmeCtrlEndGrpTable<'a> {
    /// Creates an empty [`NvmeCtrlEndGrpTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [NvmeCtrlEndGrpEntry {
                ctrl_id: 0,
                endgrp_id: 0,
                pct_used: 0,
                avail_spare_pct: 0,
                media_errors: 0,
                state: "",
            }; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a Linux NVMe-oF controller Endurance Group table from text.
    ///
    /// Accepts an optional first-line header (`Ctrl  EndGrpId  PctUsed  AvailSparePct  MediaErrors  State`),
    /// tolerates blank lines and CRLF line endings, validates `pct_used <= 100` and
    /// `avail_spare_pct <= 100`, rejects duplicate or misplaced headers and malformed rows with
    /// [`Errno::Einval`], and rejects inputs exceeding [`MAX_ENTRIES`] rows with [`Errno::Eoverflow`].
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] on malformed rows, invalid numeric fields, percentages above 100,
    /// empty state fields, or duplicate/misplaced header lines. Returns [`Errno::Eoverflow`] when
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
    pub fn as_slice(&self) -> &[NvmeCtrlEndGrpEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns the entry at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&NvmeCtrlEndGrpEntry<'a>> {
        self.as_slice().get(index)
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmeCtrlEndGrpEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `ctrl_id`, if any.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&NvmeCtrlEndGrpEntry<'a>> {
        self.as_slice()
            .iter()
            .find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Returns the first entry matching `endgrp_id`, if any.
    #[must_use]
    pub fn find_by_endgrp_id(&self, endgrp_id: u16) -> Option<&NvmeCtrlEndGrpEntry<'a>> {
        self.as_slice()
            .iter()
            .find(|entry| entry.endgrp_id == endgrp_id)
    }

    /// Returns the first entry matching `state`, if any.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmeCtrlEndGrpEntry<'a>> {
        self.as_slice().iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.ctrl_id == ctrl_id)
            .count()
    }

    /// Counts entries matching `endgrp_id`.
    #[must_use]
    pub fn count_by_endgrp_id(&self, endgrp_id: u16) -> usize {
        self.as_slice()
            .iter()
            .filter(|entry| entry.endgrp_id == endgrp_id)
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

impl Default for NvmeCtrlEndGrpTable<'_> {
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
    c0.eq_ignore_ascii_case("Ctrl")
        && c1.eq_ignore_ascii_case("EndGrpId")
        && c2.eq_ignore_ascii_case("PctUsed")
        && c3.eq_ignore_ascii_case("AvailSparePct")
        && c4.eq_ignore_ascii_case("MediaErrors")
        && c5.eq_ignore_ascii_case("State")
}

fn parse_percent(raw: &str) -> Result<u8, Errno> {
    let value = raw.parse::<u8>().map_err(|_| Errno::Einval)?;
    if value > MAX_PERCENT {
        return Err(Errno::Einval);
    }
    Ok(value)
}

fn parse_entry<'a>(cols: &[&'a str; COLUMN_COUNT]) -> Result<NvmeCtrlEndGrpEntry<'a>, Errno> {
    let [
        ctrl_raw,
        endgrp_raw,
        pct_used_raw,
        avail_spare_raw,
        media_errors_raw,
        state_raw,
    ] = *cols;

    let ctrl_id = ctrl_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let endgrp_id = endgrp_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let pct_used = parse_percent(pct_used_raw)?;
    let avail_spare_pct = parse_percent(avail_spare_raw)?;
    let media_errors = media_errors_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    if state_raw.is_empty() {
        return Err(Errno::Einval);
    }

    Ok(NvmeCtrlEndGrpEntry {
        ctrl_id,
        endgrp_id,
        pct_used,
        avail_spare_pct,
        media_errors,
        state: state_raw,
    })
}
