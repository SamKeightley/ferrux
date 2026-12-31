#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe firmware slot/revision table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id slot revision active writable state`
//! with an optional header line:
//! `Ctrl  Slot  Revision  Active  Writable  State`

use ferrux_types::Errno;

/// A single parsed NVMe firmware slot/revision table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeFirmwareEntry<'a> {
    /// NVMe controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// Firmware slot index (`u8`).
    pub slot: u8,
    /// Firmware revision string.
    pub revision: &'a str,
    /// Whether this firmware slot is currently active.
    pub active: bool,
    /// Whether this firmware slot is writable.
    pub writable: bool,
    /// Slot state string (e.g. `valid`, `empty`, `pending`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe firmware table header.
fn is_header_line(line: &str) -> bool {
    let mut fields = line.split_ascii_whitespace();
    let matches = matches!(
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
            Some(c0),
            Some(c1),
            Some(c2),
            Some(c3),
            Some(c4),
            Some(c5),
            None,
        ) if c0.eq_ignore_ascii_case("Ctrl")
            && c1.eq_ignore_ascii_case("Slot")
            && c2.eq_ignore_ascii_case("Revision")
            && c3.eq_ignore_ascii_case("Active")
            && c4.eq_ignore_ascii_case("Writable")
            && c5.eq_ignore_ascii_case("State")
    );
    matches
}

fn parse_bool(token: &str) -> Result<bool, Errno> {
    if token == "1"
        || token.eq_ignore_ascii_case("true")
        || token.eq_ignore_ascii_case("yes")
    {
        Ok(true)
    } else if token == "0"
        || token.eq_ignore_ascii_case("false")
        || token.eq_ignore_ascii_case("no")
    {
        Ok(false)
    } else {
        Err(Errno::Einval)
    }
}

/// Parses a single non-header, non-empty line into an [`NvmeFirmwareEntry`].
pub fn parse_line(line: &str) -> Result<NvmeFirmwareEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let slot_tok = fields.next().ok_or(Errno::Einval)?;
    let revision = fields.next().ok_or(Errno::Einval)?;
    let active_tok = fields.next().ok_or(Errno::Einval)?;
    let writable_tok = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let slot = slot_tok.parse::<u8>().map_err(|_| Errno::Einval)?;
    let active = parse_bool(active_tok)?;
    let writable = parse_bool(writable_tok)?;

    Ok(NvmeFirmwareEntry {
        ctrl_id,
        slot,
        revision,
        active,
        writable,
        state,
    })
}

/// Zero-allocation iterator over parsed NVMe firmware entries.
#[derive(Debug, Clone)]
pub struct NvmeFirmwareIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmeFirmwareIter<'a> {
    type Item = Result<NvmeFirmwareEntry<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        for raw in self.lines.by_ref() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if !self.saw_entry && is_header_line(line) {
                continue;
            }
            self.saw_entry = true;
            return Some(parse_line(line));
        }
        None
    }
}

/// Returns a zero-allocation iterator over `input`, skipping blank lines and an optional header.
pub fn iter_entries(input: &str) -> NvmeFirmwareIter<'_> {
    NvmeFirmwareIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe firmware entries in `input`, failing on any malformed line.
pub fn count_entries(input: &str) -> Result<usize, Errno> {
    let mut count: usize = 0;
    for item in iter_entries(input) {
        let _ = item?;
        count = count.checked_add(1).ok_or(Errno::Einval)?;
    }
    Ok(count)
}

/// Parses all entries in `input` into the caller-provided slice `out`.
///
/// Returns the number of entries written, or [`Errno::Enomem`] if `out` is too small.
pub fn parse_into<'a>(
    input: &'a str,
    out: &mut [NvmeFirmwareEntry<'a>],
) -> Result<usize, Errno> {
    let mut idx: usize = 0;
    for item in iter_entries(input) {
        let entry = item?;
        let slot = out.get_mut(idx).ok_or(Errno::Enomem)?;
        *slot = entry;
        idx = idx.checked_add(1).ok_or(Errno::Einval)?;
    }
    Ok(idx)
}

/// Finds the first entry matching `ctrl_id` (case-sensitive exact match).
pub fn find_by_ctrl_id<'a>(
    input: &'a str,
    ctrl_id: &str,
) -> Result<Option<NvmeFirmwareEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ctrl_id == ctrl_id {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `slot`.
pub fn find_by_slot<'a>(
    input: &'a str,
    slot: u8,
) -> Result<Option<NvmeFirmwareEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.slot == slot {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `active`.
pub fn find_by_active<'a>(
    input: &'a str,
    active: bool,
) -> Result<Option<NvmeFirmwareEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.active == active {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
