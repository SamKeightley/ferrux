#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe controller reset/event log table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id reset_type count last_ts_ms reason status`
//! with an optional header line:
//! `Ctrl  ResetType  Count  LastTsMs  Reason  Status`

use ferrux_types::Errno;

/// A single parsed NVMe controller reset/event log table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeResetEntry<'a> {
    /// NVMe controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// Reset type string (e.g. `soft`, `hard`, `subsystem`, `flr`).
    pub reset_type: &'a str,
    /// Total number of resets of this type (`u64`).
    pub count: u64,
    /// Timestamp of the last reset in milliseconds (`u64`).
    pub last_ts_ms: u64,
    /// Reason string (e.g. `timeout`, `admin_cmd`, `error_recovery`).
    pub reason: &'a str,
    /// Outcome status string (e.g. `ok`, `failed`, `pending`).
    pub status: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe reset/event log table header.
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
            Some(c0),
            Some(c1),
            Some(c2),
            Some(c3),
            Some(c4),
            Some(c5),
            None,
        ) if c0.eq_ignore_ascii_case("Ctrl")
            && c1.eq_ignore_ascii_case("ResetType")
            && c2.eq_ignore_ascii_case("Count")
            && c3.eq_ignore_ascii_case("LastTsMs")
            && c4.eq_ignore_ascii_case("Reason")
            && c5.eq_ignore_ascii_case("Status")
    )
}

/// Parses a single non-header, non-empty line into an [`NvmeResetEntry`].
pub fn parse_line(line: &str) -> Result<NvmeResetEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let reset_type = fields.next().ok_or(Errno::Einval)?;
    let count_tok = fields.next().ok_or(Errno::Einval)?;
    let last_ts_tok = fields.next().ok_or(Errno::Einval)?;
    let reason = fields.next().ok_or(Errno::Einval)?;
    let status = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let count = count_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let last_ts_ms = last_ts_tok.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(NvmeResetEntry {
        ctrl_id,
        reset_type,
        count,
        last_ts_ms,
        reason,
        status,
    })
}

/// Zero-allocation iterator over parsed NVMe reset/event log entries.
#[derive(Debug, Clone)]
pub struct NvmeResetIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmeResetIter<'a> {
    type Item = Result<NvmeResetEntry<'a>, Errno>;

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
pub fn iter_entries(input: &str) -> NvmeResetIter<'_> {
    NvmeResetIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe reset/event log entries in `input`, failing on any malformed line.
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
    out: &mut [NvmeResetEntry<'a>],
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
) -> Result<Option<NvmeResetEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ctrl_id == ctrl_id {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `reset_type` (case-sensitive exact match).
pub fn find_by_reset_type<'a>(
    input: &'a str,
    reset_type: &str,
) -> Result<Option<NvmeResetEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.reset_type == reset_type {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `status` (case-sensitive exact match).
pub fn find_by_status<'a>(
    input: &'a str,
    status: &str,
) -> Result<Option<NvmeResetEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.status == status {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
