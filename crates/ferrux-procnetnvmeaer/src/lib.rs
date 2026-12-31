#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe Asynchronous Event Request (AER) log table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id event_type event_info log_page seq ts_ms`
//! with an optional header line:
//! `Ctrl  EventType  EventInfo  LogPage  Seq  TsMs`

use ferrux_types::Errno;

/// A single parsed NVMe Asynchronous Event Request (AER) log table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeAerEntry<'a> {
    /// NVMe controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// AER event type (`u8`, parsed as hex with optional `0x`/`0X` prefix).
    pub event_type: u8,
    /// AER event info (`u8`, parsed as hex with optional `0x`/`0X` prefix).
    pub event_info: u8,
    /// Associated log page identifier (`u8`, parsed as hex with optional `0x`/`0X` prefix).
    pub log_page: u8,
    /// Monotonic event sequence number (`u64`).
    pub seq: u64,
    /// Event timestamp in milliseconds (`u64`).
    pub ts_ms: u64,
}

/// Returns `true` if `line` matches the optional NVMe AER log table header.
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
            && c1.eq_ignore_ascii_case("EventType")
            && c2.eq_ignore_ascii_case("EventInfo")
            && c3.eq_ignore_ascii_case("LogPage")
            && c4.eq_ignore_ascii_case("Seq")
            && c5.eq_ignore_ascii_case("TsMs")
    )
}

fn parse_hex_u8(token: &str) -> Result<u8, Errno> {
    let digits = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Errno::Einval);
    }
    u8::from_str_radix(digits, 16).map_err(|_| Errno::Einval)
}

/// Parses a single non-header, non-empty line into an [`NvmeAerEntry`].
pub fn parse_line(line: &str) -> Result<NvmeAerEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let event_type_tok = fields.next().ok_or(Errno::Einval)?;
    let event_info_tok = fields.next().ok_or(Errno::Einval)?;
    let log_page_tok = fields.next().ok_or(Errno::Einval)?;
    let seq_tok = fields.next().ok_or(Errno::Einval)?;
    let ts_ms_tok = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let event_type = parse_hex_u8(event_type_tok)?;
    let event_info = parse_hex_u8(event_info_tok)?;
    let log_page = parse_hex_u8(log_page_tok)?;
    let seq = seq_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let ts_ms = ts_ms_tok.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(NvmeAerEntry {
        ctrl_id,
        event_type,
        event_info,
        log_page,
        seq,
        ts_ms,
    })
}

/// Zero-allocation iterator over parsed NVMe AER log entries.
#[derive(Debug, Clone)]
pub struct NvmeAerIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmeAerIter<'a> {
    type Item = Result<NvmeAerEntry<'a>, Errno>;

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
pub fn iter_entries(input: &str) -> NvmeAerIter<'_> {
    NvmeAerIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe AER log entries in `input`, failing on any malformed line.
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
    out: &mut [NvmeAerEntry<'a>],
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
) -> Result<Option<NvmeAerEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ctrl_id == ctrl_id {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `event_type`.
pub fn find_by_event_type<'a>(
    input: &'a str,
    event_type: u8,
) -> Result<Option<NvmeAerEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.event_type == event_type {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `log_page`.
pub fn find_by_log_page<'a>(
    input: &'a str,
    log_page: u8,
) -> Result<Option<NvmeAerEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.log_page == log_page {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
