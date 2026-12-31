#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF controller header and data digest (CRC32C) verification statistics table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id qid hdr_digest data_digest bad_hdr_cnt bad_data_cnt`
//! with an optional header line:
//! `Ctrl  Qid  HdrDgst  DataDgst  BadHdr  BadData`

use ferrux_types::Errno;

/// A single parsed NVMe-oF controller CRC32C digest verification statistics entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlDgstEntry<'a> {
    /// Controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// Queue identifier (`u16`).
    pub qid: u16,
    /// Whether header digest (CRC32C) is enabled (`bool`).
    pub hdr_digest: bool,
    /// Whether data digest (CRC32C) is enabled (`bool`).
    pub data_digest: bool,
    /// Count of header digest mismatches (`u64`).
    pub bad_hdr_cnt: u64,
    /// Count of data digest mismatches (`u64`).
    pub bad_data_cnt: u64,
}

/// Returns `true` if `line` matches the optional NVMe-oF controller digest stats table header.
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
            Some("Qid"),
            Some("HdrDgst"),
            Some("DataDgst"),
            Some("BadHdr"),
            Some("BadData"),
            None,
        )
    )
}

/// Parses a boolean digest flag (`true`/`1`/`yes`/`on` or `false`/`0`/`no`/`off`).
fn parse_bool(raw: &str) -> Result<bool, Errno> {
    match raw {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(Errno::Einval),
    }
}

/// Parses a single non-header line into an [`NvmeCtrlDgstEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count, invalid boolean, or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeCtrlDgstEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let qid_raw = fields.next().ok_or(Errno::Einval)?;
    let hdr_raw = fields.next().ok_or(Errno::Einval)?;
    let data_raw = fields.next().ok_or(Errno::Einval)?;
    let bad_hdr_raw = fields.next().ok_or(Errno::Einval)?;
    let bad_data_raw = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let qid = qid_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let hdr_digest = parse_bool(hdr_raw)?;
    let data_digest = parse_bool(data_raw)?;
    let bad_hdr_cnt = bad_hdr_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let bad_data_cnt = bad_data_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeCtrlDgstEntry {
        ctrl_id,
        qid,
        hdr_digest,
        data_digest,
        bad_hdr_cnt,
        bad_data_cnt,
    }))
}

/// Parses a full NVMe-oF controller digest verification stats table into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmeCtrlDgstEntry<'a>]) -> Result<usize, Errno> {
    let mut count: usize = 0;
    for line in input.lines() {
        if let Some(entry) = parse_line(line)? {
            let slot = out.get_mut(count).ok_or(Errno::Enomem)?;
            *slot = entry;
            count = count.checked_add(1).ok_or(Errno::Enomem)?;
        }
    }
    Ok(count)
}

/// Returns the first entry matching `ctrl_id`, if present.
pub fn find_by_ctrl_id<'a>(
    entries: &'a [NvmeCtrlDgstEntry<'a>],
    ctrl_id: &str,
) -> Option<&'a NvmeCtrlDgstEntry<'a>> {
    entries.iter().find(|entry| entry.ctrl_id == ctrl_id)
}

/// Returns the first entry matching `qid`, if present.
pub fn find_by_qid<'a>(
    entries: &'a [NvmeCtrlDgstEntry<'a>],
    qid: u16,
) -> Option<&'a NvmeCtrlDgstEntry<'a>> {
    entries.iter().find(|entry| entry.qid == qid)
}

/// Returns the first entry matching `hdr_digest`, if present.
pub fn find_by_hdr_digest<'a>(
    entries: &'a [NvmeCtrlDgstEntry<'a>],
    hdr_digest: bool,
) -> Option<&'a NvmeCtrlDgstEntry<'a>> {
    entries.iter().find(|entry| entry.hdr_digest == hdr_digest)
}

/// Counts entries matching `ctrl_id`.
pub fn count_by_ctrl_id(entries: &[NvmeCtrlDgstEntry<'_>], ctrl_id: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.ctrl_id == ctrl_id)
        .count()
}

/// Counts entries matching `qid`.
pub fn count_by_qid(entries: &[NvmeCtrlDgstEntry<'_>], qid: u16) -> usize {
    entries.iter().filter(|entry| entry.qid == qid).count()
}

/// Counts entries matching `hdr_digest`.
pub fn count_by_hdr_digest(entries: &[NvmeCtrlDgstEntry<'_>], hdr_digest: bool) -> usize {
    entries
        .iter()
        .filter(|entry| entry.hdr_digest == hdr_digest)
        .count()
}
