#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF controller persistent reservation command and status table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id nsid rkey pr_action status_code state`
//! with an optional header line:
//! `Ctrl  Nsid  RKey  Action  Status  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF controller persistent reservation command and status entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlResEntry<'a> {
    /// Controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Reservation key (`u64`, decimal or `0x`/`0X`-prefixed hex).
    pub rkey: u64,
    /// Persistent reservation action string (e.g. `register`, `acquire`, `preempt`, `release`).
    pub pr_action: &'a str,
    /// NVMe status code (`u16`, decimal or `0x`/`0X`-prefixed hex).
    pub status_code: u16,
    /// Command/reservation state string (e.g. `ok`, `conflict`, `pending`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF controller reservation table header.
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
            Some("Nsid"),
            Some("RKey"),
            Some("Action"),
            Some("Status"),
            Some("State"),
            None,
        )
    )
}

/// Parses a `u64` encoded in either decimal or `0x`/`0X`-prefixed hexadecimal.
fn parse_u64_flex(raw: &str) -> Result<u64, Errno> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| Errno::Einval)
    } else {
        raw.parse::<u64>().map_err(|_| Errno::Einval)
    }
}

/// Parses a `u16` encoded in either decimal or `0x`/`0X`-prefixed hexadecimal.
fn parse_u16_flex(raw: &str) -> Result<u16, Errno> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).map_err(|_| Errno::Einval)
    } else {
        raw.parse::<u16>().map_err(|_| Errno::Einval)
    }
}

/// Parses a single non-header line into an [`NvmeCtrlResEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeCtrlResEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let rkey_raw = fields.next().ok_or(Errno::Einval)?;
    let pr_action = fields.next().ok_or(Errno::Einval)?;
    let status_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let rkey = parse_u64_flex(rkey_raw)?;
    let status_code = parse_u16_flex(status_raw)?;

    Ok(Some(NvmeCtrlResEntry {
        ctrl_id,
        nsid,
        rkey,
        pr_action,
        status_code,
        state,
    }))
}

/// Parses a full NVMe-oF controller persistent reservation command and status table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmeCtrlResEntry<'a>]) -> Result<usize, Errno> {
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
    entries: &'a [NvmeCtrlResEntry<'a>],
    ctrl_id: &str,
) -> Option<&'a NvmeCtrlResEntry<'a>> {
    entries.iter().find(|entry| entry.ctrl_id == ctrl_id)
}

/// Returns the first entry matching `nsid`, if present.
pub fn find_by_nsid<'a>(
    entries: &'a [NvmeCtrlResEntry<'a>],
    nsid: u32,
) -> Option<&'a NvmeCtrlResEntry<'a>> {
    entries.iter().find(|entry| entry.nsid == nsid)
}

/// Returns the first entry matching `pr_action`, if present.
pub fn find_by_pr_action<'a>(
    entries: &'a [NvmeCtrlResEntry<'a>],
    pr_action: &str,
) -> Option<&'a NvmeCtrlResEntry<'a>> {
    entries.iter().find(|entry| entry.pr_action == pr_action)
}

/// Counts entries matching `ctrl_id`.
pub fn count_by_ctrl_id(entries: &[NvmeCtrlResEntry<'_>], ctrl_id: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.ctrl_id == ctrl_id)
        .count()
}

/// Counts entries matching `nsid`.
pub fn count_by_nsid(entries: &[NvmeCtrlResEntry<'_>], nsid: u32) -> usize {
    entries.iter().filter(|entry| entry.nsid == nsid).count()
}

/// Counts entries matching `pr_action`.
pub fn count_by_pr_action(entries: &[NvmeCtrlResEntry<'_>], pr_action: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.pr_action == pr_action)
        .count()
}
