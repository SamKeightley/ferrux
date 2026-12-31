#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF controller fused operation sequence and ordering error table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id nsid paired_ops seq_errors aborts state`
//! with an optional header line:
//! `Ctrl  Nsid  Paired  SeqErr  Aborts  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF controller fused operation sequence and ordering error entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlFusedEntry<'a> {
    /// Controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Total paired fused operations (`u64`).
    pub paired_ops: u64,
    /// Total sequence/ordering errors (`u64`).
    pub seq_errors: u64,
    /// Total aborted fused operations (`u64`).
    pub aborts: u64,
    /// Controller fused operation state string (e.g. `enabled`, `degraded`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF controller fused operation table header.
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
            Some("Paired"),
            Some("SeqErr"),
            Some("Aborts"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmeCtrlFusedEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeCtrlFusedEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let paired_raw = fields.next().ok_or(Errno::Einval)?;
    let seq_err_raw = fields.next().ok_or(Errno::Einval)?;
    let aborts_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let paired_ops = paired_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let seq_errors = seq_err_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let aborts = aborts_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeCtrlFusedEntry {
        ctrl_id,
        nsid,
        paired_ops,
        seq_errors,
        aborts,
        state,
    }))
}

/// Parses a full NVMe-oF controller fused operation sequence and ordering error table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(
    input: &'a str,
    out: &mut [NvmeCtrlFusedEntry<'a>],
) -> Result<usize, Errno> {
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
    entries: &'a [NvmeCtrlFusedEntry<'a>],
    ctrl_id: &str,
) -> Option<&'a NvmeCtrlFusedEntry<'a>> {
    entries.iter().find(|entry| entry.ctrl_id == ctrl_id)
}

/// Returns the first entry matching `nsid`, if present.
pub fn find_by_nsid<'a>(
    entries: &'a [NvmeCtrlFusedEntry<'a>],
    nsid: u32,
) -> Option<&'a NvmeCtrlFusedEntry<'a>> {
    entries.iter().find(|entry| entry.nsid == nsid)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeCtrlFusedEntry<'a>],
    state: &str,
) -> Option<&'a NvmeCtrlFusedEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `ctrl_id`.
pub fn count_by_ctrl_id(entries: &[NvmeCtrlFusedEntry<'_>], ctrl_id: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.ctrl_id == ctrl_id)
        .count()
}

/// Counts entries matching `nsid`.
pub fn count_by_nsid(entries: &[NvmeCtrlFusedEntry<'_>], nsid: u32) -> usize {
    entries.iter().filter(|entry| entry.nsid == nsid).count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeCtrlFusedEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
