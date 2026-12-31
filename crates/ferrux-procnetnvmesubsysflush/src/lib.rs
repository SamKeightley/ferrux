#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF subsystem-level Flush barrier policy, timeout, and volatile-write-cache table parser and lookup crate.
//!
//! Parses lines of the form:
//! `subnqn nsid vwc_enabled timeout_ms pending_flushes state`
//! with an optional header line:
//! `SubNQN  Nsid  Vwc  TimeoutMs  Pending  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF subsystem-level Flush barrier policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysFlushEntry<'a> {
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Whether volatile write cache is enabled (`bool`).
    pub vwc_enabled: bool,
    /// Flush timeout in milliseconds (`u64`).
    pub timeout_ms: u64,
    /// Number of pending flush barriers (`u64`).
    pub pending_flushes: u64,
    /// Policy state string (e.g. `active`, `draining`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF subsystem Flush table header.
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
            Some("Nsid"),
            Some("Vwc"),
            Some("TimeoutMs"),
            Some("Pending"),
            Some("State"),
            None,
        )
    )
}

/// Parses a boolean field token (`true`/`1`/`yes`/`on` or `false`/`0`/`no`/`off`).
fn parse_bool(raw: &str) -> Result<bool, Errno> {
    match raw {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(Errno::Einval),
    }
}

/// Parses a single non-header line into an [`NvmeSubsysFlushEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric/boolean field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeSubsysFlushEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let vwc_raw = fields.next().ok_or(Errno::Einval)?;
    let timeout_raw = fields.next().ok_or(Errno::Einval)?;
    let pending_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let vwc_enabled = parse_bool(vwc_raw)?;
    let timeout_ms = timeout_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let pending_flushes = pending_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeSubsysFlushEntry {
        subnqn,
        nsid,
        vwc_enabled,
        timeout_ms,
        pending_flushes,
        state,
    }))
}

/// Parses a full NVMe-oF subsystem-level Flush barrier policy table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(
    input: &'a str,
    out: &mut [NvmeSubsysFlushEntry<'a>],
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

/// Returns the first entry matching `subnqn`, if present.
pub fn find_by_subnqn<'a>(
    entries: &'a [NvmeSubsysFlushEntry<'a>],
    subnqn: &str,
) -> Option<&'a NvmeSubsysFlushEntry<'a>> {
    entries.iter().find(|entry| entry.subnqn == subnqn)
}

/// Returns the first entry matching `nsid`, if present.
pub fn find_by_nsid<'a>(
    entries: &'a [NvmeSubsysFlushEntry<'a>],
    nsid: u32,
) -> Option<&'a NvmeSubsysFlushEntry<'a>> {
    entries.iter().find(|entry| entry.nsid == nsid)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeSubsysFlushEntry<'a>],
    state: &str,
) -> Option<&'a NvmeSubsysFlushEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `subnqn`.
pub fn count_by_subnqn(entries: &[NvmeSubsysFlushEntry<'_>], subnqn: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.subnqn == subnqn)
        .count()
}

/// Counts entries matching `nsid`.
pub fn count_by_nsid(entries: &[NvmeSubsysFlushEntry<'_>], nsid: u32) -> usize {
    entries.iter().filter(|entry| entry.nsid == nsid).count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeSubsysFlushEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
