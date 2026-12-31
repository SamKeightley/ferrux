#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF subsystem-level Compare capability, max-blocks, and mismatch policy table parser and lookup crate.
//!
//! Parses lines of the form:
//! `subnqn nsid compare_supported max_blocks allow_fused state`
//! with an optional header line:
//! `SubNQN  Nsid  Supported  MaxBlocks  AllowFused  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF subsystem-level Compare capability and policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysCompareEntry<'a> {
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Whether Compare is supported on this namespace (`bool`).
    pub compare_supported: bool,
    /// Maximum blocks per Compare command (`u64`).
    pub max_blocks: u64,
    /// Whether fused Compare+Write operations are allowed (`bool`).
    pub allow_fused: bool,
    /// Policy state string (e.g. `enabled`, `restricted`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF subsystem Compare table header.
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
            Some("Supported"),
            Some("MaxBlocks"),
            Some("AllowFused"),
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

/// Parses a single non-header line into an [`NvmeSubsysCompareEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric/boolean field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeSubsysCompareEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let supported_raw = fields.next().ok_or(Errno::Einval)?;
    let max_blocks_raw = fields.next().ok_or(Errno::Einval)?;
    let allow_fused_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let compare_supported = parse_bool(supported_raw)?;
    let max_blocks = max_blocks_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let allow_fused = parse_bool(allow_fused_raw)?;

    Ok(Some(NvmeSubsysCompareEntry {
        subnqn,
        nsid,
        compare_supported,
        max_blocks,
        allow_fused,
        state,
    }))
}

/// Parses a full NVMe-oF subsystem-level Compare capability and policy table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(
    input: &'a str,
    out: &mut [NvmeSubsysCompareEntry<'a>],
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
    entries: &'a [NvmeSubsysCompareEntry<'a>],
    subnqn: &str,
) -> Option<&'a NvmeSubsysCompareEntry<'a>> {
    entries.iter().find(|entry| entry.subnqn == subnqn)
}

/// Returns the first entry matching `nsid`, if present.
pub fn find_by_nsid<'a>(
    entries: &'a [NvmeSubsysCompareEntry<'a>],
    nsid: u32,
) -> Option<&'a NvmeSubsysCompareEntry<'a>> {
    entries.iter().find(|entry| entry.nsid == nsid)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeSubsysCompareEntry<'a>],
    state: &str,
) -> Option<&'a NvmeSubsysCompareEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `subnqn`.
pub fn count_by_subnqn(entries: &[NvmeSubsysCompareEntry<'_>], subnqn: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.subnqn == subnqn)
        .count()
}

/// Counts entries matching `nsid`.
pub fn count_by_nsid(entries: &[NvmeSubsysCompareEntry<'_>], nsid: u32) -> usize {
    entries.iter().filter(|entry| entry.nsid == nsid).count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeSubsysCompareEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
