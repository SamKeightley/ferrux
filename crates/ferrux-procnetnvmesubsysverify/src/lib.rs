#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF subsystem-level Verify command policy and max-range limit table parser and lookup crate.
//!
//! Parses lines of the form:
//! `subnqn nsid max_blocks pi_check strict_mode state`
//! with an optional header line:
//! `SubNQN  Nsid  MaxBlocks  PiCheck  Strict  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF subsystem-level Verify command policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysVerifyEntry<'a> {
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Maximum blocks per Verify command (`u32`).
    pub max_blocks: u32,
    /// Whether protection information checking is enabled (`bool`).
    pub pi_check: bool,
    /// Whether strict verification mode is enabled (`bool`).
    pub strict_mode: bool,
    /// Policy state string (e.g. `enabled`, `enforced`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF subsystem Verify table header.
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
            Some("MaxBlocks"),
            Some("PiCheck"),
            Some("Strict"),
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

/// Parses a single non-header line into an [`NvmeSubsysVerifyEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric/boolean field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeSubsysVerifyEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let max_blocks_raw = fields.next().ok_or(Errno::Einval)?;
    let pi_check_raw = fields.next().ok_or(Errno::Einval)?;
    let strict_mode_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let max_blocks = max_blocks_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let pi_check = parse_bool(pi_check_raw)?;
    let strict_mode = parse_bool(strict_mode_raw)?;

    Ok(Some(NvmeSubsysVerifyEntry {
        subnqn,
        nsid,
        max_blocks,
        pi_check,
        strict_mode,
        state,
    }))
}

/// Parses a full NVMe-oF subsystem-level Verify command policy table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(
    input: &'a str,
    out: &mut [NvmeSubsysVerifyEntry<'a>],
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
    entries: &'a [NvmeSubsysVerifyEntry<'a>],
    subnqn: &str,
) -> Option<&'a NvmeSubsysVerifyEntry<'a>> {
    entries.iter().find(|entry| entry.subnqn == subnqn)
}

/// Returns the first entry matching `nsid`, if present.
pub fn find_by_nsid<'a>(
    entries: &'a [NvmeSubsysVerifyEntry<'a>],
    nsid: u32,
) -> Option<&'a NvmeSubsysVerifyEntry<'a>> {
    entries.iter().find(|entry| entry.nsid == nsid)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeSubsysVerifyEntry<'a>],
    state: &str,
) -> Option<&'a NvmeSubsysVerifyEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `subnqn`.
pub fn count_by_subnqn(entries: &[NvmeSubsysVerifyEntry<'_>], subnqn: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.subnqn == subnqn)
        .count()
}

/// Counts entries matching `nsid`.
pub fn count_by_nsid(entries: &[NvmeSubsysVerifyEntry<'_>], nsid: u32) -> usize {
    entries.iter().filter(|entry| entry.nsid == nsid).count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeSubsysVerifyEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
