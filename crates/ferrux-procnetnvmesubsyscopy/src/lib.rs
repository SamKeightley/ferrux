#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF subsystem-level Simple Copy max-single-source and max-copy-length policy table parser and lookup crate.
//!
//! Parses lines of the form:
//! `subnqn nsid max_src_mb max_copy_mb max_descs state`
//! with an optional header line:
//! `SubNQN  Nsid  MaxSrcMB  MaxCopyMB  MaxDescs  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF subsystem-level Simple Copy policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysCopyEntry<'a> {
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Maximum single source length in MiB (`u32`).
    pub max_src_mb: u32,
    /// Maximum total copy length in MiB (`u32`).
    pub max_copy_mb: u32,
    /// Maximum number of source range descriptors (`u16`).
    pub max_descs: u16,
    /// Policy state string (e.g. `enabled`, `limited`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF subsystem Simple Copy table header.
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
            Some("MaxSrcMB"),
            Some("MaxCopyMB"),
            Some("MaxDescs"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmeSubsysCopyEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeSubsysCopyEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let max_src_mb_raw = fields.next().ok_or(Errno::Einval)?;
    let max_copy_mb_raw = fields.next().ok_or(Errno::Einval)?;
    let max_descs_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let max_src_mb = max_src_mb_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let max_copy_mb = max_copy_mb_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let max_descs = max_descs_raw.parse::<u16>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeSubsysCopyEntry {
        subnqn,
        nsid,
        max_src_mb,
        max_copy_mb,
        max_descs,
        state,
    }))
}

/// Parses a full NVMe-oF subsystem-level Simple Copy policy table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmeSubsysCopyEntry<'a>]) -> Result<usize, Errno> {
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
    entries: &'a [NvmeSubsysCopyEntry<'a>],
    subnqn: &str,
) -> Option<&'a NvmeSubsysCopyEntry<'a>> {
    entries.iter().find(|entry| entry.subnqn == subnqn)
}

/// Returns the first entry matching `nsid`, if present.
pub fn find_by_nsid<'a>(
    entries: &'a [NvmeSubsysCopyEntry<'a>],
    nsid: u32,
) -> Option<&'a NvmeSubsysCopyEntry<'a>> {
    entries.iter().find(|entry| entry.nsid == nsid)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeSubsysCopyEntry<'a>],
    state: &str,
) -> Option<&'a NvmeSubsysCopyEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `subnqn`.
pub fn count_by_subnqn(entries: &[NvmeSubsysCopyEntry<'_>], subnqn: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.subnqn == subnqn)
        .count()
}

/// Counts entries matching `nsid`.
pub fn count_by_nsid(entries: &[NvmeSubsysCopyEntry<'_>], nsid: u32) -> usize {
    entries.iter().filter(|entry| entry.nsid == nsid).count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeSubsysCopyEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
