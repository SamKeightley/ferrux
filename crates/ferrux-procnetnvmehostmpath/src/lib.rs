#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF host-to-subsystem multipath group and active path table parser and lookup crate.
//!
//! Parses lines of the form:
//! `hostnqn subnqn nsid iopolicy active_paths state`
//! with an optional header line:
//! `HostNQN  SubNQN  Nsid  IoPolicy  ActivePaths  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF host-to-subsystem multipath group entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeHostMpathEntry<'a> {
    /// Host NVMe Qualified Name (NQN).
    pub hostnqn: &'a str,
    /// Subsystem NVMe Qualified Name (NQN).
    pub subnqn: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Multipath I/O policy string (e.g. `numa`, `round-robin`, `queue-depth`).
    pub iopolicy: &'a str,
    /// Number of active paths in the multipath group (`u16`).
    pub active_paths: u16,
    /// Multipath group state string (e.g. `live`, `degraded`, `offline`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF host multipath table header.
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
            Some("HostNQN"),
            Some("SubNQN"),
            Some("Nsid"),
            Some("IoPolicy"),
            Some("ActivePaths"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmeHostMpathEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeHostMpathEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let hostnqn = fields.next().ok_or(Errno::Einval)?;
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let iopolicy = fields.next().ok_or(Errno::Einval)?;
    let active_paths_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let active_paths = active_paths_raw.parse::<u16>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeHostMpathEntry {
        hostnqn,
        subnqn,
        nsid,
        iopolicy,
        active_paths,
        state,
    }))
}

/// Parses a full NVMe-oF host-to-subsystem multipath group table into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(
    input: &'a str,
    out: &mut [NvmeHostMpathEntry<'a>],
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

/// Returns the first entry matching `hostnqn`, if present.
pub fn find_by_hostnqn<'a>(
    entries: &'a [NvmeHostMpathEntry<'a>],
    hostnqn: &str,
) -> Option<&'a NvmeHostMpathEntry<'a>> {
    entries.iter().find(|entry| entry.hostnqn == hostnqn)
}

/// Returns the first entry matching `subnqn`, if present.
pub fn find_by_subnqn<'a>(
    entries: &'a [NvmeHostMpathEntry<'a>],
    subnqn: &str,
) -> Option<&'a NvmeHostMpathEntry<'a>> {
    entries.iter().find(|entry| entry.subnqn == subnqn)
}

/// Returns the first entry matching `iopolicy`, if present.
pub fn find_by_iopolicy<'a>(
    entries: &'a [NvmeHostMpathEntry<'a>],
    iopolicy: &str,
) -> Option<&'a NvmeHostMpathEntry<'a>> {
    entries.iter().find(|entry| entry.iopolicy == iopolicy)
}

/// Counts entries matching `hostnqn`.
pub fn count_by_hostnqn(entries: &[NvmeHostMpathEntry<'_>], hostnqn: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.hostnqn == hostnqn)
        .count()
}

/// Counts entries matching `subnqn`.
pub fn count_by_subnqn(entries: &[NvmeHostMpathEntry<'_>], subnqn: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.subnqn == subnqn)
        .count()
}

/// Counts entries matching `iopolicy`.
pub fn count_by_iopolicy(entries: &[NvmeHostMpathEntry<'_>], iopolicy: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.iopolicy == iopolicy)
        .count()
}
