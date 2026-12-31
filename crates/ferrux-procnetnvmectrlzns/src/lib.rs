#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF controller Zoned Namespaces (ZNS) zone reset and finish counter table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id nsid zone_id resets finishes state`
//! with an optional header line:
//! `Ctrl  Nsid  Zone  Resets  Finishes  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF controller ZNS zone reset and finish counter entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlZnsEntry<'a> {
    /// Controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Zone identifier (`u32`).
    pub zone_id: u32,
    /// Total zone reset operations executed (`u64`).
    pub resets: u64,
    /// Total zone finish operations executed (`u64`).
    pub finishes: u64,
    /// Zone state string (e.g. `empty`, `open`, `closed`, `full`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF controller ZNS table header.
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
            Some("Zone"),
            Some("Resets"),
            Some("Finishes"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmeCtrlZnsEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeCtrlZnsEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let zone_raw = fields.next().ok_or(Errno::Einval)?;
    let resets_raw = fields.next().ok_or(Errno::Einval)?;
    let finishes_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let zone_id = zone_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let resets = resets_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let finishes = finishes_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeCtrlZnsEntry {
        ctrl_id,
        nsid,
        zone_id,
        resets,
        finishes,
        state,
    }))
}

/// Parses a full NVMe-oF controller ZNS zone reset and finish counter table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmeCtrlZnsEntry<'a>]) -> Result<usize, Errno> {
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
    entries: &'a [NvmeCtrlZnsEntry<'a>],
    ctrl_id: &str,
) -> Option<&'a NvmeCtrlZnsEntry<'a>> {
    entries.iter().find(|entry| entry.ctrl_id == ctrl_id)
}

/// Returns the first entry matching `nsid`, if present.
pub fn find_by_nsid<'a>(
    entries: &'a [NvmeCtrlZnsEntry<'a>],
    nsid: u32,
) -> Option<&'a NvmeCtrlZnsEntry<'a>> {
    entries.iter().find(|entry| entry.nsid == nsid)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeCtrlZnsEntry<'a>],
    state: &str,
) -> Option<&'a NvmeCtrlZnsEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `ctrl_id`.
pub fn count_by_ctrl_id(entries: &[NvmeCtrlZnsEntry<'_>], ctrl_id: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.ctrl_id == ctrl_id)
        .count()
}

/// Counts entries matching `nsid`.
pub fn count_by_nsid(entries: &[NvmeCtrlZnsEntry<'_>], nsid: u32) -> usize {
    entries.iter().filter(|entry| entry.nsid == nsid).count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeCtrlZnsEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
