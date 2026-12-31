#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF host Write Zeroes command counter and deallocate table parser and lookup crate.
//!
//! Parses lines of the form:
//! `hostnqn nsid wz_ops zeroed_blocks dealloc_ops state`
//! with an optional header line:
//! `HostNQN  Nsid  WzOps  Blocks  DeallocOps  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF host Write Zeroes command counter and deallocate entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeHostWzEntry<'a> {
    /// Host NVMe Qualified Name (`hostnqn`).
    pub hostnqn: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Total Write Zeroes operations (`u64`).
    pub wz_ops: u64,
    /// Total zeroed blocks (`u64`).
    pub zeroed_blocks: u64,
    /// Total deallocate operations (`u64`).
    pub dealloc_ops: u64,
    /// Host Write Zeroes state string (e.g. `enabled`, `throttled`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF host Write Zeroes table header.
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
            Some("Nsid"),
            Some("WzOps"),
            Some("Blocks"),
            Some("DeallocOps"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmeHostWzEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeHostWzEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let hostnqn = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let wz_ops_raw = fields.next().ok_or(Errno::Einval)?;
    let zeroed_blocks_raw = fields.next().ok_or(Errno::Einval)?;
    let dealloc_ops_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let wz_ops = wz_ops_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let zeroed_blocks = zeroed_blocks_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let dealloc_ops = dealloc_ops_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeHostWzEntry {
        hostnqn,
        nsid,
        wz_ops,
        zeroed_blocks,
        dealloc_ops,
        state,
    }))
}

/// Parses a full NVMe-oF host Write Zeroes command counter and deallocate table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmeHostWzEntry<'a>]) -> Result<usize, Errno> {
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
    entries: &'a [NvmeHostWzEntry<'a>],
    hostnqn: &str,
) -> Option<&'a NvmeHostWzEntry<'a>> {
    entries.iter().find(|entry| entry.hostnqn == hostnqn)
}

/// Returns the first entry matching `nsid`, if present.
pub fn find_by_nsid<'a>(
    entries: &'a [NvmeHostWzEntry<'a>],
    nsid: u32,
) -> Option<&'a NvmeHostWzEntry<'a>> {
    entries.iter().find(|entry| entry.nsid == nsid)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeHostWzEntry<'a>],
    state: &str,
) -> Option<&'a NvmeHostWzEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `hostnqn`.
pub fn count_by_hostnqn(entries: &[NvmeHostWzEntry<'_>], hostnqn: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.hostnqn == hostnqn)
        .count()
}

/// Counts entries matching `nsid`.
pub fn count_by_nsid(entries: &[NvmeHostWzEntry<'_>], nsid: u32) -> usize {
    entries.iter().filter(|entry| entry.nsid == nsid).count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeHostWzEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
