#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF port-level fused compare-and-write queue latency and collision counter table parser and lookup crate.
//!
//! Parses lines of the form:
//! `port_id nsid fused_iops avg_us collisions state`
//! with an optional header line:
//! `Port  Nsid  FusedIops  AvgUs  Collisions  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF port-level fused compare-and-write entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortFusedEntry<'a> {
    /// Target port identifier (`u16`).
    pub port_id: u16,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Fused operation IOPS (`u64`).
    pub fused_iops: u64,
    /// Average fused operation latency in microseconds (`u32`).
    pub avg_us: u32,
    /// Total collision count (`u64`).
    pub collisions: u64,
    /// Port fused operation state string (e.g. `active`, `contended`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF port fused operation table header.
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
            Some("Port"),
            Some("Nsid"),
            Some("FusedIops"),
            Some("AvgUs"),
            Some("Collisions"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmePortFusedEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmePortFusedEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let port_id_raw = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let fused_iops_raw = fields.next().ok_or(Errno::Einval)?;
    let avg_us_raw = fields.next().ok_or(Errno::Einval)?;
    let collisions_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = port_id_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let fused_iops = fused_iops_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let avg_us = avg_us_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let collisions = collisions_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmePortFusedEntry {
        port_id,
        nsid,
        fused_iops,
        avg_us,
        collisions,
        state,
    }))
}

/// Parses a full NVMe-oF port-level fused compare-and-write table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(
    input: &'a str,
    out: &mut [NvmePortFusedEntry<'a>],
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

/// Returns the first entry matching `port_id`, if present.
pub fn find_by_port_id<'a>(
    entries: &'a [NvmePortFusedEntry<'a>],
    port_id: u16,
) -> Option<&'a NvmePortFusedEntry<'a>> {
    entries.iter().find(|entry| entry.port_id == port_id)
}

/// Returns the first entry matching `nsid`, if present.
pub fn find_by_nsid<'a>(
    entries: &'a [NvmePortFusedEntry<'a>],
    nsid: u32,
) -> Option<&'a NvmePortFusedEntry<'a>> {
    entries.iter().find(|entry| entry.nsid == nsid)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmePortFusedEntry<'a>],
    state: &str,
) -> Option<&'a NvmePortFusedEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `port_id`.
pub fn count_by_port_id(entries: &[NvmePortFusedEntry<'_>], port_id: u16) -> usize {
    entries
        .iter()
        .filter(|entry| entry.port_id == port_id)
        .count()
}

/// Counts entries matching `nsid`.
pub fn count_by_nsid(entries: &[NvmePortFusedEntry<'_>], nsid: u32) -> usize {
    entries.iter().filter(|entry| entry.nsid == nsid).count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmePortFusedEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
