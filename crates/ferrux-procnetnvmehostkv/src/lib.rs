#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF host Key-Value (KV) namespace command and key-count table parser and lookup crate.
//!
//! Parses lines of the form:
//! `hostnqn nsid key_cnt store_ops retrieve_ops state`
//! with an optional header line:
//! `HostNQN  Nsid  Keys  Stores  Retrieves  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF host Key-Value (KV) namespace command and key-count entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeHostKvEntry<'a> {
    /// Host NVMe Qualified Name (NQN).
    pub hostnqn: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Current number of keys stored (`u64`).
    pub key_cnt: u64,
    /// Total KV Store operations executed (`u64`).
    pub store_ops: u64,
    /// Total KV Retrieve operations executed (`u64`).
    pub retrieve_ops: u64,
    /// Namespace state string (e.g. `live`, `readonly`, `offline`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF host KV table header.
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
            Some("Keys"),
            Some("Stores"),
            Some("Retrieves"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmeHostKvEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeHostKvEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let hostnqn = fields.next().ok_or(Errno::Einval)?;
    let nsid_raw = fields.next().ok_or(Errno::Einval)?;
    let keys_raw = fields.next().ok_or(Errno::Einval)?;
    let stores_raw = fields.next().ok_or(Errno::Einval)?;
    let retrieves_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let key_cnt = keys_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let store_ops = stores_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let retrieve_ops = retrieves_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeHostKvEntry {
        hostnqn,
        nsid,
        key_cnt,
        store_ops,
        retrieve_ops,
        state,
    }))
}

/// Parses a full NVMe-oF host Key-Value (KV) namespace command and key-count table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmeHostKvEntry<'a>]) -> Result<usize, Errno> {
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
    entries: &'a [NvmeHostKvEntry<'a>],
    hostnqn: &str,
) -> Option<&'a NvmeHostKvEntry<'a>> {
    entries.iter().find(|entry| entry.hostnqn == hostnqn)
}

/// Returns the first entry matching `nsid`, if present.
pub fn find_by_nsid<'a>(
    entries: &'a [NvmeHostKvEntry<'a>],
    nsid: u32,
) -> Option<&'a NvmeHostKvEntry<'a>> {
    entries.iter().find(|entry| entry.nsid == nsid)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeHostKvEntry<'a>],
    state: &str,
) -> Option<&'a NvmeHostKvEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `hostnqn`.
pub fn count_by_hostnqn(entries: &[NvmeHostKvEntry<'_>], hostnqn: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.hostnqn == hostnqn)
        .count()
}

/// Counts entries matching `nsid`.
pub fn count_by_nsid(entries: &[NvmeHostKvEntry<'_>], nsid: u32) -> usize {
    entries.iter().filter(|entry| entry.nsid == nsid).count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeHostKvEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
