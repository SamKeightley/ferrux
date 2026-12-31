#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF host-to-controller keep-alive timeout (KATO) table parser and lookup crate.
//!
//! Parses lines of the form:
//! `hostnqn ctrl_id kato_ms last_ka_ms missed_cnt state`
//! with an optional header line:
//! `HostNQN  Ctrl  KatoMs  LastKaMs  Missed  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF host-to-controller keep-alive timeout (KATO) entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeHostKatoEntry<'a> {
    /// Host NVMe Qualified Name (NQN).
    pub hostnqn: &'a str,
    /// Controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// Configured keep-alive timeout in milliseconds (`u32`).
    pub kato_ms: u32,
    /// Milliseconds elapsed since the last keep-alive response (`u64`).
    pub last_ka_ms: u64,
    /// Number of consecutive missed keep-alives (`u16`).
    pub missed_cnt: u16,
    /// Keep-alive state string (e.g. `alive`, `degraded`, `expired`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF host KATO table header.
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
            Some("Ctrl"),
            Some("KatoMs"),
            Some("LastKaMs"),
            Some("Missed"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmeHostKatoEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeHostKatoEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let hostnqn = fields.next().ok_or(Errno::Einval)?;
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let kato_raw = fields.next().ok_or(Errno::Einval)?;
    let last_ka_raw = fields.next().ok_or(Errno::Einval)?;
    let missed_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let kato_ms = kato_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let last_ka_ms = last_ka_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let missed_cnt = missed_raw.parse::<u16>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeHostKatoEntry {
        hostnqn,
        ctrl_id,
        kato_ms,
        last_ka_ms,
        missed_cnt,
        state,
    }))
}

/// Parses a full NVMe-oF host-to-controller KATO table into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmeHostKatoEntry<'a>]) -> Result<usize, Errno> {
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
    entries: &'a [NvmeHostKatoEntry<'a>],
    hostnqn: &str,
) -> Option<&'a NvmeHostKatoEntry<'a>> {
    entries.iter().find(|entry| entry.hostnqn == hostnqn)
}

/// Returns the first entry matching `ctrl_id`, if present.
pub fn find_by_ctrl_id<'a>(
    entries: &'a [NvmeHostKatoEntry<'a>],
    ctrl_id: &str,
) -> Option<&'a NvmeHostKatoEntry<'a>> {
    entries.iter().find(|entry| entry.ctrl_id == ctrl_id)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeHostKatoEntry<'a>],
    state: &str,
) -> Option<&'a NvmeHostKatoEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `hostnqn`.
pub fn count_by_hostnqn(entries: &[NvmeHostKatoEntry<'_>], hostnqn: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.hostnqn == hostnqn)
        .count()
}

/// Counts entries matching `ctrl_id`.
pub fn count_by_ctrl_id(entries: &[NvmeHostKatoEntry<'_>], ctrl_id: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.ctrl_id == ctrl_id)
        .count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeHostKatoEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
