#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF controller-to-port keep-alive state table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id port_id kato_ms idle_ms ka_sent state`
//! with an optional header line:
//! `Ctrl  Port  KatoMs  IdleMs  KaSent  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF controller-to-port keep-alive state entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlKatoEntry<'a> {
    /// Controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// NVMe-oF target port identifier (`u16`).
    pub port_id: u16,
    /// Configured keep-alive timeout in milliseconds (`u32`).
    pub kato_ms: u32,
    /// Milliseconds elapsed while idle (`u64`).
    pub idle_ms: u64,
    /// Total keep-alive commands sent (`u64`).
    pub ka_sent: u64,
    /// Keep-alive state string (e.g. `active`, `idle`, `timeout`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF controller KATO table header.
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
            Some("Port"),
            Some("KatoMs"),
            Some("IdleMs"),
            Some("KaSent"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmeCtrlKatoEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeCtrlKatoEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let port_raw = fields.next().ok_or(Errno::Einval)?;
    let kato_raw = fields.next().ok_or(Errno::Einval)?;
    let idle_raw = fields.next().ok_or(Errno::Einval)?;
    let ka_sent_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = port_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let kato_ms = kato_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let idle_ms = idle_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let ka_sent = ka_sent_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeCtrlKatoEntry {
        ctrl_id,
        port_id,
        kato_ms,
        idle_ms,
        ka_sent,
        state,
    }))
}

/// Parses a full NVMe-oF controller-to-port keep-alive state table into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmeCtrlKatoEntry<'a>]) -> Result<usize, Errno> {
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
    entries: &'a [NvmeCtrlKatoEntry<'a>],
    ctrl_id: &str,
) -> Option<&'a NvmeCtrlKatoEntry<'a>> {
    entries.iter().find(|entry| entry.ctrl_id == ctrl_id)
}

/// Returns the first entry matching `port_id`, if present.
pub fn find_by_port_id<'a>(
    entries: &'a [NvmeCtrlKatoEntry<'a>],
    port_id: u16,
) -> Option<&'a NvmeCtrlKatoEntry<'a>> {
    entries.iter().find(|entry| entry.port_id == port_id)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeCtrlKatoEntry<'a>],
    state: &str,
) -> Option<&'a NvmeCtrlKatoEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `ctrl_id`.
pub fn count_by_ctrl_id(entries: &[NvmeCtrlKatoEntry<'_>], ctrl_id: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.ctrl_id == ctrl_id)
        .count()
}

/// Counts entries matching `port_id`.
pub fn count_by_port_id(entries: &[NvmeCtrlKatoEntry<'_>], port_id: u16) -> usize {
    entries
        .iter()
        .filter(|entry| entry.port_id == port_id)
        .count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeCtrlKatoEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}