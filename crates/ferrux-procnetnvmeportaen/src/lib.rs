#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF port-level asynchronous event notification (AEN) mask and throttle counter table parser and lookup crate.
//!
//! Parses lines of the form:
//! `port_id event_type masked sent_cnt dropped_cnt state`
//! with an optional header line:
//! `Port  EventType  Masked  Sent  Dropped  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF port-level AEN mask and throttle counter entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortAenEntry<'a> {
    /// Target port identifier (`u16`).
    pub port_id: u16,
    /// Asynchronous event type string (e.g. `ns-attr`, `ana-change`, `discovery`).
    pub event_type: &'a str,
    /// Whether the event type is currently masked on this port.
    pub masked: bool,
    /// Total AENs sent for this event type (`u64`).
    pub sent_cnt: u64,
    /// Total AENs dropped due to throttling or masking (`u64`).
    pub dropped_cnt: u64,
    /// AEN rule state string (e.g. `active`, `throttled`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF port AEN table header.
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
            Some("EventType"),
            Some("Masked"),
            Some("Sent"),
            Some("Dropped"),
            Some("State"),
            None,
        )
    )
}

/// Parses a boolean mask flag (`0`/`1`, `false`/`true`, `no`/`yes`).
fn parse_bool(raw: &str) -> Result<bool, Errno> {
    match raw {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => Err(Errno::Einval),
    }
}

/// Parses a single non-header line into an [`NvmePortAenEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric/boolean field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmePortAenEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let port_raw = fields.next().ok_or(Errno::Einval)?;
    let event_type = fields.next().ok_or(Errno::Einval)?;
    let masked_raw = fields.next().ok_or(Errno::Einval)?;
    let sent_raw = fields.next().ok_or(Errno::Einval)?;
    let dropped_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = port_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let masked = parse_bool(masked_raw)?;
    let sent_cnt = sent_raw.parse::<u64>().map_err(|_| Errno::Einval)?;
    let dropped_cnt = dropped_raw.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmePortAenEntry {
        port_id,
        event_type,
        masked,
        sent_cnt,
        dropped_cnt,
        state,
    }))
}

/// Parses a full NVMe-oF port-level AEN mask and throttle counter table
/// into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmePortAenEntry<'a>]) -> Result<usize, Errno> {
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
    entries: &'a [NvmePortAenEntry<'a>],
    port_id: u16,
) -> Option<&'a NvmePortAenEntry<'a>> {
    entries.iter().find(|entry| entry.port_id == port_id)
}

/// Returns the first entry matching `event_type`, if present.
pub fn find_by_event_type<'a>(
    entries: &'a [NvmePortAenEntry<'a>],
    event_type: &str,
) -> Option<&'a NvmePortAenEntry<'a>> {
    entries.iter().find(|entry| entry.event_type == event_type)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmePortAenEntry<'a>],
    state: &str,
) -> Option<&'a NvmePortAenEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `port_id`.
pub fn count_by_port_id(entries: &[NvmePortAenEntry<'_>], port_id: u16) -> usize {
    entries
        .iter()
        .filter(|entry| entry.port_id == port_id)
        .count()
}

/// Counts entries matching `event_type`.
pub fn count_by_event_type(entries: &[NvmePortAenEntry<'_>], event_type: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.event_type == event_type)
        .count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmePortAenEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
