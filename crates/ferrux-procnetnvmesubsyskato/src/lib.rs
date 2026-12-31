#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF subsystem-to-keep-alive policy override table parser and lookup crate.
//!
//! Parses lines of the form:
//! `subnqn kato_ms ctrl_loss_tmo reconnect_delay max_reconnects state`
//! with an optional header line:
//! `SubNQN  KatoMs  LossTmo  ReconnDelay  MaxReconn  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF subsystem-to-keep-alive policy override entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysKatoEntry<'a> {
    /// Subsystem NVMe Qualified Name (NQN).
    pub subnqn: &'a str,
    /// Keep-alive timeout override in milliseconds (`u32`).
    pub kato_ms: u32,
    /// Controller loss timeout in seconds (`i32`; `-1` denotes infinite).
    pub ctrl_loss_tmo: i32,
    /// Delay between reconnect attempts in seconds (`u32`).
    pub reconnect_delay: u32,
    /// Maximum number of reconnect attempts (`u32`).
    pub max_reconnects: u32,
    /// Policy state string (e.g. `active`, `override`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF subsystem KATO policy table header.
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
            Some("KatoMs"),
            Some("LossTmo"),
            Some("ReconnDelay"),
            Some("MaxReconn"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmeSubsysKatoEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmeSubsysKatoEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let kato_raw = fields.next().ok_or(Errno::Einval)?;
    let loss_tmo_raw = fields.next().ok_or(Errno::Einval)?;
    let reconnect_delay_raw = fields.next().ok_or(Errno::Einval)?;
    let max_reconnects_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let kato_ms = kato_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let ctrl_loss_tmo = loss_tmo_raw.parse::<i32>().map_err(|_| Errno::Einval)?;
    let reconnect_delay = reconnect_delay_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let max_reconnects = max_reconnects_raw.parse::<u32>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmeSubsysKatoEntry {
        subnqn,
        kato_ms,
        ctrl_loss_tmo,
        reconnect_delay,
        max_reconnects,
        state,
    }))
}

/// Parses a full NVMe-oF subsystem-to-keep-alive policy override table into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmeSubsysKatoEntry<'a>]) -> Result<usize, Errno> {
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
    entries: &'a [NvmeSubsysKatoEntry<'a>],
    subnqn: &str,
) -> Option<&'a NvmeSubsysKatoEntry<'a>> {
    entries.iter().find(|entry| entry.subnqn == subnqn)
}

/// Returns the first entry matching `kato_ms`, if present.
pub fn find_by_kato_ms<'a>(
    entries: &'a [NvmeSubsysKatoEntry<'a>],
    kato_ms: u32,
) -> Option<&'a NvmeSubsysKatoEntry<'a>> {
    entries.iter().find(|entry| entry.kato_ms == kato_ms)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmeSubsysKatoEntry<'a>],
    state: &str,
) -> Option<&'a NvmeSubsysKatoEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `subnqn`.
pub fn count_by_subnqn(entries: &[NvmeSubsysKatoEntry<'_>], subnqn: &str) -> usize {
    entries
        .iter()
        .filter(|entry| entry.subnqn == subnqn)
        .count()
}

/// Counts entries matching `kato_ms`.
pub fn count_by_kato_ms(entries: &[NvmeSubsysKatoEntry<'_>], kato_ms: u32) -> usize {
    entries
        .iter()
        .filter(|entry| entry.kato_ms == kato_ms)
        .count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmeSubsysKatoEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
