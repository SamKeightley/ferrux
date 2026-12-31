#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF port-level controller loss timeout and reconnect policy table parser and lookup crate.
//!
//! Parses lines of the form:
//! `port_id ctrl_loss_tmo reconnect_delay max_reconnects active_ctrls state`
//! with an optional header line:
//! `Port  LossTmo  ReconnDelay  MaxReconn  ActiveCtrls  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF port-level controller loss timeout and reconnect policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortLossEntry<'a> {
    /// NVMe-oF target port identifier (`u16`).
    pub port_id: u16,
    /// Controller loss timeout in seconds (`i32`; `-1` denotes infinite).
    pub ctrl_loss_tmo: i32,
    /// Delay between reconnect attempts in seconds (`u32`).
    pub reconnect_delay: u32,
    /// Maximum number of reconnect attempts (`u32`).
    pub max_reconnects: u32,
    /// Number of active controllers bound to the port (`u32`).
    pub active_ctrls: u32,
    /// Port policy state string (e.g. `active`, `draining`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF port loss policy table header.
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
            Some("LossTmo"),
            Some("ReconnDelay"),
            Some("MaxReconn"),
            Some("ActiveCtrls"),
            Some("State"),
            None,
        )
    )
}

/// Parses a single non-header line into an [`NvmePortLossEntry`].
///
/// Blank lines and the optional header line return `Ok(None)`.
/// Malformed lines (wrong field count or invalid numeric field) return `Err(Errno::Einval)`.
pub fn parse_line(line: &str) -> Result<Option<NvmePortLossEntry<'_>>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Ok(None);
    }

    let mut fields = trimmed.split_ascii_whitespace();
    let port_raw = fields.next().ok_or(Errno::Einval)?;
    let loss_tmo_raw = fields.next().ok_or(Errno::Einval)?;
    let reconnect_delay_raw = fields.next().ok_or(Errno::Einval)?;
    let max_reconnects_raw = fields.next().ok_or(Errno::Einval)?;
    let active_ctrls_raw = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;
    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = port_raw.parse::<u16>().map_err(|_| Errno::Einval)?;
    let ctrl_loss_tmo = loss_tmo_raw.parse::<i32>().map_err(|_| Errno::Einval)?;
    let reconnect_delay = reconnect_delay_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let max_reconnects = max_reconnects_raw.parse::<u32>().map_err(|_| Errno::Einval)?;
    let active_ctrls = active_ctrls_raw.parse::<u32>().map_err(|_| Errno::Einval)?;

    Ok(Some(NvmePortLossEntry {
        port_id,
        ctrl_loss_tmo,
        reconnect_delay,
        max_reconnects,
        active_ctrls,
        state,
    }))
}

/// Parses a full NVMe-oF port-level controller loss timeout table into caller-provided storage `out`.
///
/// Returns the number of entries written to `out`.
/// Returns `Err(Errno::Enomem)` if `out` cannot hold all parsed entries, or
/// `Err(Errno::Einval)` if any line is malformed.
pub fn parse_table<'a>(input: &'a str, out: &mut [NvmePortLossEntry<'a>]) -> Result<usize, Errno> {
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
    entries: &'a [NvmePortLossEntry<'a>],
    port_id: u16,
) -> Option<&'a NvmePortLossEntry<'a>> {
    entries.iter().find(|entry| entry.port_id == port_id)
}

/// Returns the first entry matching `ctrl_loss_tmo`, if present.
pub fn find_by_ctrl_loss_tmo<'a>(
    entries: &'a [NvmePortLossEntry<'a>],
    ctrl_loss_tmo: i32,
) -> Option<&'a NvmePortLossEntry<'a>> {
    entries
        .iter()
        .find(|entry| entry.ctrl_loss_tmo == ctrl_loss_tmo)
}

/// Returns the first entry matching `state`, if present.
pub fn find_by_state<'a>(
    entries: &'a [NvmePortLossEntry<'a>],
    state: &str,
) -> Option<&'a NvmePortLossEntry<'a>> {
    entries.iter().find(|entry| entry.state == state)
}

/// Counts entries matching `port_id`.
pub fn count_by_port_id(entries: &[NvmePortLossEntry<'_>], port_id: u16) -> usize {
    entries
        .iter()
        .filter(|entry| entry.port_id == port_id)
        .count()
}

/// Counts entries matching `ctrl_loss_tmo`.
pub fn count_by_ctrl_loss_tmo(entries: &[NvmePortLossEntry<'_>], ctrl_loss_tmo: i32) -> usize {
    entries
        .iter()
        .filter(|entry| entry.ctrl_loss_tmo == ctrl_loss_tmo)
        .count()
}

/// Counts entries matching `state`.
pub fn count_by_state(entries: &[NvmePortLossEntry<'_>], state: &str) -> usize {
    entries.iter().filter(|entry| entry.state == state).count()
}
