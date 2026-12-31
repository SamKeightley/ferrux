//! Zero-allocation Linux NVMe-oF port-level multipath failover group and queue-depth weight table parser.
//!
//! Parses whitespace-delimited entries of the form:
//!
//! ```text
//! Port  AnaGrp  Weight  Active  Failed  State
//! 1     100     128     4       0       optimized
//! 2     200     64      2       1       non-optimized
//! ```
//!
//! The leading header row is optional and matched ASCII case-insensitively.
//! Duplicate or misplaced header rows are rejected with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Number of whitespace-delimited columns expected per port multipath row.
const EXPECTED_COLS: usize = 6;

/// Header column labels matched ASCII case-insensitively.
const HEADER_COLS: [&str; EXPECTED_COLS] = [
    "port", "anagrp", "weight", "active", "failed", "state",
];

/// A single parsed NVMe-oF port-level multipath failover group entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortMpathEntry<'a> {
    /// Numeric NVMe-oF port identifier.
    pub port_id: u16,
    /// Asymmetric Namespace Access (ANA) group identifier.
    pub ana_grpid: u32,
    /// Queue-depth scheduling weight for this port/group.
    pub weight: u16,
    /// Number of currently active paths.
    pub active_paths: u16,
    /// Number of currently failed paths.
    pub failed_paths: u16,
    /// Multipath state token (e.g. `optimized`, `non-optimized`, `inaccessible`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional table header row.
#[must_use]
fn is_header_line(line: &str) -> bool {
    let mut parts = line.split_ascii_whitespace();
    for expected in HEADER_COLS {
        let Some(col) = parts.next() else {
            return false;
        };
        if !col.eq_ignore_ascii_case(expected) {
            return false;
        }
    }
    parts.next().is_none()
}

/// Parses a base-10 `u16` token without allocation.
fn parse_u16_dec(token: &str) -> Result<u16, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u16>().map_err(|_| Errno::Einval)
}

/// Parses a base-10 `u32` token without allocation.
fn parse_u32_dec(token: &str) -> Result<u32, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u32>().map_err(|_| Errno::Einval)
}

/// Parses a single non-empty, non-header port multipath row.
///
/// # Errors
///
/// Returns [`Errno::Einval`] if the line does not have exactly 6 whitespace-delimited
/// fields, if any numeric field is invalid or overflows, or if the line is a header row.
pub fn parse_line(line: &str) -> Result<NvmePortMpathEntry<'_>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Err(Errno::Einval);
    }

    let mut cols = trimmed.split_ascii_whitespace();
    let port_tok = cols.next().ok_or(Errno::Einval)?;
    let ana_tok = cols.next().ok_or(Errno::Einval)?;
    let weight_tok = cols.next().ok_or(Errno::Einval)?;
    let active_tok = cols.next().ok_or(Errno::Einval)?;
    let failed_tok = cols.next().ok_or(Errno::Einval)?;
    let state = cols.next().ok_or(Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = parse_u16_dec(port_tok)?;
    let ana_grpid = parse_u32_dec(ana_tok)?;
    let weight = parse_u16_dec(weight_tok)?;
    let active_paths = parse_u16_dec(active_tok)?;
    let failed_paths = parse_u16_dec(failed_tok)?;

    Ok(NvmePortMpathEntry {
        port_id,
        ana_grpid,
        weight,
        active_paths,
        failed_paths,
        state,
    })
}

/// Validated, zero-allocation view over an NVMe-oF port multipath table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortMpathTable<'a> {
    raw: &'a str,
    count: usize,
}

impl<'a> NvmePortMpathTable<'a> {
    /// Validates and constructs a table view over `input`.
    ///
    /// Leading/trailing blank lines and `\r\n` endings are accepted. An optional
    /// header row is allowed only before the first data row.
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] on any malformed row or duplicate/misplaced header.
    /// Returns [`Errno::Eoverflow`] if the row count overflows `usize`.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let mut saw_header = false;
        let mut saw_data = false;
        let mut count: usize = 0;

        for raw_line in input.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if is_header_line(line) {
                if saw_header || saw_data {
                    return Err(Errno::Einval);
                }
                saw_header = true;
                continue;
            }
            let _ = parse_line(line)?;
            saw_data = true;
            count = count.checked_add(1).ok_or(Errno::Eoverflow)?;
        }

        Ok(Self { raw: input, count })
    }

    /// Returns the number of data entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no data entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns an iterator over all parsed data entries in source order.
    pub fn iter(&self) -> impl Iterator<Item = NvmePortMpathEntry<'a>> + '_ {
        self.raw.split('\n').filter_map(|raw_line| {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
            if line.is_empty() || is_header_line(line) {
                None
            } else {
                parse_line(line).ok()
            }
        })
    }

    /// Returns the first entry matching `port_id`.
    #[must_use]
    pub fn find_by_port_id(&self, port_id: u16) -> Option<NvmePortMpathEntry<'a>> {
        self.iter().find(|e| e.port_id == port_id)
    }

    /// Returns the first entry matching `ana_grpid`.
    #[must_use]
    pub fn find_by_ana_grpid(&self, ana_grpid: u32) -> Option<NvmePortMpathEntry<'a>> {
        self.iter().find(|e| e.ana_grpid == ana_grpid)
    }

    /// Returns the first entry matching `state` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<NvmePortMpathEntry<'a>> {
        self.iter().find(|e| e.state.eq_ignore_ascii_case(state))
    }
}
