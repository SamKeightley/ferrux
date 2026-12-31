//! Zero-allocation Linux NVMe-oF port-to-controller keep-alive policy table parser.
//!
//! Parses whitespace-delimited entries of the form:
//!
//! ```text
//! Port  TrType  MinKatoMs  MaxKatoMs  GraceMs  State
//! 1     tcp     5000       120000     3000     live
//! ```
//!
//! The leading header row is optional and matched ASCII case-insensitively.
//! Duplicate or misplaced header rows are rejected with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of columns expected in a port keep-alive policy row.
const EXPECTED_COLS: usize = 6;

/// Header column labels matched ASCII case-insensitively.
const HEADER_COLS: [&str; EXPECTED_COLS] = [
    "port",
    "trtype",
    "minkatoms",
    "maxkatoms",
    "gracems",
    "state",
];

/// A single parsed NVMe-oF port-to-controller keep-alive policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortKatoEntry<'a> {
    /// Numeric NVMe-oF port identifier.
    pub port_id: u16,
    /// Transport type token (e.g. `tcp`, `rdma`, `fc`, `loop`).
    pub trtype: &'a str,
    /// Minimum negotiated keep-alive timeout in milliseconds.
    pub min_kato_ms: u32,
    /// Maximum negotiated keep-alive timeout in milliseconds.
    pub max_kato_ms: u32,
    /// Grace window after keep-alive expiry in milliseconds.
    pub grace_ms: u32,
    /// Policy state token (e.g. `live`, `degraded`, `disabled`).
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

/// Parses a single non-empty, non-header keep-alive policy row.
///
/// # Errors
///
/// Returns [`Errno::Einval`] if the line does not have exactly 6 whitespace-delimited
/// fields, if any numeric field is invalid or overflows, if `min_kato_ms > max_kato_ms`,
/// or if the line is a header row.
pub fn parse_line(line: &str) -> Result<NvmePortKatoEntry<'_>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Err(Errno::Einval);
    }

    let mut cols = trimmed.split_ascii_whitespace();
    let port_tok = cols.next().ok_or(Errno::Einval)?;
    let trtype = cols.next().ok_or(Errno::Einval)?;
    let min_tok = cols.next().ok_or(Errno::Einval)?;
    let max_tok = cols.next().ok_or(Errno::Einval)?;
    let grace_tok = cols.next().ok_or(Errno::Einval)?;
    let state = cols.next().ok_or(Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = parse_u16_dec(port_tok)?;
    let min_kato_ms = parse_u32_dec(min_tok)?;
    let max_kato_ms = parse_u32_dec(max_tok)?;
    let grace_ms = parse_u32_dec(grace_tok)?;

    if min_kato_ms > max_kato_ms {
        return Err(Errno::Einval);
    }

    Ok(NvmePortKatoEntry {
        port_id,
        trtype,
        min_kato_ms,
        max_kato_ms,
        grace_ms,
        state,
    })
}

/// Validated, zero-allocation view over an NVMe-oF port keep-alive policy table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortKatoTable<'a> {
    raw: &'a str,
    count: usize,
}

impl<'a> NvmePortKatoTable<'a> {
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
    pub fn iter(&self) -> impl Iterator<Item = NvmePortKatoEntry<'a>> + '_ {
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
    pub fn find_by_port_id(&self, port_id: u16) -> Option<NvmePortKatoEntry<'a>> {
        self.iter().find(|e| e.port_id == port_id)
    }

    /// Returns the first entry matching `trtype` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_trtype(&self, trtype: &str) -> Option<NvmePortKatoEntry<'a>> {
        self.iter()
            .find(|e| e.trtype.eq_ignore_ascii_case(trtype))
    }

    /// Returns the first entry matching `state` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<NvmePortKatoEntry<'a>> {
        self.iter().find(|e| e.state.eq_ignore_ascii_case(state))
    }
}
