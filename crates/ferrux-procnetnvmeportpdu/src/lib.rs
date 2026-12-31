//! Zero-allocation Linux NVMe-oF/TCP port-level PDU sizing and inline data policy table parser.
//!
//! Parses whitespace-delimited entries of the form:
//!
//! ```text
//! Port  TrType  InlineSize  MaxH2C  PDA  State
//! 1     tcp     16384       131072  0    live
//! 2     tcp     8192        65536   4    degraded
//! ```
//!
//! The leading header row is optional and matched ASCII case-insensitively.
//! Duplicate or misplaced header rows are rejected with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Number of whitespace-delimited columns expected per port PDU policy row.
const EXPECTED_COLS: usize = 6;

/// Header column labels matched ASCII case-insensitively.
const HEADER_COLS: [&str; EXPECTED_COLS] = [
    "port",
    "trtype",
    "inlinesize",
    "maxh2c",
    "pda",
    "state",
];

/// A single parsed NVMe-oF/TCP port-level PDU sizing and inline data policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortPduEntry<'a> {
    /// Numeric NVMe-oF port identifier.
    pub port_id: u16,
    /// Transport type token (e.g. `tcp`, `rdma`).
    pub trtype: &'a str,
    /// Maximum inline data size in bytes (`inline_data_size`).
    pub inline_data_size: u32,
    /// Maximum H2CData PDU payload size in bytes (`max_h2cdata`).
    pub max_h2cdata: u32,
    /// PDU data alignment in bytes (`pda`).
    pub pda_bytes: u8,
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

/// Parses a base-10 `u8` token without allocation.
fn parse_u8_dec(token: &str) -> Result<u8, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u8>().map_err(|_| Errno::Einval)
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

/// Parses a single non-empty, non-header port PDU policy row.
///
/// # Errors
///
/// Returns [`Errno::Einval`] if the line does not have exactly 6 whitespace-delimited
/// fields, if any numeric field is invalid or overflows, or if the line is a header row.
pub fn parse_line(line: &str) -> Result<NvmePortPduEntry<'_>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Err(Errno::Einval);
    }

    let mut cols = trimmed.split_ascii_whitespace();
    let port_tok = cols.next().ok_or(Errno::Einval)?;
    let trtype = cols.next().ok_or(Errno::Einval)?;
    let inline_tok = cols.next().ok_or(Errno::Einval)?;
    let h2c_tok = cols.next().ok_or(Errno::Einval)?;
    let pda_tok = cols.next().ok_or(Errno::Einval)?;
    let state = cols.next().ok_or(Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = parse_u16_dec(port_tok)?;
    let inline_data_size = parse_u32_dec(inline_tok)?;
    let max_h2cdata = parse_u32_dec(h2c_tok)?;
    let pda_bytes = parse_u8_dec(pda_tok)?;

    Ok(NvmePortPduEntry {
        port_id,
        trtype,
        inline_data_size,
        max_h2cdata,
        pda_bytes,
        state,
    })
}

/// Validated, zero-allocation view over an NVMe-oF/TCP port PDU policy table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortPduTable<'a> {
    raw: &'a str,
    count: usize,
}

impl<'a> NvmePortPduTable<'a> {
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
    pub fn iter(&self) -> impl Iterator<Item = NvmePortPduEntry<'a>> + '_ {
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
    pub fn find_by_port_id(&self, port_id: u16) -> Option<NvmePortPduEntry<'a>> {
        self.iter().find(|e| e.port_id == port_id)
    }

    /// Returns the first entry matching `trtype` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_trtype(&self, trtype: &str) -> Option<NvmePortPduEntry<'a>> {
        self.iter()
            .find(|e| e.trtype.eq_ignore_ascii_case(trtype))
    }

    /// Returns the first entry matching `state` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<NvmePortPduEntry<'a>> {
        self.iter().find(|e| e.state.eq_ignore_ascii_case(state))
    }
}
