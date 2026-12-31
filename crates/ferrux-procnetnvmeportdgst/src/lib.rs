//! Zero-allocation Linux NVMe-oF port-level header and data digest (CRC32C) policy table parser.
//!
//! Parses whitespace-delimited entries of the form:
//!
//! ```text
//! Port  TrType  HdrReq  DataReq  RxErr  State
//! 1     tcp     1       true     0      live
//! 2     rdma    0       false    12     degraded
//! ```
//!
//! The leading header row is optional and matched ASCII case-insensitively.
//! Duplicate or misplaced header rows are rejected with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Number of whitespace-delimited columns expected per port digest policy row.
const EXPECTED_COLS: usize = 6;

/// Header column labels matched ASCII case-insensitively.
const HEADER_COLS: [&str; EXPECTED_COLS] = [
    "port",
    "trtype",
    "hdrreq",
    "datareq",
    "rxerr",
    "state",
];

/// A single parsed NVMe-oF port-level header and data digest policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortDgstEntry<'a> {
    /// Numeric NVMe-oF port identifier.
    pub port_id: u16,
    /// Transport type token (e.g. `tcp`, `rdma`, `fc`, `loop`).
    pub trtype: &'a str,
    /// Whether header CRC32C digest verification is required.
    pub hdr_digest_req: bool,
    /// Whether data CRC32C digest verification is required.
    pub data_digest_req: bool,
    /// Cumulative receive digest error counter.
    pub rx_err_cnt: u64,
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

/// Parses a base-10 `u64` token without allocation.
fn parse_u64_dec(token: &str) -> Result<u64, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u64>().map_err(|_| Errno::Einval)
}

/// Parses a boolean flag token (`1`/`0`, `true`/`false`, `yes`/`no`, `on`/`off`).
fn parse_bool_flag(token: &str) -> Result<bool, Errno> {
    if token == "1"
        || token.eq_ignore_ascii_case("true")
        || token.eq_ignore_ascii_case("yes")
        || token.eq_ignore_ascii_case("on")
    {
        Ok(true)
    } else if token == "0"
        || token.eq_ignore_ascii_case("false")
        || token.eq_ignore_ascii_case("no")
        || token.eq_ignore_ascii_case("off")
    {
        Ok(false)
    } else {
        Err(Errno::Einval)
    }
}

/// Parses a single non-empty, non-header port digest policy row.
///
/// # Errors
///
/// Returns [`Errno::Einval`] if the line does not have exactly 6 whitespace-delimited
/// fields, if any numeric or boolean field is invalid or overflows, or if the line is
/// a header row.
pub fn parse_line(line: &str) -> Result<NvmePortDgstEntry<'_>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Err(Errno::Einval);
    }

    let mut cols = trimmed.split_ascii_whitespace();
    let port_tok = cols.next().ok_or(Errno::Einval)?;
    let trtype = cols.next().ok_or(Errno::Einval)?;
    let hdr_tok = cols.next().ok_or(Errno::Einval)?;
    let data_tok = cols.next().ok_or(Errno::Einval)?;
    let err_tok = cols.next().ok_or(Errno::Einval)?;
    let state = cols.next().ok_or(Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = parse_u16_dec(port_tok)?;
    let hdr_digest_req = parse_bool_flag(hdr_tok)?;
    let data_digest_req = parse_bool_flag(data_tok)?;
    let rx_err_cnt = parse_u64_dec(err_tok)?;

    Ok(NvmePortDgstEntry {
        port_id,
        trtype,
        hdr_digest_req,
        data_digest_req,
        rx_err_cnt,
        state,
    })
}

/// Validated, zero-allocation view over an NVMe-oF port digest policy table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortDgstTable<'a> {
    raw: &'a str,
    count: usize,
}

impl<'a> NvmePortDgstTable<'a> {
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
    pub fn iter(&self) -> impl Iterator<Item = NvmePortDgstEntry<'a>> + '_ {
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
    pub fn find_by_port_id(&self, port_id: u16) -> Option<NvmePortDgstEntry<'a>> {
        self.iter().find(|e| e.port_id == port_id)
    }

    /// Returns the first entry matching `trtype` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_trtype(&self, trtype: &str) -> Option<NvmePortDgstEntry<'a>> {
        self.iter()
            .find(|e| e.trtype.eq_ignore_ascii_case(trtype))
    }

    /// Returns the first entry matching `state` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<NvmePortDgstEntry<'a>> {
        self.iter().find(|e| e.state.eq_ignore_ascii_case(state))
    }
}
