//! Zero-allocation Linux NVMe-oF host-to-controller asynchronous event notification (AEN) mask and delivery table parser.
//!
//! Parses whitespace-delimited entries of the form:
//!
//! ```text
//! HostNQN                                    Ctrl   Mask        Pending  Delivered  State
//! nqn.2014-08.org.nvmexpress:uuid:host-0001  nvme0  0x00000307  2        145        active
//! nqn.2014-08.org.nvmexpress:uuid:host-0002  nvme1  255         0        12         masked
//! ```
//!
//! The leading header row is optional and matched ASCII case-insensitively.
//! Duplicate or misplaced header rows are rejected with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Number of whitespace-delimited columns expected per host AEN row.
const EXPECTED_COLS: usize = 6;

/// Header column labels matched ASCII case-insensitively.
const HEADER_COLS: [&str; EXPECTED_COLS] = [
    "hostnqn",
    "ctrl",
    "mask",
    "pending",
    "delivered",
    "state",
];

/// A single parsed NVMe-oF host-to-controller AEN mask and delivery entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeHostAenEntry<'a> {
    /// Host NVMe Qualified Name (`hostnqn`).
    pub hostnqn: &'a str,
    /// Controller identifier token (e.g. `nvme0`, `ctrl-1`).
    pub ctrl_id: &'a str,
    /// AEN event enablement bitmask (parsed from decimal or `0x`-prefixed hex).
    pub event_mask: u32,
    /// Number of currently pending AEN events.
    pub pending_cnt: u16,
    /// Cumulative number of delivered AEN events.
    pub delivered_cnt: u64,
    /// Notification state token (e.g. `active`, `masked`, `throttled`).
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

/// Parses a `u32` bitmask in decimal or `0x`/`0X`-prefixed hexadecimal without allocation.
fn parse_u32_mask(token: &str) -> Result<u32, Errno> {
    if let Some(hex) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Errno::Einval);
        }
        u32::from_str_radix(hex, 16).map_err(|_| Errno::Einval)
    } else {
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Errno::Einval);
        }
        token.parse::<u32>().map_err(|_| Errno::Einval)
    }
}

/// Parses a single non-empty, non-header host AEN row.
///
/// # Errors
///
/// Returns [`Errno::Einval`] if the line does not have exactly 6 whitespace-delimited
/// fields, if any numeric field is invalid or overflows, or if the line is a header row.
pub fn parse_line(line: &str) -> Result<NvmeHostAenEntry<'_>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Err(Errno::Einval);
    }

    let mut cols = trimmed.split_ascii_whitespace();
    let hostnqn = cols.next().ok_or(Errno::Einval)?;
    let ctrl_id = cols.next().ok_or(Errno::Einval)?;
    let mask_tok = cols.next().ok_or(Errno::Einval)?;
    let pending_tok = cols.next().ok_or(Errno::Einval)?;
    let delivered_tok = cols.next().ok_or(Errno::Einval)?;
    let state = cols.next().ok_or(Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    let event_mask = parse_u32_mask(mask_tok)?;
    let pending_cnt = parse_u16_dec(pending_tok)?;
    let delivered_cnt = parse_u64_dec(delivered_tok)?;

    Ok(NvmeHostAenEntry {
        hostnqn,
        ctrl_id,
        event_mask,
        pending_cnt,
        delivered_cnt,
        state,
    })
}

/// Validated, zero-allocation view over an NVMe-oF host AEN table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeHostAenTable<'a> {
    raw: &'a str,
    count: usize,
}

impl<'a> NvmeHostAenTable<'a> {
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
    pub fn iter(&self) -> impl Iterator<Item = NvmeHostAenEntry<'a>> + '_ {
        self.raw.split('\n').filter_map(|raw_line| {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
            if line.is_empty() || is_header_line(line) {
                None
            } else {
                parse_line(line).ok()
            }
        })
    }

    /// Returns the first entry matching `hostnqn` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_hostnqn(&self, hostnqn: &str) -> Option<NvmeHostAenEntry<'a>> {
        self.iter()
            .find(|e| e.hostnqn.eq_ignore_ascii_case(hostnqn))
    }

    /// Returns the first entry matching `ctrl_id` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: &str) -> Option<NvmeHostAenEntry<'a>> {
        self.iter()
            .find(|e| e.ctrl_id.eq_ignore_ascii_case(ctrl_id))
    }

    /// Returns the first entry matching `state` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<NvmeHostAenEntry<'a>> {
        self.iter().find(|e| e.state.eq_ignore_ascii_case(state))
    }
}
