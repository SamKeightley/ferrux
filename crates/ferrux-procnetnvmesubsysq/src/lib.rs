//! Zero-allocation Linux NVMe-oF subsystem-level queue policy and multipath I/O policy table parser.
//!
//! Parses whitespace-delimited entries of the form:
//!
//! ```text
//! SubNQN                                  IoPolicy     IoQueues  MaxDepth  SqSize  State
//! nqn.2014-08.org.nvmexpress:nvme:sub01   round-robin  16        128       64      live
//! nqn.2014-08.org.nvmexpress:nvme:sub02   numa         8         256       128     degraded
//! ```
//!
//! The leading header row is optional and matched ASCII case-insensitively.
//! Duplicate or misplaced header rows are rejected with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Number of whitespace-delimited columns expected per subsystem queue policy row.
const EXPECTED_COLS: usize = 6;

/// Header column labels matched ASCII case-insensitively.
const HEADER_COLS: [&str; EXPECTED_COLS] = [
    "subnqn",
    "iopolicy",
    "ioqueues",
    "maxdepth",
    "sqsize",
    "state",
];

/// A single parsed NVMe-oF subsystem queue and multipath I/O policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysQEntry<'a> {
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Multipath I/O policy token (e.g. `numa`, `round-robin`, `queue-depth`).
    pub iopolicy: &'a str,
    /// Number of I/O queues allocated for the subsystem.
    pub io_queues: u16,
    /// Maximum queue depth for the subsystem.
    pub max_depth: u16,
    /// Submission queue size.
    pub sq_size: u16,
    /// Subsystem state token (e.g. `live`, `degraded`, `disabled`).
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

/// Parses a single non-empty, non-header subsystem queue policy row.
///
/// # Errors
///
/// Returns [`Errno::Einval`] if the line does not have exactly 6 whitespace-delimited
/// fields, if any numeric field is invalid or overflows `u16`, or if the line is a
/// header row.
pub fn parse_line(line: &str) -> Result<NvmeSubsysQEntry<'_>, Errno> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_header_line(trimmed) {
        return Err(Errno::Einval);
    }

    let mut cols = trimmed.split_ascii_whitespace();
    let subnqn = cols.next().ok_or(Errno::Einval)?;
    let iopolicy = cols.next().ok_or(Errno::Einval)?;
    let queues_tok = cols.next().ok_or(Errno::Einval)?;
    let depth_tok = cols.next().ok_or(Errno::Einval)?;
    let sq_tok = cols.next().ok_or(Errno::Einval)?;
    let state = cols.next().ok_or(Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    let io_queues = parse_u16_dec(queues_tok)?;
    let max_depth = parse_u16_dec(depth_tok)?;
    let sq_size = parse_u16_dec(sq_tok)?;

    Ok(NvmeSubsysQEntry {
        subnqn,
        iopolicy,
        io_queues,
        max_depth,
        sq_size,
        state,
    })
}

/// Validated, zero-allocation view over an NVMe-oF subsystem queue policy table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSubsysQTable<'a> {
    raw: &'a str,
    count: usize,
}

impl<'a> NvmeSubsysQTable<'a> {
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
    pub fn iter(&self) -> impl Iterator<Item = NvmeSubsysQEntry<'a>> + '_ {
        self.raw.split('\n').filter_map(|raw_line| {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
            if line.is_empty() || is_header_line(line) {
                None
            } else {
                parse_line(line).ok()
            }
        })
    }

    /// Returns the first entry matching `subnqn` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<NvmeSubsysQEntry<'a>> {
        self.iter()
            .find(|e| e.subnqn.eq_ignore_ascii_case(subnqn))
    }

    /// Returns the first entry matching `iopolicy` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_iopolicy(&self, iopolicy: &str) -> Option<NvmeSubsysQEntry<'a>> {
        self.iter()
            .find(|e| e.iopolicy.eq_ignore_ascii_case(iopolicy))
    }

    /// Returns the first entry matching `state` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<NvmeSubsysQEntry<'a>> {
        self.iter().find(|e| e.state.eq_ignore_ascii_case(state))
    }
}
