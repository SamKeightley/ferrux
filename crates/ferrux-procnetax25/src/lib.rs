//! Zero-allocation parser and lookup for Linux `/proc/net/ax25`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

/// Errors returned while parsing `/proc/net/ax25`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// A row did not contain exactly 19 whitespace-separated fields.
    ColumnCountMismatch { line: usize },
    /// A `left/right` counter or timer pair was malformed.
    InvalidPair { line: usize, column: &'static str },
    /// A hexadecimal field was invalid.
    InvalidHex { line: usize, column: &'static str },
    /// A decimal integer field was invalid.
    InvalidInteger { line: usize, column: &'static str },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ColumnCountMismatch { line } => {
                write!(f, "expected 19 columns on line {line}")
            }
            Self::InvalidPair { line, column } => {
                write!(f, "invalid pair for {column} on line {line}")
            }
            Self::InvalidHex { line, column } => {
                write!(f, "invalid hex value for {column} on line {line}")
            }
            Self::InvalidInteger { line, column } => {
                write!(f, "invalid integer value for {column} on line {line}")
            }
        }
    }
}

impl core::error::Error for ParseError {}

/// A single AX.25 socket entry from `/proc/net/ax25`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ax25Entry<'a> {
    /// Hex kernel socket pointer (`magic`).
    pub magic: u64,
    /// Network device name (`dev`).
    pub dev: &'a str,
    /// Source callsign (`src_addr`).
    pub src_addr: &'a str,
    /// Destination callsign (`dest_addr`).
    pub dest_addr: &'a str,
    /// AX.25 connection state (`state`).
    pub state: u32,
    /// Send sequence variable (`vs`).
    pub vs: u32,
    /// Receive sequence variable (`vr`).
    pub vr: u32,
    /// Acknowledge sequence variable (`va`).
    pub va: u32,
    /// Remaining T1 timer (`t1_left`).
    pub t1_left: u32,
    /// Configured T1 timer (`t1_val`).
    pub t1_val: u32,
    /// Remaining T2 timer (`t2_left`).
    pub t2_left: u32,
    /// Configured T2 timer (`t2_val`).
    pub t2_val: u32,
    /// Remaining T3 timer (`t3_left`).
    pub t3_left: u32,
    /// Configured T3 timer (`t3_val`).
    pub t3_val: u32,
    /// Remaining idle timer (`idle_left`).
    pub idle_left: u32,
    /// Configured idle timer (`idle_val`).
    pub idle_val: u32,
    /// Current retry count (`n2_count`).
    pub n2_count: u32,
    /// Maximum retry count (`n2_max`).
    pub n2_max: u32,
    /// Round-trip time (`rtt`).
    pub rtt: u32,
    /// Window size (`window`).
    pub window: u32,
    /// Packet length (`paclen`).
    pub paclen: u32,
    /// Send queue bytes (`sndq`).
    pub sndq: u32,
    /// Receive queue bytes (`rcvq`).
    pub rcvq: u32,
    /// Socket inode number (`inode`).
    pub inode: u64,
}

/// Validated zero-allocation view over `/proc/net/ax25`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ax25Table<'a> {
    body: &'a str,
}

impl<'a> Ax25Table<'a> {
    /// Parses and validates `/proc/net/ax25` content without allocating.
    ///
    /// An optional leading header line starting with `MAGIC` is skipped.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        let mut rest = input;
        let mut line_offset = 0usize;

        while let Some(pos) = rest.find('\n') {
            let (raw_line, after) = rest.split_at(pos);
            let next_rest = after.strip_prefix('\n').unwrap_or("");
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                line_offset = line_offset.saturating_add(1);
                rest = next_rest;
                continue;
            }
            if trimmed.starts_with("MAGIC") {
                line_offset = line_offset.saturating_add(1);
                rest = next_rest;
            }
            break;
        }

        for (idx, raw_line) in rest.lines().enumerate() {
            let line_no = line_offset.saturating_add(idx).saturating_add(1);
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                continue;
            }
            let _ = parse_row(trimmed, line_no)?;
        }

        Ok(Self { body: rest })
    }

    /// Returns an iterator over all parsed AX.25 socket rows.
    pub fn iter(&self) -> Ax25Iter<'a> {
        Ax25Iter {
            lines: self.body.lines(),
        }
    }

    /// Returns the number of AX.25 socket entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no AX.25 socket entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Finds the first entry matching `dev`.
    pub fn find_by_dev(&self, dev: &str) -> Option<Ax25Entry<'a>> {
        self.iter().find(|entry| entry.dev == dev)
    }

    /// Iterates over all entries matching `dev`.
    pub fn iter_by_dev(&self, dev: &'a str) -> impl Iterator<Item = Ax25Entry<'a>> + 'a {
        self.iter().filter(move |entry| entry.dev == dev)
    }

    /// Finds the first entry matching `src_addr`.
    pub fn find_by_src_addr(&self, src_addr: &str) -> Option<Ax25Entry<'a>> {
        self.iter().find(|entry| entry.src_addr == src_addr)
    }

    /// Iterates over all entries matching `src_addr`.
    pub fn iter_by_src_addr(&self, src_addr: &'a str) -> impl Iterator<Item = Ax25Entry<'a>> + 'a {
        self.iter().filter(move |entry| entry.src_addr == src_addr)
    }

    /// Finds the first entry matching `dest_addr`.
    pub fn find_by_dest_addr(&self, dest_addr: &str) -> Option<Ax25Entry<'a>> {
        self.iter().find(|entry| entry.dest_addr == dest_addr)
    }

    /// Iterates over all entries matching `dest_addr`.
    pub fn iter_by_dest_addr(&self, dest_addr: &'a str) -> impl Iterator<Item = Ax25Entry<'a>> + 'a {
        self.iter()
            .filter(move |entry| entry.dest_addr == dest_addr)
    }

    /// Finds the first entry matching `inode`.
    pub fn find_by_inode(&self, inode: u64) -> Option<Ax25Entry<'a>> {
        self.iter().find(|entry| entry.inode == inode)
    }

    /// Returns the saturating sum of `sndq` across all entries.
    pub fn total_sndq(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, entry| acc.saturating_add(u64::from(entry.sndq)))
    }

    /// Returns the saturating sum of `rcvq` across all entries.
    pub fn total_rcvq(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, entry| acc.saturating_add(u64::from(entry.rcvq)))
    }
}

/// Iterator over validated [`Ax25Entry`] rows.
#[derive(Debug, Clone)]
pub struct Ax25Iter<'a> {
    lines: Lines<'a>,
}

impl<'a> Iterator for Ax25Iter<'a> {
    type Item = Ax25Entry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        for raw_line in self.lines.by_ref() {
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(entry) = parse_row(trimmed, 0) {
                return Some(entry);
            }
        }
        None
    }
}

fn parse_hex_u64(raw: &str, line: usize, column: &'static str) -> Result<u64, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u64::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_dec_u32(raw: &str, line: usize, column: &'static str) -> Result<u32, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line, column });
    }
    raw.parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { line, column })
}

fn parse_dec_u64(raw: &str, line: usize, column: &'static str) -> Result<u64, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line, column });
    }
    raw.parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { line, column })
}

fn parse_pair(raw: &str, line: usize, column: &'static str) -> Result<(u32, u32), ParseError> {
    let Some((left, right)) = raw.split_once('/') else {
        return Err(ParseError::InvalidPair { line, column });
    };
    if right.contains('/') {
        return Err(ParseError::InvalidPair { line, column });
    }
    Ok((
        parse_dec_u32(left, line, column)?,
        parse_dec_u32(right, line, column)?,
    ))
}

fn parse_row<'a>(trimmed: &'a str, line: usize) -> Result<Ax25Entry<'a>, ParseError> {
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(raw_magic) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(dev) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(src_addr) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(dest_addr) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_state) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_vs) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_vr) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_va) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_t1) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_t2) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_t3) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_idle) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_n2) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_rtt) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_window) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_paclen) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_sndq) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_rcvq) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_inode) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line });
    }

    let (t1_left, t1_val) = parse_pair(raw_t1, line, "t1")?;
    let (t2_left, t2_val) = parse_pair(raw_t2, line, "t2")?;
    let (t3_left, t3_val) = parse_pair(raw_t3, line, "t3")?;
    let (idle_left, idle_val) = parse_pair(raw_idle, line, "idle")?;
    let (n2_count, n2_max) = parse_pair(raw_n2, line, "n2")?;

    Ok(Ax25Entry {
        magic: parse_hex_u64(raw_magic, line, "magic")?,
        dev,
        src_addr,
        dest_addr,
        state: parse_dec_u32(raw_state, line, "state")?,
        vs: parse_dec_u32(raw_vs, line, "vs")?,
        vr: parse_dec_u32(raw_vr, line, "vr")?,
        va: parse_dec_u32(raw_va, line, "va")?,
        t1_left,
        t1_val,
        t2_left,
        t2_val,
        t3_left,
        t3_val,
        idle_left,
        idle_val,
        n2_count,
        n2_max,
        rtt: parse_dec_u32(raw_rtt, line, "rtt")?,
        window: parse_dec_u32(raw_window, line, "window")?,
        paclen: parse_dec_u32(raw_paclen, line, "paclen")?,
        sndq: parse_dec_u32(raw_sndq, line, "sndq")?,
        rcvq: parse_dec_u32(raw_rcvq, line, "rcvq")?,
        inode: parse_dec_u64(raw_inode, line, "inode")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_with_header() {
        let input = "\r\nMAGIC    dev  src_addr  dest_addr digipeaters\r\n\r\n00000000deadbeef ax0 W1AW-1 N0CALL-0 3 1 2 0 1/10 2/20 3/30 4/40 5/10 150 2 256 128 64 9999\r\n\r\n";
        let parsed = Ax25Table::parse(input);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 1);
            assert!(!table.is_empty());
            assert_eq!(table.total_sndq(), 128);
            assert_eq!(table.total_rcvq(), 64);
            assert_eq!(
                table.find_by_inode(9999),
                Some(Ax25Entry {
                    magic: 0x0000_0000_dead_beef,
                    dev: "ax0",
                    src_addr: "W1AW-1",
                    dest_addr: "N0CALL-0",
                    state: 3,
                    vs: 1,
                    vr: 2,
                    va: 0,
                    t1_left: 1,
                    t1_val: 10,
                    t2_left: 2,
                    t2_val: 20,
                    t3_left: 3,
                    t3_val: 30,
                    idle_left: 4,
                    idle_val: 40,
                    n2_count: 5,
                    n2_max: 10,
                    rtt: 150,
                    window: 2,
                    paclen: 256,
                    sndq: 128,
                    rcvq: 64,
                    inode: 9999,
                })
            );
        }
    }

    #[test]
    fn rejects_invalid_pair_and_hex() {
        assert_eq!(
            Ax25Table::parse(
                "ZZZZ ax0 W1AW-1 N0CALL-0 3 1 2 0 1/10 2/20 3/30 4/40 5/10 150 2 256 0 0 1\n"
            ),
            Err(ParseError::InvalidHex {
                line: 1,
                column: "magic",
            })
        );
        assert_eq!(
            Ax25Table::parse(
                "1 ax0 W1AW-1 N0CALL-0 3 1 2 0 bad 2/20 3/30 4/40 5/10 150 2 256 0 0 1\n"
            ),
            Err(ParseError::InvalidPair {
                line: 1,
                column: "t1",
            })
        );
    }
}
