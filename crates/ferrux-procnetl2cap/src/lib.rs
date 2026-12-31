//! Zero-allocation parser and lookup for Linux `/proc/net/l2cap`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

/// Errors returned while parsing `/proc/net/l2cap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// A row had fewer than 11 or more than 13 whitespace-separated fields.
    ColumnCountMismatch { line: usize },
    /// A colon-separated Bluetooth BD_ADDR was invalid.
    InvalidBdAddr { line: usize, column: &'static str },
    /// A hexadecimal field was invalid.
    InvalidHex { line: usize, column: &'static str },
    /// A decimal integer field was invalid.
    InvalidInteger { line: usize, column: &'static str },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ColumnCountMismatch { line } => {
                write!(f, "expected 11 to 13 columns on line {line}")
            }
            Self::InvalidBdAddr { line, column } => {
                write!(f, "invalid BD_ADDR for {column} on line {line}")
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

/// A single Bluetooth L2CAP socket entry from `/proc/net/l2cap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L2capEntry {
    /// Kernel socket pointer (`sk`).
    pub sk: u64,
    /// Source Bluetooth device address (`src_addr`).
    pub src_addr: [u8; 6],
    /// Destination Bluetooth device address (`dst_addr`).
    pub dst_addr: [u8; 6],
    /// Socket state code (`state`).
    pub state: u8,
    /// Protocol/Service Multiplexer (`psm`).
    pub psm: u16,
    /// Source channel ID (`scid`).
    pub scid: u16,
    /// Destination channel ID (`dcid`).
    pub dcid: u16,
    /// Incoming MTU (`imtu`).
    pub imtu: u16,
    /// Outgoing MTU (`omtu`).
    pub omtu: u16,
    /// Security level (`sec_level`).
    pub sec_level: u8,
    /// Hex channel flags (`flags`).
    pub flags: u32,
    /// Optional L2CAP mode (`mode`).
    pub mode: Option<u8>,
    /// Optional channel state (`chan_state`).
    pub chan_state: Option<u8>,
}

/// Validated zero-allocation view over `/proc/net/l2cap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L2capTable<'a> {
    input: &'a str,
}

impl<'a> L2capTable<'a> {
    /// Parses and validates `/proc/net/l2cap` content without allocating.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                continue;
            }
            let _ = parse_row(trimmed, line_no)?;
        }
        Ok(Self { input })
    }

    /// Returns an iterator over all parsed L2CAP socket rows.
    pub fn iter(&self) -> L2capIter<'a> {
        L2capIter {
            lines: self.input.lines(),
        }
    }

    /// Returns the number of L2CAP socket entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no L2CAP socket entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Finds the first entry matching `psm`.
    pub fn find_by_psm(&self, psm: u16) -> Option<L2capEntry> {
        self.iter().find(|entry| entry.psm == psm)
    }

    /// Iterates over all entries matching `psm`.
    pub fn iter_by_psm(&self, psm: u16) -> impl Iterator<Item = L2capEntry> + 'a {
        self.iter().filter(move |entry| entry.psm == psm)
    }

    /// Finds the first entry matching `scid`.
    pub fn find_by_scid(&self, scid: u16) -> Option<L2capEntry> {
        self.iter().find(|entry| entry.scid == scid)
    }

    /// Finds the first entry matching `dst_addr`.
    pub fn find_by_dst_addr(&self, dst_addr: [u8; 6]) -> Option<L2capEntry> {
        self.iter().find(|entry| entry.dst_addr == dst_addr)
    }

    /// Iterates over all entries matching `dst_addr`.
    pub fn iter_by_dst_addr(&self, dst_addr: [u8; 6]) -> impl Iterator<Item = L2capEntry> + 'a {
        self.iter().filter(move |entry| entry.dst_addr == dst_addr)
    }
}

/// Iterator over validated [`L2capEntry`] rows.
#[derive(Debug, Clone)]
pub struct L2capIter<'a> {
    lines: Lines<'a>,
}

impl Iterator for L2capIter<'_> {
    type Item = L2capEntry;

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

fn parse_bd_addr(raw: &str, line: usize, column: &'static str) -> Result<[u8; 6], ParseError> {
    let mut parts = raw.split(':');
    let mut out = [0u8; 6];
    for byte in &mut out {
        let Some(octet) = parts.next() else {
            return Err(ParseError::InvalidBdAddr { line, column });
        };
        if octet.len() != 2 || !octet.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ParseError::InvalidBdAddr { line, column });
        }
        *byte =
            u8::from_str_radix(octet, 16).map_err(|_| ParseError::InvalidBdAddr { line, column })?;
    }
    if parts.next().is_some() {
        return Err(ParseError::InvalidBdAddr { line, column });
    }
    Ok(out)
}

fn parse_hex_u64(raw: &str, line: usize, column: &'static str) -> Result<u64, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u64::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_hex_u32(raw: &str, line: usize, column: &'static str) -> Result<u32, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u32::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_dec_u8(raw: &str, line: usize, column: &'static str) -> Result<u8, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line, column });
    }
    raw.parse::<u8>()
        .map_err(|_| ParseError::InvalidInteger { line, column })
}

fn parse_dec_u16(raw: &str, line: usize, column: &'static str) -> Result<u16, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line, column });
    }
    raw.parse::<u16>()
        .map_err(|_| ParseError::InvalidInteger { line, column })
}

fn parse_row(trimmed: &str, line: usize) -> Result<L2capEntry, ParseError> {
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(raw_sk) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_src) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_dst) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_state) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_psm) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_scid) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_dcid) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_imtu) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_omtu) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_sec_level) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_flags) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let mode = match parts.next() {
        Some(raw) => Some(parse_dec_u8(raw, line, "mode")?),
        None => None,
    };
    let chan_state = match parts.next() {
        Some(raw) => Some(parse_dec_u8(raw, line, "chan_state")?),
        None => None,
    };
    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line });
    }

    Ok(L2capEntry {
        sk: parse_hex_u64(raw_sk, line, "sk")?,
        src_addr: parse_bd_addr(raw_src, line, "src_addr")?,
        dst_addr: parse_bd_addr(raw_dst, line, "dst_addr")?,
        state: parse_dec_u8(raw_state, line, "state")?,
        psm: parse_dec_u16(raw_psm, line, "psm")?,
        scid: parse_dec_u16(raw_scid, line, "scid")?,
        dcid: parse_dec_u16(raw_dcid, line, "dcid")?,
        imtu: parse_dec_u16(raw_imtu, line, "imtu")?,
        omtu: parse_dec_u16(raw_omtu, line, "omtu")?,
        sec_level: parse_dec_u8(raw_sec_level, line, "sec_level")?,
        flags: parse_hex_u32(raw_flags, line, "flags")?,
        mode,
        chan_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_and_optional_trailing_fields() {
        let input = "\r\n00000000deadbeef 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1 3 64 65 672 672 2 0000000A 3 4\r\n\r\n";
        let parsed = L2capTable::parse(input);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 1);
            assert!(!table.is_empty());
            assert_eq!(
                table.find_by_psm(3),
                Some(L2capEntry {
                    sk: 0x0000_0000_dead_beef,
                    src_addr: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    dst_addr: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                    state: 1,
                    psm: 3,
                    scid: 64,
                    dcid: 65,
                    imtu: 672,
                    omtu: 672,
                    sec_level: 2,
                    flags: 0x0a,
                    mode: Some(3),
                    chan_state: Some(4),
                })
            );
        }
    }

    #[test]
    fn rejects_invalid_bd_addr_and_hex() {
        assert_eq!(
            L2capTable::parse("ZZZZ 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1 3 64 65 672 672 2 0\n"),
            Err(ParseError::InvalidHex {
                line: 1,
                column: "sk",
            })
        );
        assert_eq!(
            L2capTable::parse("1 00:1:22:33:44:55 AA:BB:CC:DD:EE:FF 1 3 64 65 672 672 2 0\n"),
            Err(ParseError::InvalidBdAddr {
                line: 1,
                column: "src_addr",
            })
        );
    }
}