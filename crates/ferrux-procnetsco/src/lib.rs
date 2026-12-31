//! Zero-allocation parser and lookup for Linux `/proc/net/sco`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

/// Errors returned while parsing `/proc/net/sco`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// A row had fewer than 4 or more than 7 whitespace-separated fields.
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
                write!(f, "expected 4 to 7 columns on line {line}")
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

/// A single Bluetooth SCO socket entry from `/proc/net/sco`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoEntry {
    /// Kernel socket pointer (`sk`).
    pub sk: u64,
    /// Source Bluetooth device address (`src_addr`).
    pub src_addr: [u8; 6],
    /// Destination Bluetooth device address (`dst_addr`).
    pub dst_addr: [u8; 6],
    /// Socket state code (`state`).
    pub state: u8,
    /// Optional hex flags (`flags`).
    pub flags: Option<u32>,
    /// Optional MTU (`mtu`).
    pub mtu: Option<u16>,
    /// Optional hex voice setting (`voice`).
    pub voice: Option<u16>,
}

/// Validated zero-allocation view over `/proc/net/sco`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoTable<'a> {
    input: &'a str,
}

impl<'a> ScoTable<'a> {
    /// Parses and validates `/proc/net/sco` content without allocating.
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

    /// Returns an iterator over all parsed SCO socket rows.
    pub fn iter(&self) -> ScoIter<'a> {
        ScoIter {
            lines: self.input.lines(),
        }
    }

    /// Returns the number of SCO socket entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no SCO socket entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Finds the first entry matching `state`.
    pub fn find_by_state(&self, state: u8) -> Option<ScoEntry> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Iterates over all entries matching `state`.
    pub fn iter_by_state(&self, state: u8) -> impl Iterator<Item = ScoEntry> + 'a {
        self.iter().filter(move |entry| entry.state == state)
    }

    /// Finds the first entry matching `src_addr`.
    pub fn find_by_src_addr(&self, src_addr: [u8; 6]) -> Option<ScoEntry> {
        self.iter().find(|entry| entry.src_addr == src_addr)
    }

    /// Iterates over all entries matching `src_addr`.
    pub fn iter_by_src_addr(&self, src_addr: [u8; 6]) -> impl Iterator<Item = ScoEntry> + 'a {
        self.iter().filter(move |entry| entry.src_addr == src_addr)
    }

    /// Finds the first entry matching `dst_addr`.
    pub fn find_by_dst_addr(&self, dst_addr: [u8; 6]) -> Option<ScoEntry> {
        self.iter().find(|entry| entry.dst_addr == dst_addr)
    }

    /// Iterates over all entries matching `dst_addr`.
    pub fn iter_by_dst_addr(&self, dst_addr: [u8; 6]) -> impl Iterator<Item = ScoEntry> + 'a {
        self.iter().filter(move |entry| entry.dst_addr == dst_addr)
    }
}

/// Iterator over validated [`ScoEntry`] rows.
#[derive(Debug, Clone)]
pub struct ScoIter<'a> {
    lines: Lines<'a>,
}

impl Iterator for ScoIter<'_> {
    type Item = ScoEntry;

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

fn parse_hex_u16(raw: &str, line: usize, column: &'static str) -> Result<u16, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u16::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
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

fn parse_row(trimmed: &str, line: usize) -> Result<ScoEntry, ParseError> {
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
    let flags = match parts.next() {
        Some(raw) => Some(parse_hex_u32(raw, line, "flags")?),
        None => None,
    };
    let mtu = match parts.next() {
        Some(raw) => Some(parse_dec_u16(raw, line, "mtu")?),
        None => None,
    };
    let voice = match parts.next() {
        Some(raw) => Some(parse_hex_u16(raw, line, "voice")?),
        None => None,
    };
    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line });
    }

    Ok(ScoEntry {
        sk: parse_hex_u64(raw_sk, line, "sk")?,
        src_addr: parse_bd_addr(raw_src, line, "src_addr")?,
        dst_addr: parse_bd_addr(raw_dst, line, "dst_addr")?,
        state: parse_dec_u8(raw_state, line, "state")?,
        flags,
        mtu,
        voice,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_and_optional_trailing_fields() {
        let input = "\r\n00000000deadbeef 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1 0000000A 64 0060\r\n\r\n";
        let parsed = ScoTable::parse(input);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 1);
            assert!(!table.is_empty());
            assert_eq!(
                table.find_by_state(1),
                Some(ScoEntry {
                    sk: 0x0000_0000_dead_beef,
                    src_addr: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    dst_addr: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                    state: 1,
                    flags: Some(0x0a),
                    mtu: Some(64),
                    voice: Some(0x0060),
                })
            );
        }
    }

    #[test]
    fn rejects_invalid_bd_addr_and_hex() {
        assert_eq!(
            ScoTable::parse("ZZZZ 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1\n"),
            Err(ParseError::InvalidHex {
                line: 1,
                column: "sk",
            })
        );
        assert_eq!(
            ScoTable::parse("1 00:1:22:33:44:55 AA:BB:CC:DD:EE:FF 1\n"),
            Err(ParseError::InvalidBdAddr {
                line: 1,
                column: "src_addr",
            })
        );
        assert_eq!(
            ScoTable::parse("1 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1 0 64 ZZZZ\n"),
            Err(ParseError::InvalidHex {
                line: 1,
                column: "voice",
            })
        );
    }
}
