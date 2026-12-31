//! Zero-allocation parser and lookup for Linux `/proc/net/cmtp`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

/// Errors returned while parsing `/proc/net/cmtp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// A row did not contain exactly 5 whitespace-separated fields.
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
                write!(f, "expected 5 columns on line {line}")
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

/// A single Bluetooth CMTP session entry from `/proc/net/cmtp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmtpEntry<'a> {
    /// Remote Bluetooth device address (`dst_addr`).
    pub dst_addr: [u8; 6],
    /// CAPI controller number (`num`).
    pub num: u16,
    /// Session state (`state`).
    pub state: u32,
    /// Hex session flags (`flags`).
    pub flags: u32,
    /// Session name (`name`).
    pub name: &'a str,
}

/// Validated zero-allocation view over `/proc/net/cmtp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmtpTable<'a> {
    input: &'a str,
}

impl<'a> CmtpTable<'a> {
    /// Parses and validates `/proc/net/cmtp` content without allocating.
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

    /// Returns an iterator over all parsed CMTP session rows.
    pub fn iter(&self) -> CmtpIter<'a> {
        CmtpIter {
            lines: self.input.lines(),
        }
    }

    /// Returns the number of CMTP session entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no CMTP session entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Finds the first entry matching `dst_addr`.
    pub fn find_by_dst_addr(&self, dst_addr: [u8; 6]) -> Option<CmtpEntry<'a>> {
        self.iter().find(|entry| entry.dst_addr == dst_addr)
    }

    /// Iterates over all entries matching `dst_addr`.
    pub fn iter_by_dst_addr(&self, dst_addr: [u8; 6]) -> impl Iterator<Item = CmtpEntry<'a>> + 'a {
        self.iter().filter(move |entry| entry.dst_addr == dst_addr)
    }

    /// Finds the first entry matching controller number `num`.
    pub fn find_by_num(&self, num: u16) -> Option<CmtpEntry<'a>> {
        self.iter().find(|entry| entry.num == num)
    }

    /// Finds the first entry matching `name`.
    pub fn find_by_name(&self, name: &str) -> Option<CmtpEntry<'a>> {
        self.iter().find(|entry| entry.name == name)
    }
}

/// Iterator over validated [`CmtpEntry`] rows.
#[derive(Debug, Clone)]
pub struct CmtpIter<'a> {
    lines: Lines<'a>,
}

impl<'a> Iterator for CmtpIter<'a> {
    type Item = CmtpEntry<'a>;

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

fn parse_hex_u32(raw: &str, line: usize, column: &'static str) -> Result<u32, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u32::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_dec_u16(raw: &str, line: usize, column: &'static str) -> Result<u16, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line, column });
    }
    raw.parse::<u16>()
        .map_err(|_| ParseError::InvalidInteger { line, column })
}

fn parse_dec_u32(raw: &str, line: usize, column: &'static str) -> Result<u32, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line, column });
    }
    raw.parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { line, column })
}

fn parse_row<'a>(trimmed: &'a str, line: usize) -> Result<CmtpEntry<'a>, ParseError> {
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(raw_dst) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_num) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_state) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_flags) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(name) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line });
    }

    Ok(CmtpEntry {
        dst_addr: parse_bd_addr(raw_dst, line, "dst_addr")?,
        num: parse_dec_u16(raw_num, line, "num")?,
        state: parse_dec_u32(raw_state, line, "state")?,
        flags: parse_hex_u32(raw_flags, line, "flags")?,
        name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_and_blank_lines() {
        let input = "\r\nAA:BB:CC:DD:EE:FF 1 4 0000000A capi0\r\n\r\n";
        let parsed = CmtpTable::parse(input);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 1);
            assert!(!table.is_empty());
            assert_eq!(
                table.find_by_name("capi0"),
                Some(CmtpEntry {
                    dst_addr: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                    num: 1,
                    state: 4,
                    flags: 0x0a,
                    name: "capi0",
                })
            );
        }
    }

    #[test]
    fn rejects_invalid_bd_addr_and_hex() {
        assert_eq!(
            CmtpTable::parse("AA:B:CC:DD:EE:FF 1 4 0 capi0\n"),
            Err(ParseError::InvalidBdAddr {
                line: 1,
                column: "dst_addr",
            })
        );
        assert_eq!(
            CmtpTable::parse("AA:BB:CC:DD:EE:FF 1 4 ZZZZ capi0\n"),
            Err(ParseError::InvalidHex {
                line: 1,
                column: "flags",
            })
        );
    }
}