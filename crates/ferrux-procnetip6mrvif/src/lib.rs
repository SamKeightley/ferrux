//! Zero-allocation parser and lookup for Linux `/proc/net/ip6_mr_vif`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

const HEADER_COLUMNS: [&str; 6] = [
    "Interface",
    "BytesIn",
    "PktsIn",
    "BytesOut",
    "PktsOut",
    "Flags",
];

/// Errors returned while parsing `/proc/net/ip6_mr_vif`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// No header line was present in the input.
    MissingHeader,
    /// The header line did not match the expected `/proc/net/ip6_mr_vif` layout.
    InvalidHeader,
    /// A row did not contain exactly 7 whitespace-separated columns.
    ColumnCountMismatch { line: usize },
    /// A hexadecimal field was invalid.
    InvalidHex { line: usize, column: &'static str },
    /// A decimal integer field was invalid.
    InvalidInteger { line: usize, column: &'static str },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeader => f.write_str("missing /proc/net/ip6_mr_vif header"),
            Self::InvalidHeader => f.write_str("invalid /proc/net/ip6_mr_vif header"),
            Self::ColumnCountMismatch { line } => {
                write!(f, "expected 7 columns on line {line}")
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

/// A single row from `/proc/net/ip6_mr_vif`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ip6MrVifEntry<'a> {
    /// Multicast virtual interface index (`mif_index`).
    pub mif_index: u32,
    /// Interface name.
    pub name: &'a str,
    /// Inbound bytes (`BytesIn`).
    pub bytes_in: u64,
    /// Inbound packets (`PktsIn`).
    pub pkts_in: u64,
    /// Outbound bytes (`BytesOut`).
    pub bytes_out: u64,
    /// Outbound packets (`PktsOut`).
    pub pkts_out: u64,
    /// Hexadecimal interface flags (`Flags`).
    pub flags: u32,
}

/// Validated zero-allocation view over `/proc/net/ip6_mr_vif`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ip6MrVifTable<'a> {
    rows: &'a str,
}

impl<'a> Ip6MrVifTable<'a> {
    /// Parses and validates `/proc/net/ip6_mr_vif` content without allocating.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        let mut cursor = input;
        let mut line_no = 0usize;
        let rows = loop {
            if cursor.is_empty() {
                return Err(ParseError::MissingHeader);
            }
            let (raw_line, rest) = match cursor.split_once('\n') {
                Some((l, r)) => (l, r),
                None => (cursor, ""),
            };
            cursor = rest;
            line_no = line_no.saturating_add(1);
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                continue;
            }
            if !is_valid_header(trimmed) {
                return Err(ParseError::InvalidHeader);
            }
            break cursor;
        };

        for (offset, raw_line) in rows.lines().enumerate() {
            let current_line = line_no.saturating_add(offset).saturating_add(1);
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                continue;
            }
            let _ = parse_row(trimmed, current_line)?;
        }

        Ok(Self { rows })
    }

    /// Returns an iterator over all parsed IPv6 multicast VIF entries.
    pub fn iter(&self) -> Ip6MrVifIter<'a> {
        Ip6MrVifIter {
            lines: self.rows.lines(),
        }
    }

    /// Returns the number of VIF rows in the table.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if the table has no VIF rows.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Finds the first entry matching the given interface name.
    pub fn find_by_name(&self, name: &str) -> Option<Ip6MrVifEntry<'a>> {
        self.iter().find(|entry| entry.name == name)
    }

    /// Finds the first entry matching the given MIF index.
    pub fn find_by_mif_index(&self, mif_index: u32) -> Option<Ip6MrVifEntry<'a>> {
        self.iter().find(|entry| entry.mif_index == mif_index)
    }

    /// Returns the saturating sum of `bytes_in` across all rows.
    pub fn total_bytes_in(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.bytes_in))
    }

    /// Returns the saturating sum of `pkts_in` across all rows.
    pub fn total_pkts_in(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.pkts_in))
    }

    /// Returns the saturating sum of `bytes_out` across all rows.
    pub fn total_bytes_out(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.bytes_out))
    }

    /// Returns the saturating sum of `pkts_out` across all rows.
    pub fn total_pkts_out(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.pkts_out))
    }
}

/// Iterator over validated [`Ip6MrVifEntry`] rows.
#[derive(Debug, Clone)]
pub struct Ip6MrVifIter<'a> {
    lines: Lines<'a>,
}

impl<'a> Iterator for Ip6MrVifIter<'a> {
    type Item = Ip6MrVifEntry<'a>;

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

fn is_valid_header(trimmed: &str) -> bool {
    let mut parts = trimmed.split_ascii_whitespace();
    for expected in HEADER_COLUMNS {
        if parts.next() != Some(expected) {
            return false;
        }
    }
    parts.next().is_none()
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

fn parse_hex_u32(raw: &str, line: usize, column: &'static str) -> Result<u32, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u32::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_row(trimmed: &str, line: usize) -> Result<Ip6MrVifEntry<'_>, ParseError> {
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(raw_mif) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(name) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_bytes_in) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_pkts_in) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_bytes_out) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_pkts_out) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_flags) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line });
    }

    Ok(Ip6MrVifEntry {
        mif_index: parse_dec_u32(raw_mif, line, "mif_index")?,
        name,
        bytes_in: parse_dec_u64(raw_bytes_in, line, "BytesIn")?,
        pkts_in: parse_dec_u64(raw_pkts_in, line, "PktsIn")?,
        bytes_out: parse_dec_u64(raw_bytes_out, line, "BytesOut")?,
        pkts_out: parse_dec_u64(raw_pkts_out, line, "PktsOut")?,
        flags: parse_hex_u32(raw_flags, line, "Flags")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_and_blank_lines() {
        let input = "\r\nInterface      BytesIn  PktsIn  BytesOut PktsOut Flags\r\n\r\n 0 eth0           1024       8     2048      16 00001\r\n";
        let parsed = Ip6MrVifTable::parse(input);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 1);
            assert!(!table.is_empty());
            assert_eq!(table.total_bytes_in(), 1024);
            assert_eq!(table.total_pkts_in(), 8);
            assert_eq!(table.total_bytes_out(), 2048);
            assert_eq!(table.total_pkts_out(), 16);
            assert_eq!(
                table.find_by_name("eth0"),
                Some(Ip6MrVifEntry {
                    mif_index: 0,
                    name: "eth0",
                    bytes_in: 1024,
                    pkts_in: 8,
                    bytes_out: 2048,
                    pkts_out: 16,
                    flags: 1,
                })
            );
        }
    }

    #[test]
    fn rejects_invalid_header_and_rows() {
        assert_eq!(Ip6MrVifTable::parse("\r\n\n"), Err(ParseError::MissingHeader));
        assert_eq!(Ip6MrVifTable::parse("BAD HEADER\n"), Err(ParseError::InvalidHeader));
        assert_eq!(
            Ip6MrVifTable::parse(
                "Interface BytesIn PktsIn BytesOut PktsOut Flags\n0 eth0 1 2\n"
            ),
            Err(ParseError::ColumnCountMismatch { line: 2 })
        );
        assert_eq!(
            Ip6MrVifTable::parse(
                "Interface BytesIn PktsIn BytesOut PktsOut Flags\n0 eth0 1 2 3 4 zzz\n"
            ),
            Err(ParseError::InvalidHex {
                line: 2,
                column: "Flags",
            })
        );
    }
}
