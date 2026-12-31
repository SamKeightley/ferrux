//! Zero-allocation parser and lookup for Linux `/proc/net/atm/arp`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

const EXPECTED_HEADER: [&str; 7] = ["IPitf", "TypeEncp", "Flags", "IP", "address", "ATM", "address"];

/// Errors returned while parsing `/proc/net/atm/arp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// The header line was missing or did not match the expected columns.
    InvalidHeader,
    /// A row did not contain exactly 5 whitespace-separated fields.
    ColumnCountMismatch { line: usize },
    /// A hexadecimal field was invalid.
    InvalidHex { line: usize, column: &'static str },
    /// A dotted-quad IPv4 address was invalid.
    InvalidIpv4 { line: usize, column: &'static str },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader => {
                write!(f, "invalid /proc/net/atm/arp header line")
            }
            Self::ColumnCountMismatch { line } => {
                write!(f, "expected 5 columns on line {line}")
            }
            Self::InvalidHex { line, column } => {
                write!(f, "invalid hex value for {column} on line {line}")
            }
            Self::InvalidIpv4 { line, column } => {
                write!(f, "invalid IPv4 address for {column} on line {line}")
            }
        }
    }
}

impl core::error::Error for ParseError {}

/// A single Classical IP over ATM ARP entry from `/proc/net/atm/arp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtmArpEntry<'a> {
    /// IP interface name (`ip_itf`).
    pub ip_itf: &'a str,
    /// Encapsulation type (`type_encp`).
    pub type_encp: &'a str,
    /// Hex entry flags (`flags`).
    pub flags: u32,
    /// IPv4 address octets (`ip_addr`).
    pub ip_addr: [u8; 4],
    /// ATM address string (`atm_addr`).
    pub atm_addr: &'a str,
}

/// Validated zero-allocation view over `/proc/net/atm/arp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtmArpTable<'a> {
    body: &'a str,
}

impl<'a> AtmArpTable<'a> {
    /// Parses and validates `/proc/net/atm/arp` content without allocating.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        let mut rest = input;
        let mut header_line_no = 0usize;
        let mut found_header = false;

        while let Some(pos) = rest.find('\n') {
            let (raw_line, after) = rest.split_at(pos);
            let next_rest = after.strip_prefix('\n').unwrap_or("");
            header_line_no = header_line_no.saturating_add(1);
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                rest = next_rest;
                continue;
            }
            if !is_valid_header(trimmed) {
                return Err(ParseError::InvalidHeader);
            }
            found_header = true;
            rest = next_rest;
            break;
        }

        if !found_header {
            let trimmed = rest.trim_end_matches('\r').trim();
            if trimmed.is_empty() || !is_valid_header(trimmed) {
                return Err(ParseError::InvalidHeader);
            }
            return Ok(Self { body: "" });
        }

        for (idx, raw_line) in rest.lines().enumerate() {
            let line_no = header_line_no.saturating_add(idx).saturating_add(1);
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                continue;
            }
            let _ = parse_row(trimmed, line_no)?;
        }

        Ok(Self { body: rest })
    }

    /// Returns an iterator over all parsed ATM ARP rows.
    pub fn iter(&self) -> AtmArpIter<'a> {
        AtmArpIter {
            lines: self.body.lines(),
        }
    }

    /// Returns the number of ATM ARP entries.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if there are no ATM ARP entries.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Finds the first entry matching `ip_addr`.
    pub fn find_by_ip(&self, ip_addr: [u8; 4]) -> Option<AtmArpEntry<'a>> {
        self.iter().find(|entry| entry.ip_addr == ip_addr)
    }

    /// Finds the first entry matching `ip_itf`.
    pub fn find_by_ip_itf(&self, ip_itf: &str) -> Option<AtmArpEntry<'a>> {
        self.iter().find(|entry| entry.ip_itf == ip_itf)
    }

    /// Iterates over all entries matching `ip_itf`.
    pub fn iter_by_ip_itf(&self, ip_itf: &'a str) -> impl Iterator<Item = AtmArpEntry<'a>> + 'a {
        self.iter().filter(move |entry| entry.ip_itf == ip_itf)
    }

    /// Finds the first entry matching `atm_addr`.
    pub fn find_by_atm_addr(&self, atm_addr: &str) -> Option<AtmArpEntry<'a>> {
        self.iter().find(|entry| entry.atm_addr == atm_addr)
    }

    /// Iterates over all entries matching `atm_addr`.
    pub fn iter_by_atm_addr(&self, atm_addr: &'a str) -> impl Iterator<Item = AtmArpEntry<'a>> + 'a {
        self.iter().filter(move |entry| entry.atm_addr == atm_addr)
    }
}

/// Iterator over validated [`AtmArpEntry`] rows.
#[derive(Debug, Clone)]
pub struct AtmArpIter<'a> {
    lines: Lines<'a>,
}

impl<'a> Iterator for AtmArpIter<'a> {
    type Item = AtmArpEntry<'a>;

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
    for expected in EXPECTED_HEADER {
        if parts.next() != Some(expected) {
            return false;
        }
    }
    parts.next().is_none()
}

fn parse_hex_u32(raw: &str, line: usize, column: &'static str) -> Result<u32, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u32::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_ipv4(raw: &str, line: usize, column: &'static str) -> Result<[u8; 4], ParseError> {
    let mut parts = raw.split('.');
    let mut out = [0u8; 4];
    for octet in &mut out {
        let Some(part) = parts.next() else {
            return Err(ParseError::InvalidIpv4 { line, column });
        };
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ParseError::InvalidIpv4 { line, column });
        }
        if part.len() > 1 && part.starts_with('0') {
            return Err(ParseError::InvalidIpv4 { line, column });
        }
        *octet = part
            .parse::<u8>()
            .map_err(|_| ParseError::InvalidIpv4 { line, column })?;
    }
    if parts.next().is_some() {
        return Err(ParseError::InvalidIpv4 { line, column });
    }
    Ok(out)
}

fn parse_row<'a>(trimmed: &'a str, line: usize) -> Result<AtmArpEntry<'a>, ParseError> {
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(ip_itf) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(type_encp) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_flags) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_ip) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(atm_addr) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line });
    }

    Ok(AtmArpEntry {
        ip_itf,
        type_encp,
        flags: parse_hex_u32(raw_flags, line, "flags")?,
        ip_addr: parse_ipv4(raw_ip, line, "ip_addr")?,
        atm_addr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_and_blank_lines() {
        let input = "\r\nIPitf TypeEncp Flags IP address      ATM address\r\n\r\natm0  PVC      000A  192.0.2.10      0.0.32\r\n\r\n";
        let parsed = AtmArpTable::parse(input);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 1);
            assert!(!table.is_empty());
            assert_eq!(
                table.find_by_ip([192, 0, 2, 10]),
                Some(AtmArpEntry {
                    ip_itf: "atm0",
                    type_encp: "PVC",
                    flags: 0x0a,
                    ip_addr: [192, 0, 2, 10],
                    atm_addr: "0.0.32",
                })
            );
        }
    }

    #[test]
    fn rejects_invalid_header_and_ipv4() {
        assert_eq!(AtmArpTable::parse(""), Err(ParseError::InvalidHeader));
        let bad_ip = "\
IPitf TypeEncp Flags IP address      ATM address
atm0  PVC      0001  192.0.2.999     0.0.32
";
        assert_eq!(
            AtmArpTable::parse(bad_ip),
            Err(ParseError::InvalidIpv4 {
                line: 2,
                column: "ip_addr",
            })
        );
        let leading_zero = "\
IPitf TypeEncp Flags IP address      ATM address
atm0  PVC      0001  192.0.02.1      0.0.32
";
        assert_eq!(
            AtmArpTable::parse(leading_zero),
            Err(ParseError::InvalidIpv4 {
                line: 2,
                column: "ip_addr",
            })
        );
    }
}
