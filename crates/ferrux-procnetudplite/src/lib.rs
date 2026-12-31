//! Zero-allocation parser and lookup for Linux `/proc/net/udplite`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

const HEADER_COLUMNS: [&str; 15] = [
    "sl",
    "local_address",
    "rem_address",
    "st",
    "tx_queue",
    "rx_queue",
    "tr",
    "tm->when",
    "retrnsmt",
    "uid",
    "timeout",
    "inode",
    "ref",
    "pointer",
    "drops",
];

/// Errors returned while parsing `/proc/net/udplite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// No header line was present in the input.
    MissingHeader,
    /// The header line did not match the expected `/proc/net/udplite` layout.
    InvalidHeader,
    /// A row did not contain the expected number of whitespace-separated fields.
    ColumnCountMismatch { line: usize },
    /// A colon-delimited pair field was malformed.
    MalformedPair { line: usize, column: &'static str },
    /// A hexadecimal field was invalid or had the wrong width.
    InvalidHex { line: usize, column: &'static str },
    /// A decimal integer field was invalid.
    InvalidInteger { line: usize, column: &'static str },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeader => f.write_str("missing /proc/net/udplite header"),
            Self::InvalidHeader => f.write_str("invalid /proc/net/udplite header"),
            Self::ColumnCountMismatch { line } => {
                write!(f, "unexpected column count on line {line}")
            }
            Self::MalformedPair { line, column } => {
                write!(f, "malformed colon-separated pair for {column} on line {line}")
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

/// A single IPv4 UDP-Lite socket entry from `/proc/net/udplite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpLiteSocketEntry {
    /// Hash slot number (`sl`).
    pub slot: u32,
    /// Raw 32-bit hex IPv4 local address from the file.
    pub local_ip: u32,
    /// Local port.
    pub local_port: u16,
    /// Raw 32-bit hex IPv4 remote address from the file.
    pub remote_ip: u32,
    /// Remote port.
    pub remote_port: u16,
    /// Hex socket state code (`st`).
    pub state: u8,
    /// Transmit queue length (`tx_queue`).
    pub tx_queue: u32,
    /// Receive queue length (`rx_queue`).
    pub rx_queue: u32,
    /// Timer active state (`tr`).
    pub tr: u8,
    /// Timer expiration jiffies (`tm->when`).
    pub tm_when: u32,
    /// Retransmit count (`retrnsmt`).
    pub retransmit: u32,
    /// Owning user ID (`uid`).
    pub uid: u32,
    /// Timeout counter (`timeout`).
    pub timeout: u32,
    /// Socket inode number (`inode`).
    pub inode: u64,
    /// Reference count (`ref`).
    pub ref_count: u32,
    /// Kernel socket pointer value (`pointer`).
    pub pointer: u64,
    /// Dropped packet count (`drops`).
    pub drops: u64,
}

impl UdpLiteSocketEntry {
    /// Returns `local_ip` octets in big-endian byte order.
    pub fn local_ip_be_octets(&self) -> [u8; 4] {
        self.local_ip.to_be_bytes()
    }

    /// Returns `local_ip` octets in little-endian (typical Linux host) byte order.
    pub fn local_ip_le_octets(&self) -> [u8; 4] {
        self.local_ip.to_le_bytes()
    }

    /// Returns `remote_ip` octets in big-endian byte order.
    pub fn remote_ip_be_octets(&self) -> [u8; 4] {
        self.remote_ip.to_be_bytes()
    }

    /// Returns `remote_ip` octets in little-endian (typical Linux host) byte order.
    pub fn remote_ip_le_octets(&self) -> [u8; 4] {
        self.remote_ip.to_le_bytes()
    }
}

/// Validated zero-allocation view over `/proc/net/udplite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpLiteTable<'a> {
    rows: &'a str,
}

impl<'a> UdpLiteTable<'a> {
    /// Parses and validates `/proc/net/udplite` content without allocating.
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

    /// Returns an iterator over all parsed UDP-Lite socket rows.
    pub fn iter(&self) -> UdpLiteIter<'a> {
        UdpLiteIter {
            lines: self.rows.lines(),
        }
    }

    /// Returns the number of socket rows in the table.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if the table has no socket rows.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Finds the first socket entry matching `inode`.
    pub fn find_by_inode(&self, inode: u64) -> Option<UdpLiteSocketEntry> {
        self.iter().find(|entry| entry.inode == inode)
    }

    /// Finds the first socket entry matching `uid`.
    pub fn find_by_uid(&self, uid: u32) -> Option<UdpLiteSocketEntry> {
        self.iter().find(|entry| entry.uid == uid)
    }

    /// Iterates over all socket entries matching `uid`.
    pub fn iter_by_uid(&self, uid: u32) -> impl Iterator<Item = UdpLiteSocketEntry> + 'a {
        self.iter().filter(move |entry| entry.uid == uid)
    }

    /// Finds the first socket entry matching `local_port`.
    pub fn find_by_local_port(&self, port: u16) -> Option<UdpLiteSocketEntry> {
        self.iter().find(|entry| entry.local_port == port)
    }

    /// Iterates over all socket entries matching `local_port`.
    pub fn iter_by_local_port(&self, port: u16) -> impl Iterator<Item = UdpLiteSocketEntry> + 'a {
        self.iter().filter(move |entry| entry.local_port == port)
    }

    /// Returns the saturating sum of `drops` across all rows.
    pub fn total_drops(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.drops))
    }
}

/// Iterator over validated [`UdpLiteSocketEntry`] rows.
#[derive(Debug, Clone)]
pub struct UdpLiteIter<'a> {
    lines: Lines<'a>,
}

impl Iterator for UdpLiteIter<'_> {
    type Item = UdpLiteSocketEntry;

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

fn parse_hex_u8(raw: &str, line: usize, column: &'static str) -> Result<u8, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u8::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_hex_u16_exact4(raw: &str, line: usize, column: &'static str) -> Result<u16, ParseError> {
    if raw.len() != 4 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u16::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_hex_u32(raw: &str, line: usize, column: &'static str) -> Result<u32, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u32::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_hex_u32_exact8(raw: &str, line: usize, column: &'static str) -> Result<u32, ParseError> {
    if raw.len() != 8 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u32::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_hex_u64(raw: &str, line: usize, column: &'static str) -> Result<u64, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u64::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_addr_port(
    raw: &str,
    line: usize,
    column: &'static str,
) -> Result<(u32, u16), ParseError> {
    let Some((ip_hex, port_hex)) = raw.split_once(':') else {
        return Err(ParseError::MalformedPair { line, column });
    };
    let ip = parse_hex_u32_exact8(ip_hex, line, column)?;
    let port = parse_hex_u16_exact4(port_hex, line, column)?;
    Ok((ip, port))
}

fn parse_row(trimmed: &str, line: usize) -> Result<UdpLiteSocketEntry, ParseError> {
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(raw_slot) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_local) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_remote) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_state) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_queues) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_timer) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_retransmit) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_uid) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_timeout) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_inode) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_ref) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_pointer) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    let Some(raw_drops) = parts.next() else {
        return Err(ParseError::ColumnCountMismatch { line });
    };
    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line });
    }

    let Some(slot_str) = raw_slot.strip_suffix(':') else {
        return Err(ParseError::InvalidInteger {
            line,
            column: "sl",
        });
    };
    let slot = parse_dec_u32(slot_str, line, "sl")?;
    let (local_ip, local_port) = parse_addr_port(raw_local, line, "local_address")?;
    let (remote_ip, remote_port) = parse_addr_port(raw_remote, line, "rem_address")?;
    let state = parse_hex_u8(raw_state, line, "st")?;

    let Some((tx_hex, rx_hex)) = raw_queues.split_once(':') else {
        return Err(ParseError::MalformedPair {
            line,
            column: "tx_queue:rx_queue",
        });
    };
    let tx_queue = parse_hex_u32(tx_hex, line, "tx_queue")?;
    let rx_queue = parse_hex_u32(rx_hex, line, "rx_queue")?;

    let Some((tr_hex, tm_hex)) = raw_timer.split_once(':') else {
        return Err(ParseError::MalformedPair {
            line,
            column: "tr:tm->when",
        });
    };
    let tr = parse_hex_u8(tr_hex, line, "tr")?;
    let tm_when = parse_hex_u32(tm_hex, line, "tm->when")?;

    let retransmit = parse_hex_u32(raw_retransmit, line, "retrnsmt")?;
    let uid = parse_dec_u32(raw_uid, line, "uid")?;
    let timeout = parse_dec_u32(raw_timeout, line, "timeout")?;
    let inode = parse_dec_u64(raw_inode, line, "inode")?;
    let ref_count = parse_dec_u32(raw_ref, line, "ref")?;
    let pointer = parse_hex_u64(raw_pointer, line, "pointer")?;
    let drops = parse_dec_u64(raw_drops, line, "drops")?;

    Ok(UdpLiteSocketEntry {
        slot,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        state,
        tx_queue,
        rx_queue,
        tr,
        tm_when,
        retransmit,
        uid,
        timeout,
        inode,
        ref_count,
        pointer,
        drops,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops";

    #[test]
    fn parses_crlf_and_octet_helpers() {
        let input = "\r\n  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\r\n\r\n  12: 0100007F:1F90 00000000:0000 07 00000001:00000002 00:00000000 00000000  1000        0 12345 2 00000000deadbeef 3\r\n";
        let parsed = UdpLiteTable::parse(input);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 1);
            assert!(!table.is_empty());
            assert_eq!(table.total_drops(), 3);
            let entry = table.find_by_inode(12345);
            assert!(entry.is_some());
            if let Some(e) = entry {
                assert_eq!(e.slot, 12);
                assert_eq!(e.local_ip_le_octets(), [127, 0, 0, 1]);
                assert_eq!(e.local_ip_be_octets(), [1, 0, 0, 127]);
                assert_eq!(e.local_port, 8080);
                assert_eq!(e.pointer, 0x0000_0000_dead_beef);
                assert_eq!(e.drops, 3);
            }
        }
    }

    #[test]
    fn rejects_invalid_header_and_hex() {
        assert_eq!(UdpLiteTable::parse("\r\n\n"), Err(ParseError::MissingHeader));
        assert_eq!(UdpLiteTable::parse("bad header\n"), Err(ParseError::InvalidHeader));
        let bad_hex = [
            HEADER,
            "  0: ZZZZZZZZ:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 1 1 0 0",
        ]
        .join("\n");
        assert_eq!(
            UdpLiteTable::parse(&bad_hex),
            Err(ParseError::InvalidHex {
                line: 2,
                column: "local_address",
            })
        );
    }
}
