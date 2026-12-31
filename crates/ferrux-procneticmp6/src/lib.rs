//! Zero-allocation parser and lookup for Linux `/proc/net/icmp6`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

const HEADER_COLUMNS: [&str; 15] = [
    "sl",
    "local_address",
    "remote_address",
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

/// Errors returned while parsing `/proc/net/icmp6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// No header line was present in the input.
    MissingHeader,
    /// The header line did not match the expected `/proc/net/icmp6` layout.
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
            Self::MissingHeader => f.write_str("missing /proc/net/icmp6 header"),
            Self::InvalidHeader => f.write_str("invalid /proc/net/icmp6 header"),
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

/// A single IPv6 ICMP socket entry from `/proc/net/icmp6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icmp6SocketEntry {
    /// Hash slot number (`sl`).
    pub slot: u32,
    /// Raw 16-byte big-endian representation of the 32-hex-digit local IPv6 address.
    pub local_ip: [u8; 16],
    /// Local port.
    pub local_port: u16,
    /// Raw 16-byte big-endian representation of the 32-hex-digit remote IPv6 address.
    pub remote_ip: [u8; 16],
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

impl Icmp6SocketEntry {
    /// Converts `local_ip` from Linux little-endian 32-bit hex words to network-order bytes.
    pub fn local_ip_network_bytes(&self) -> [u8; 16] {
        swap_u32_words_to_network(self.local_ip)
    }

    /// Converts `remote_ip` from Linux little-endian 32-bit hex words to network-order bytes.
    pub fn remote_ip_network_bytes(&self) -> [u8; 16] {
        swap_u32_words_to_network(self.remote_ip)
    }
}

/// Converts four 32-bit words from host-endian hex byte order to network byte order.
pub const fn swap_u32_words_to_network(raw: [u8; 16]) -> [u8; 16] {
    let [
        b0, b1, b2, b3,
        b4, b5, b6, b7,
        b8, b9, b10, b11,
        b12, b13, b14, b15,
    ] = raw;
    [
        b3, b2, b1, b0,
        b7, b6, b5, b4,
        b11, b10, b9, b8,
        b15, b14, b13, b12,
    ]
}

/// Validated zero-allocation view over `/proc/net/icmp6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icmp6Table<'a> {
    rows: &'a str,
}

impl<'a> Icmp6Table<'a> {
    /// Parses and validates `/proc/net/icmp6` content without allocating.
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

    /// Returns an iterator over all parsed IPv6 ICMP socket rows.
    pub fn iter(&self) -> Icmp6Iter<'a> {
        Icmp6Iter {
            lines: self.rows.lines(),
        }
    }

    /// Returns the number of socket rows in the table.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Returns `true` if the table contains no socket rows.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Finds the first socket entry matching `inode`.
    pub fn find_by_inode(&self, inode: u64) -> Option<Icmp6SocketEntry> {
        self.iter().find(|entry| entry.inode == inode)
    }

    /// Finds the first socket entry matching `uid`.
    pub fn find_by_uid(&self, uid: u32) -> Option<Icmp6SocketEntry> {
        self.iter().find(|entry| entry.uid == uid)
    }

    /// Iterates over all socket entries matching `uid`.
    pub fn iter_by_uid(&self, uid: u32) -> impl Iterator<Item = Icmp6SocketEntry> + 'a {
        self.iter().filter(move |entry| entry.uid == uid)
    }

    /// Finds the first socket entry matching `local_port`.
    pub fn find_by_local_port(&self, port: u16) -> Option<Icmp6SocketEntry> {
        self.iter().find(|entry| entry.local_port == port)
    }

    /// Iterates over all socket entries matching `local_port`.
    pub fn iter_by_local_port(&self, port: u16) -> impl Iterator<Item = Icmp6SocketEntry> + 'a {
        self.iter().filter(move |entry| entry.local_port == port)
    }

    /// Returns the saturating sum of `drops` across all rows.
    pub fn total_drops(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.drops))
    }
}

/// Iterator over validated [`Icmp6SocketEntry`] rows.
#[derive(Debug, Clone)]
pub struct Icmp6Iter<'a> {
    lines: Lines<'a>,
}

impl Iterator for Icmp6Iter<'_> {
    type Item = Icmp6SocketEntry;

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

fn parse_hex_u64(raw: &str, line: usize, column: &'static str) -> Result<u64, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    u64::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })
}

fn parse_hex_ipv6_exact32(
    raw: &str,
    line: usize,
    column: &'static str,
) -> Result<[u8; 16], ParseError> {
    if raw.len() != 32 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, column });
    }
    let val = u128::from_str_radix(raw, 16).map_err(|_| ParseError::InvalidHex { line, column })?;
    Ok(val.to_be_bytes())
}

fn parse_addr_port(
    raw: &str,
    line: usize,
    column: &'static str,
) -> Result<([u8; 16], u16), ParseError> {
    let Some((ip_hex, port_hex)) = raw.split_once(':') else {
        return Err(ParseError::MalformedPair { line, column });
    };
    let ip = parse_hex_ipv6_exact32(ip_hex, line, column)?;
    let port = parse_hex_u16_exact4(port_hex, line, column)?;
    Ok((ip, port))
}

fn parse_row(trimmed: &str, line: usize) -> Result<Icmp6SocketEntry, ParseError> {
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
    let (remote_ip, remote_port) = parse_addr_port(raw_remote, line, "remote_address")?;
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

    Ok(Icmp6SocketEntry {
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

    const HEADER: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops";

    #[test]
    fn parses_crlf_and_swaps_ipv6_words() {
        // ::1 in Linux little-endian 32-bit word hex format: 00000000 00000000 00000000 01000000
        let input = "\r\n  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\r\n\r\n   3: 00000000000000000000000001000000:003A 00000000000000000000000000000000:0000 07 00000001:00000002 00:00000000 00000000  1000        0 99999 2 00000000deadbeef 5\r\n";
        let parsed = Icmp6Table::parse(input);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.len(), 1);
            assert!(!table.is_empty());
            assert_eq!(table.total_drops(), 5);
            let entry = table.find_by_inode(99999);
            assert!(entry.is_some());
            if let Some(e) = entry {
                assert_eq!(e.slot, 3);
                assert_eq!(e.local_port, 0x003a);
                assert_eq!(
                    e.local_ip_network_bytes(),
                    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                );
                assert_eq!(e.pointer, 0x0000_0000_dead_beef);
            }
        }
    }

    #[test]
    fn rejects_invalid_header_and_short_ipv6() {
        assert_eq!(Icmp6Table::parse("\r\n\n"), Err(ParseError::MissingHeader));
        assert_eq!(Icmp6Table::parse("bad header\n"), Err(ParseError::InvalidHeader));
        let bad_ip = [
            HEADER,
            "   0: 0000:0000 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 1 1 0 0",
        ]
        .join("\n");
        assert_eq!(
            Icmp6Table::parse(&bad_ip),
            Err(ParseError::InvalidHex {
                line: 2,
                column: "local_address",
            })
        );
    }
}
