//! Zero-allocation parser and lookup utilities for Linux `/proc/net/llc`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/llc` content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Input contained no header line.
    MissingHeader,
    /// Header line did not match the expected `/proc/net/llc` columns.
    MalformedHeader {
        /// 1-based line number of the malformed header.
        line: usize,
    },
    /// Data row did not contain exactly 9 whitespace-separated columns.
    ColumnCountMismatch {
        /// 1-based line number of the offending row.
        line: usize,
    },
    /// A hexadecimal queue field was malformed or overflowed `u32`.
    InvalidHex {
        /// 1-based line number of the offending row.
        line: usize,
        /// Field name (`"tx_queue"` or `"rx_queue"`).
        field: &'static str,
    },
    /// A decimal integer field (`st`, `uid`, or `link`) was invalid.
    InvalidInteger {
        /// 1-based line number of the offending row.
        line: usize,
        /// Field name.
        field: &'static str,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MissingHeader => f.write_str("missing /proc/net/llc header line"),
            Self::MalformedHeader { line } => {
                write!(f, "malformed header line at line {line}")
            }
            Self::ColumnCountMismatch { line } => {
                write!(f, "expected 9 columns at line {line}")
            }
            Self::InvalidHex { line, field } => {
                write!(f, "invalid hex value in {field} at line {line}")
            }
            Self::InvalidInteger { line, field } => {
                write!(f, "invalid integer in {field} at line {line}")
            }
        }
    }
}

/// A single parsed LLC socket entry from `/proc/net/llc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LlcEntry<'a> {
    socket: &'a str,
    mac_sap_flag: &'a str,
    local_mac_sap: &'a str,
    remote_mac_sap: &'a str,
    tx_queue: u32,
    rx_queue: u32,
    state: u8,
    uid: u32,
    link: u32,
}

impl<'a> LlcEntry<'a> {
    /// Returns the socket type/pointer token (`SKt`).
    #[must_use]
    pub const fn socket(&self) -> &'a str {
        self.socket
    }

    /// Returns the multicast/flag token (`Mc`).
    #[must_use]
    pub const fn mac_sap_flag(&self) -> &'a str {
        self.mac_sap_flag
    }

    /// Returns the local MAC/SAP address string.
    #[must_use]
    pub const fn local_mac_sap(&self) -> &'a str {
        self.local_mac_sap
    }

    /// Returns the remote MAC/SAP address string.
    #[must_use]
    pub const fn remote_mac_sap(&self) -> &'a str {
        self.remote_mac_sap
    }

    /// Returns the transmit queue byte count.
    #[must_use]
    pub const fn tx_queue(&self) -> u32 {
        self.tx_queue
    }

    /// Returns the receive queue byte count.
    #[must_use]
    pub const fn rx_queue(&self) -> u32 {
        self.rx_queue
    }

    /// Returns the socket state code.
    #[must_use]
    pub const fn state(&self) -> u8 {
        self.state
    }

    /// Returns the owning user ID.
    #[must_use]
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// Returns the link index.
    #[must_use]
    pub const fn link(&self) -> u32 {
        self.link
    }
}

/// Validated zero-allocation view over `/proc/net/llc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LlcTable<'a> {
    body: &'a str,
    count: usize,
}

impl<'a> LlcTable<'a> {
    /// Parses and validates a `/proc/net/llc` snapshot without allocating.
    ///
    /// Handles LF and CRLF line endings and skips blank lines.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        let mut remaining = input;
        let mut line_num: usize = 0;

        let body = loop {
            let Some((raw_line, rest)) = split_first_line(remaining) else {
                return Err(ParseError::MissingHeader);
            };
            line_num = line_num.saturating_add(1);
            let line = strip_cr(raw_line).trim();
            if line.is_empty() {
                remaining = rest;
                continue;
            }
            if !is_valid_header(line) {
                return Err(ParseError::MalformedHeader { line: line_num });
            }
            break rest;
        };

        let mut scan = body;
        let mut count: usize = 0;
        while let Some((raw_line, rest)) = split_first_line(scan) {
            line_num = line_num.saturating_add(1);
            let line = strip_cr(raw_line).trim();
            if !line.is_empty() {
                let _ = parse_row(line, line_num)?;
                count = count.saturating_add(1);
            }
            scan = rest;
        }

        Ok(Self { body, count })
    }

    /// Returns the number of socket entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no socket entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns a zero-allocation iterator over all socket entries.
    #[must_use]
    pub fn iter(&self) -> LlcIter<'a> {
        LlcIter {
            remaining: self.body,
        }
    }

    /// Finds the first entry matching `local_mac_sap`.
    #[must_use]
    pub fn find_by_local_mac_sap(&self, local_mac_sap: &str) -> Option<LlcEntry<'a>> {
        self.iter().find(|e| e.local_mac_sap == local_mac_sap)
    }

    /// Finds the first entry matching `remote_mac_sap`.
    #[must_use]
    pub fn find_by_remote_mac_sap(&self, remote_mac_sap: &str) -> Option<LlcEntry<'a>> {
        self.iter().find(|e| e.remote_mac_sap == remote_mac_sap)
    }

    /// Finds the first entry owned by `uid`.
    #[must_use]
    pub fn find_by_uid(&self, uid: u32) -> Option<LlcEntry<'a>> {
        self.iter().find(|e| e.uid == uid)
    }

    /// Finds the first entry in `state`.
    #[must_use]
    pub fn find_by_state(&self, state: u8) -> Option<LlcEntry<'a>> {
        self.iter().find(|e| e.state == state)
    }

    /// Returns the saturating sum of `tx_queue` across all entries.
    #[must_use]
    pub fn total_tx_queue(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, e| acc.saturating_add(u64::from(e.tx_queue)))
    }

    /// Returns the saturating sum of `rx_queue` across all entries.
    #[must_use]
    pub fn total_rx_queue(&self) -> u64 {
        self.iter()
            .fold(0u64, |acc, e| acc.saturating_add(u64::from(e.rx_queue)))
    }
}

/// Zero-allocation iterator over validated [`LlcEntry`] records.
#[derive(Clone, Debug)]
pub struct LlcIter<'a> {
    remaining: &'a str,
}

impl<'a> Iterator for LlcIter<'a> {
    type Item = LlcEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some((raw_line, rest)) = split_first_line(self.remaining) {
            self.remaining = rest;
            let line = strip_cr(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(entry) = parse_row(line, 0) {
                return Some(entry);
            }
        }
        None
    }
}

fn split_first_line(s: &str) -> Option<(&str, &str)> {
    if s.is_empty() {
        return None;
    }
    match s.find('\n') {
        Some(idx) => {
            let line = s.get(..idx)?;
            let rest = s.get(idx.saturating_add(1)..)?;
            Some((line, rest))
        }
        None => Some((s, "")),
    }
}

fn strip_cr(s: &str) -> &str {
    s.strip_suffix('\r').unwrap_or(s)
}

fn is_valid_header(line: &str) -> bool {
    const EXPECTED: [&str; 9] = [
        "SKt",
        "Mc",
        "local_mac_sap",
        "remote_mac_sap",
        "tx_queue",
        "rx_queue",
        "st",
        "uid",
        "link",
    ];
    let mut parts = line.split_whitespace();
    for expected in EXPECTED {
        if parts.next() != Some(expected) {
            return false;
        }
    }
    parts.next().is_none()
}

fn parse_hex_u32(tok: &str, line: usize, field: &'static str) -> Result<u32, ParseError> {
    if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, field });
    }
    u32::from_str_radix(tok, 16).map_err(|_| ParseError::InvalidHex { line, field })
}

fn parse_row<'a>(line: &'a str, line_num: usize) -> Result<LlcEntry<'a>, ParseError> {
    let mut parts = line.split_whitespace();
    let socket = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let mac_sap_flag = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let local_mac_sap = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let remote_mac_sap = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let tx_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let rx_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let st_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let uid_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let link_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;

    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line: line_num });
    }

    let tx_queue = parse_hex_u32(tx_tok, line_num, "tx_queue")?;
    let rx_queue = parse_hex_u32(rx_tok, line_num, "rx_queue")?;
    let state = st_tok
        .parse::<u8>()
        .map_err(|_| ParseError::InvalidInteger {
            line: line_num,
            field: "st",
        })?;
    let uid = uid_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger {
            line: line_num,
            field: "uid",
        })?;
    let link = link_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger {
            line: line_num,
            field: "link",
        })?;

    Ok(LlcEntry {
        socket,
        mac_sap_flag,
        local_mac_sap,
        remote_mac_sap,
        tx_queue,
        rx_queue,
        state,
        uid,
        link,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sockets_hex_queues_and_totals() {
        let input = "\
SKt Mc local_mac_sap        remote_mac_sap       tx_queue rx_queue st uid link
S   0  00:11:22:33:44:55@F0 AA:BB:CC:DD:EE:FF@F0 00000010 00000020 01 0   3
D   1  00:11:22:33:44:55@00 00:00:00:00:00:00@00 0000000A 000000FF 07 1000 4
";
        let table = match LlcTable::parse(input) {
            Ok(t) => t,
            Err(e) => {
                assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
                return;
            }
        };
        assert_eq!(table.count(), 2);
        assert!(!table.is_empty());
        assert_eq!(table.total_tx_queue(), 0x1A);
        assert_eq!(table.total_rx_queue(), 0x11F);

        let e = table.find_by_uid(1000);
        assert!(e.is_some());
        if let Some(entry) = e {
            assert_eq!(entry.socket(), "D");
            assert_eq!(entry.mac_sap_flag(), "1");
            assert_eq!(entry.local_mac_sap(), "00:11:22:33:44:55@00");
            assert_eq!(entry.remote_mac_sap(), "00:00:00:00:00:00@00");
            assert_eq!(entry.state(), 7);
            assert_eq!(entry.link(), 4);
        }
    }

    #[test]
    fn rejects_bad_header_hex_and_ints() {
        assert_eq!(LlcTable::parse(""), Err(ParseError::MissingHeader));
        assert_eq!(
            LlcTable::parse("SKt Mc local_mac_sap\n"),
            Err(ParseError::MalformedHeader { line: 1 })
        );
        let bad_hex = "\
SKt Mc local_mac_sap        remote_mac_sap       tx_queue rx_queue st uid link
S   0  00:11:22:33:44:55@F0 AA:BB:CC:DD:EE:FF@F0 ZZZZ     00000020 01 0   3
";
        assert_eq!(
            LlcTable::parse(bad_hex),
            Err(ParseError::InvalidHex {
                line: 2,
                field: "tx_queue"
            })
        );
        let bad_link = "\
SKt Mc local_mac_sap        remote_mac_sap       tx_queue rx_queue st uid link
S   0  00:11:22:33:44:55@F0 AA:BB:CC:DD:EE:FF@F0 00000000 00000000 01 0   nope
";
        assert_eq!(
            LlcTable::parse(bad_link),
            Err(ParseError::InvalidInteger {
                line: 2,
                field: "link"
            })
        );
    }
}
