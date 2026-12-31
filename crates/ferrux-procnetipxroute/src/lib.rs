//! Zero-allocation parser and lookup utilities for Linux `/proc/net/ipx/route`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/ipx/route` content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Input contained no header line.
    MissingHeader,
    /// Header line did not match `Network    Router_Net   Router_Node`.
    MalformedHeader {
        /// 1-based line number of the malformed header.
        line: usize,
    },
    /// Data row did not contain exactly 3 whitespace-separated columns.
    ColumnCountMismatch {
        /// 1-based line number of the offending row.
        line: usize,
    },
    /// The hexadecimal `Network` field was malformed or overflowed `u32`.
    InvalidHex {
        /// 1-based line number of the offending row.
        line: usize,
        /// Field name (`"Network"`).
        field: &'static str,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MissingHeader => f.write_str("missing /proc/net/ipx/route header line"),
            Self::MalformedHeader { line } => {
                write!(f, "malformed header line at line {line}")
            }
            Self::ColumnCountMismatch { line } => {
                write!(f, "expected 3 columns at line {line}")
            }
            Self::InvalidHex { line, field } => {
                write!(f, "invalid hex value in {field} at line {line}")
            }
        }
    }
}

/// A single parsed IPX route entry from `/proc/net/ipx/route`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpxRouteEntry<'a> {
    network: u32,
    router_net: &'a str,
    router_node: &'a str,
}

impl<'a> IpxRouteEntry<'a> {
    /// Returns the destination IPX network number.
    #[must_use]
    pub const fn network(&self) -> u32 {
        self.network
    }

    /// Returns the router network field (`"Directly"` or a hex network number).
    #[must_use]
    pub const fn router_net(&self) -> &'a str {
        self.router_net
    }

    /// Returns the router node field (`"Connected"` or a hex node address).
    #[must_use]
    pub const fn router_node(&self) -> &'a str {
        self.router_node
    }

    /// Returns `true` if the route is directly connected (`Directly` / `Connected`).
    #[must_use]
    pub fn is_directly_connected(&self) -> bool {
        self.router_net == "Directly" && self.router_node == "Connected"
    }
}

/// Validated zero-allocation view over `/proc/net/ipx/route`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpxRouteTable<'a> {
    body: &'a str,
    count: usize,
}

impl<'a> IpxRouteTable<'a> {
    /// Parses and validates a `/proc/net/ipx/route` snapshot without allocating.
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

    /// Returns the number of route entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no route entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns a zero-allocation iterator over all route entries.
    #[must_use]
    pub fn iter(&self) -> IpxRouteIter<'a> {
        IpxRouteIter {
            remaining: self.body,
        }
    }

    /// Finds the first route entry matching `network`.
    #[must_use]
    pub fn find_by_network(&self, network: u32) -> Option<IpxRouteEntry<'a>> {
        self.iter().find(|entry| entry.network == network)
    }
}

/// Zero-allocation iterator over validated [`IpxRouteEntry`] records.
#[derive(Clone, Debug)]
pub struct IpxRouteIter<'a> {
    remaining: &'a str,
}

impl<'a> Iterator for IpxRouteIter<'a> {
    type Item = IpxRouteEntry<'a>;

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
    let mut parts = line.split_whitespace();
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("Network"), Some("Router_Net"), Some("Router_Node"), None)
    )
}

fn parse_hex_u32(tok: &str, line: usize, field: &'static str) -> Result<u32, ParseError> {
    if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseError::InvalidHex { line, field });
    }
    u32::from_str_radix(tok, 16).map_err(|_| ParseError::InvalidHex { line, field })
}

fn parse_row<'a>(line: &'a str, line_num: usize) -> Result<IpxRouteEntry<'a>, ParseError> {
    let mut parts = line.split_whitespace();
    let net_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let router_net = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let router_node = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;

    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line: line_num });
    }

    let network = parse_hex_u32(net_tok, line_num, "Network")?;

    Ok(IpxRouteEntry {
        network,
        router_net,
        router_node,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_direct_and_routed_entries() {
        let input = "\
Network    Router_Net   Router_Node
00000001   Directly     Connected
0000000A   00000001     001122334455
";
        let table = match IpxRouteTable::parse(input) {
            Ok(t) => t,
            Err(e) => {
                assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
                return;
            }
        };
        assert_eq!(table.count(), 2);
        assert!(!table.is_empty());

        let direct = table.find_by_network(0x01);
        assert!(direct.is_some());
        if let Some(r) = direct {
            assert!(r.is_directly_connected());
            assert_eq!(r.router_net(), "Directly");
            assert_eq!(r.router_node(), "Connected");
        }

        let routed = table.find_by_network(0x0A);
        assert!(routed.is_some());
        if let Some(r) = routed {
            assert!(!r.is_directly_connected());
            assert_eq!(r.router_net(), "00000001");
            assert_eq!(r.router_node(), "001122334455");
        }
    }

    #[test]
    fn rejects_malformed_inputs() {
        assert_eq!(IpxRouteTable::parse(""), Err(ParseError::MissingHeader));
        assert_eq!(
            IpxRouteTable::parse("Network Router_Net\n"),
            Err(ParseError::MalformedHeader { line: 1 })
        );
        assert_eq!(
            IpxRouteTable::parse("Network Router_Net Router_Node\n00000001 Directly\n"),
            Err(ParseError::ColumnCountMismatch { line: 2 })
        );
        assert_eq!(
            IpxRouteTable::parse("Network Router_Net Router_Node\nZZZZZZZZ Directly Connected\n"),
            Err(ParseError::InvalidHex {
                line: 2,
                field: "Network"
            })
        );
    }
}