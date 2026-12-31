//! Zero-allocation parser and lookup utilities for Linux `/proc/net/decnet_route`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/decnet_route` content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Input contained no header line.
    MissingHeader,
    /// Header line did not match `Host Mask Flags Dev Cost Hop`.
    MalformedHeader {
        /// 1-based line number of the malformed header.
        line: usize,
    },
    /// Data row did not contain exactly 6 whitespace-separated columns.
    ColumnCountMismatch {
        /// 1-based line number of the offending row.
        line: usize,
    },
    /// A decimal integer field (`Cost` or `Hop`) was invalid.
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
            Self::MissingHeader => f.write_str("missing /proc/net/decnet_route header line"),
            Self::MalformedHeader { line } => {
                write!(f, "malformed header line at line {line}")
            }
            Self::ColumnCountMismatch { line } => {
                write!(f, "expected 6 columns at line {line}")
            }
            Self::InvalidInteger { line, field } => {
                write!(f, "invalid integer in {field} at line {line}")
            }
        }
    }
}

/// A single parsed DECnet route entry from `/proc/net/decnet_route`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecnetRouteEntry<'a> {
    host: &'a str,
    mask: &'a str,
    flags: &'a str,
    dev: &'a str,
    cost: u32,
    hop: u32,
}

impl<'a> DecnetRouteEntry<'a> {
    /// Returns the destination host/prefix (`Host`).
    #[must_use]
    pub const fn host(&self) -> &'a str {
        self.host
    }

    /// Returns the route mask (`Mask`).
    #[must_use]
    pub const fn mask(&self) -> &'a str {
        self.mask
    }

    /// Returns the route flags string (`Flags`).
    #[must_use]
    pub const fn flags(&self) -> &'a str {
        self.flags
    }

    /// Returns the outgoing device name (`Dev`).
    #[must_use]
    pub const fn dev(&self) -> &'a str {
        self.dev
    }

    /// Returns the route cost (`Cost`).
    #[must_use]
    pub const fn cost(&self) -> u32 {
        self.cost
    }

    /// Returns the route hop count (`Hop`).
    #[must_use]
    pub const fn hop(&self) -> u32 {
        self.hop
    }
}

/// Validated zero-allocation view over `/proc/net/decnet_route`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecnetRouteTable<'a> {
    body: &'a str,
    count: usize,
}

impl<'a> DecnetRouteTable<'a> {
    /// Parses and validates a `/proc/net/decnet_route` snapshot without allocating.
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
    pub fn iter(&self) -> DecnetRouteIter<'a> {
        DecnetRouteIter {
            remaining: self.body,
        }
    }

    /// Finds the first route entry matching `host`.
    #[must_use]
    pub fn find_by_host(&self, host: &str) -> Option<DecnetRouteEntry<'a>> {
        self.iter().find(|e| e.host == host)
    }

    /// Finds the first route entry using device `dev`.
    #[must_use]
    pub fn find_by_dev(&self, dev: &str) -> Option<DecnetRouteEntry<'a>> {
        self.iter().find(|e| e.dev == dev)
    }
}

/// Zero-allocation iterator over validated [`DecnetRouteEntry`] records.
#[derive(Clone, Debug)]
pub struct DecnetRouteIter<'a> {
    remaining: &'a str,
}

impl<'a> Iterator for DecnetRouteIter<'a> {
    type Item = DecnetRouteEntry<'a>;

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
    const EXPECTED: [&str; 6] = ["Host", "Mask", "Flags", "Dev", "Cost", "Hop"];
    let mut parts = line.split_whitespace();
    for expected in EXPECTED {
        if parts.next() != Some(expected) {
            return false;
        }
    }
    parts.next().is_none()
}

fn parse_row<'a>(line: &'a str, line_num: usize) -> Result<DecnetRouteEntry<'a>, ParseError> {
    let mut parts = line.split_whitespace();
    let host = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let mask = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let flags = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let dev = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let cost_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let hop_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;

    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line: line_num });
    }

    let cost = cost_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger {
            line: line_num,
            field: "Cost",
        })?;
    let hop = hop_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger {
            line: line_num,
            field: "Hop",
        })?;

    Ok(DecnetRouteEntry {
        host,
        mask,
        flags,
        dev,
        cost,
        hop,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_routes_and_lookups() {
        let input = "\
Host    Mask  Flags  Dev   Cost  Hop
1.0     ff00  U      eth0  4     1
2.1     ffff  UG     eth1  10    2
";
        let table = match DecnetRouteTable::parse(input) {
            Ok(t) => t,
            Err(e) => {
                assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
                return;
            }
        };
        assert_eq!(table.count(), 2);
        assert!(!table.is_empty());

        let e = table.find_by_host("2.1");
        assert!(e.is_some());
        if let Some(entry) = e {
            assert_eq!(entry.mask(), "ffff");
            assert_eq!(entry.flags(), "UG");
            assert_eq!(entry.dev(), "eth1");
            assert_eq!(entry.cost(), 10);
            assert_eq!(entry.hop(), 2);
        }
    }

    #[test]
    fn rejects_bad_header_and_ints() {
        assert_eq!(DecnetRouteTable::parse(""), Err(ParseError::MissingHeader));
        assert_eq!(
            DecnetRouteTable::parse("Host Mask Flags\n"),
            Err(ParseError::MalformedHeader { line: 1 })
        );
        let bad_cost = "\
Host    Mask  Flags  Dev   Cost  Hop
1.0     ff00  U      eth0  bad   1
";
        assert_eq!(
            DecnetRouteTable::parse(bad_cost),
            Err(ParseError::InvalidInteger {
                line: 2,
                field: "Cost"
            })
        );
        let bad_hop = "\
Host    Mask  Flags  Dev   Cost  Hop
1.0     ff00  U      eth0  4     nope
";
        assert_eq!(
            DecnetRouteTable::parse(bad_hop),
            Err(ParseError::InvalidInteger {
                line: 2,
                field: "Hop"
            })
        );
    }
}