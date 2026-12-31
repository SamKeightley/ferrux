//! Zero-allocation parser and lookup utilities for Linux `/proc/net/rose_routes`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/rose_routes` content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Input contained no header line.
    MissingHeader,
    /// Header line did not match `lci  address     callsign   neigh  <-> lci  address     callsign   neigh`.
    MalformedHeader {
        /// 1-based line number of the malformed header.
        line: usize,
    },
    /// Data row did not have 4 columns (single-ended) or 9 columns (paired with `<->`).
    ColumnCountMismatch {
        /// 1-based line number of the offending row.
        line: usize,
    },
    /// Paired route separator was not `<->`.
    MalformedSeparator {
        /// 1-based line number of the offending row.
        line: usize,
    },
    /// A numeric field could not be parsed as an unsigned integer.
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
            Self::MissingHeader => f.write_str("missing /proc/net/rose_routes header line"),
            Self::MalformedHeader { line } => {
                write!(f, "malformed header line at line {line}")
            }
            Self::ColumnCountMismatch { line } => {
                write!(f, "expected 4 or 9 columns at line {line}")
            }
            Self::MalformedSeparator { line } => {
                write!(f, "expected '<->' separator at line {line}")
            }
            Self::InvalidInteger { line, field } => {
                write!(f, "invalid integer in {field} at line {line}")
            }
        }
    }
}

/// One endpoint half of a ROSE transit route entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoseRouteEndpoint<'a> {
    lci: u32,
    address: &'a str,
    callsign: &'a str,
    neigh: u32,
}

impl<'a> RoseRouteEndpoint<'a> {
    /// Returns the logical channel identifier (`lci`).
    #[must_use]
    pub const fn lci(&self) -> u32 {
        self.lci
    }

    /// Returns the ROSE address string.
    #[must_use]
    pub const fn address(&self) -> &'a str {
        self.address
    }

    /// Returns the callsign string.
    #[must_use]
    pub const fn callsign(&self) -> &'a str {
        self.callsign
    }

    /// Returns the neighbour index.
    #[must_use]
    pub const fn neigh(&self) -> u32 {
        self.neigh
    }
}

/// A single parsed route row from `/proc/net/rose_routes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoseRouteEntry<'a> {
    first: RoseRouteEndpoint<'a>,
    second: Option<RoseRouteEndpoint<'a>>,
}

impl<'a> RoseRouteEntry<'a> {
    /// Returns the first endpoint (`lci1`, `addr1`, `call1`, `neigh1`).
    #[must_use]
    pub const fn first(&self) -> RoseRouteEndpoint<'a> {
        self.first
    }

    /// Returns the optional second endpoint for paired `<->` routes.
    #[must_use]
    pub const fn second(&self) -> Option<RoseRouteEndpoint<'a>> {
        self.second
    }

    /// Returns `lci1`.
    #[must_use]
    pub const fn lci1(&self) -> u32 {
        self.first.lci
    }

    /// Returns `addr1`.
    #[must_use]
    pub const fn addr1(&self) -> &'a str {
        self.first.address
    }

    /// Returns `call1`.
    #[must_use]
    pub const fn call1(&self) -> &'a str {
        self.first.callsign
    }

    /// Returns `neigh1`.
    #[must_use]
    pub const fn neigh1(&self) -> u32 {
        self.first.neigh
    }

    /// Returns `true` if this row has a paired second endpoint.
    #[must_use]
    pub const fn is_paired(&self) -> bool {
        self.second.is_some()
    }

    fn matches_callsign(&self, callsign: &str) -> bool {
        self.first.callsign == callsign
            || matches!(self.second, Some(ep) if ep.callsign == callsign)
    }

    fn matches_addr(&self, addr: &str) -> bool {
        self.first.address == addr || matches!(self.second, Some(ep) if ep.address == addr)
    }

    fn matches_lci(&self, lci: u32) -> bool {
        self.first.lci == lci || matches!(self.second, Some(ep) if ep.lci == lci)
    }

    fn matches_neigh(&self, neigh: u32) -> bool {
        self.first.neigh == neigh || matches!(self.second, Some(ep) if ep.neigh == neigh)
    }
}

/// Validated zero-allocation view over `/proc/net/rose_routes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoseRoutesTable<'a> {
    body: &'a str,
    count: usize,
}

impl<'a> RoseRoutesTable<'a> {
    /// Parses and validates a `/proc/net/rose_routes` snapshot without allocating.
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

    /// Returns the number of route rows in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no route rows.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns a zero-allocation iterator over all route rows.
    #[must_use]
    pub fn iter(&self) -> RoseRoutesIter<'a> {
        RoseRoutesIter {
            remaining: self.body,
        }
    }

    /// Finds the first route matching `callsign` on either endpoint.
    #[must_use]
    pub fn find_by_callsign(&self, callsign: &str) -> Option<RoseRouteEntry<'a>> {
        self.iter().find(|entry| entry.matches_callsign(callsign))
    }

    /// Finds the first route matching `addr` on either endpoint.
    #[must_use]
    pub fn find_by_addr(&self, addr: &str) -> Option<RoseRouteEntry<'a>> {
        self.iter().find(|entry| entry.matches_addr(addr))
    }

    /// Finds the first route matching `lci` on either endpoint.
    #[must_use]
    pub fn find_by_lci(&self, lci: u32) -> Option<RoseRouteEntry<'a>> {
        self.iter().find(|entry| entry.matches_lci(lci))
    }

    /// Finds the first route matching `neigh` on either endpoint.
    #[must_use]
    pub fn find_by_neigh(&self, neigh: u32) -> Option<RoseRouteEntry<'a>> {
        self.iter().find(|entry| entry.matches_neigh(neigh))
    }
}

/// Zero-allocation iterator over validated [`RoseRouteEntry`] records.
#[derive(Clone, Debug)]
pub struct RoseRoutesIter<'a> {
    remaining: &'a str,
}

impl<'a> Iterator for RoseRoutesIter<'a> {
    type Item = RoseRouteEntry<'a>;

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
        "lci",
        "address",
        "callsign",
        "neigh",
        "<->",
        "lci",
        "address",
        "callsign",
        "neigh",
    ];
    let mut parts = line.split_whitespace();
    for expected in EXPECTED {
        if parts.next() != Some(expected) {
            return false;
        }
    }
    parts.next().is_none()
}

fn parse_u32(tok: &str, line: usize, field: &'static str) -> Result<u32, ParseError> {
    tok.parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { line, field })
}

fn parse_row<'a>(line: &'a str, line_num: usize) -> Result<RoseRouteEntry<'a>, ParseError> {
    let mut parts = line.split_whitespace();
    let lci1_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let addr1 = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let call1 = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let neigh1_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;

    let first = RoseRouteEndpoint {
        lci: parse_u32(lci1_tok, line_num, "lci1")?,
        address: addr1,
        callsign: call1,
        neigh: parse_u32(neigh1_tok, line_num, "neigh1")?,
    };

    let Some(sep) = parts.next() else {
        return Ok(RoseRouteEntry {
            first,
            second: None,
        });
    };
    if sep != "<->" {
        return Err(ParseError::MalformedSeparator { line: line_num });
    }

    let lci2_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let addr2 = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let call2 = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let neigh2_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;

    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line: line_num });
    }

    let second = RoseRouteEndpoint {
        lci: parse_u32(lci2_tok, line_num, "lci2")?,
        address: addr2,
        callsign: call2,
        neigh: parse_u32(neigh2_tok, line_num, "neigh2")?,
    };

    Ok(RoseRouteEntry {
        first,
        second: Some(second),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_paired_routes() {
        let input = "\
lci  address     callsign   neigh  <-> lci  address     callsign   neigh
0001 5050123456  VK4SRC-1   00001  <-> 0002 5050654321  VK4DST-1   00002
0003 5050999999  VK4ONE-1   00003
";
        let table = match RoseRoutesTable::parse(input) {
            Ok(t) => t,
            Err(e) => {
                assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
                return;
            }
        };
        assert_eq!(table.count(), 2);
        assert!(!table.is_empty());

        let paired = table.find_by_callsign("VK4DST-1");
        assert!(paired.is_some());
        if let Some(r) = paired {
            assert!(r.is_paired());
            assert_eq!(r.lci1(), 1);
            assert_eq!(r.addr1(), "5050123456");
            assert_eq!(r.call1(), "VK4SRC-1");
            assert_eq!(r.neigh1(), 1);
            assert_eq!(r.second().map(|s| s.lci()), Some(2));
        }

        let single = table.find_by_neigh(3);
        assert!(single.is_some());
        if let Some(r) = single {
            assert!(!r.is_paired());
            assert_eq!(r.second(), None);
        }
    }

    #[test]
    fn rejects_bad_header_separator_and_ints() {
        assert_eq!(RoseRoutesTable::parse(""), Err(ParseError::MissingHeader));
        assert_eq!(
            RoseRoutesTable::parse("lci address callsign neigh\n"),
            Err(ParseError::MalformedHeader { line: 1 })
        );
        let bad_sep = "\
lci  address     callsign   neigh  <-> lci  address     callsign   neigh
0001 5050123456  VK4SRC-1   00001  ->  0002 5050654321  VK4DST-1   00002
";
        assert_eq!(
            RoseRoutesTable::parse(bad_sep),
            Err(ParseError::MalformedSeparator { line: 2 })
        );
        let bad_int = "\
lci  address     callsign   neigh  <-> lci  address     callsign   neigh
nope 5050123456  VK4SRC-1   00001
";
        assert_eq!(
            RoseRoutesTable::parse(bad_int),
            Err(ParseError::InvalidInteger {
                line: 2,
                field: "lci1"
            })
        );
    }
}
