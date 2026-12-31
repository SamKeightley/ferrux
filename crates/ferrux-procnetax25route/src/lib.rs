//! Zero-allocation parser and lookup utilities for Linux `/proc/net/ax25_route`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::SplitWhitespace;

/// Errors returned while parsing `/proc/net/ax25_route` content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Input contained no header line.
    MissingHeader,
    /// Header line did not match `callsign  dev  mode digipeaters`.
    MalformedHeader {
        /// 1-based line number where the malformed header appeared.
        line: usize,
    },
    /// Data row had fewer than the required 3 columns (`callsign`, `dev`, `mode`).
    ColumnCountMismatch {
        /// 1-based line number of the offending row.
        line: usize,
    },
    /// Callsign or device field was empty or invalid.
    EmptyField {
        /// 1-based line number of the offending row.
        line: usize,
        /// Field name (`"callsign"`, `"dev"`, or `"mode"`).
        field: &'static str,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MissingHeader => f.write_str("missing /proc/net/ax25_route header line"),
            Self::MalformedHeader { line } => {
                write!(f, "malformed header line at line {line}")
            }
            Self::ColumnCountMismatch { line } => {
                write!(f, "expected at least 3 columns at line {line}")
            }
            Self::EmptyField { line, field } => {
                write!(f, "empty {field} field at line {line}")
            }
        }
    }
}

/// A single parsed AX.25 routing table entry from `/proc/net/ax25_route`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ax25RouteEntry<'a> {
    callsign: &'a str,
    dev: &'a str,
    mode: &'a str,
    digipeaters: &'a str,
}

impl<'a> Ax25RouteEntry<'a> {
    /// Returns the destination callsign (e.g. `VK4ABC-1` or `DEFAULT`).
    #[must_use]
    pub const fn callsign(&self) -> &'a str {
        self.callsign
    }

    /// Returns the AX.25 network interface name (e.g. `ax0`).
    #[must_use]
    pub const fn dev(&self) -> &'a str {
        self.dev
    }

    /// Returns the route mode token (e.g. `VC`, `DG`, or `-`).
    #[must_use]
    pub const fn mode(&self) -> &'a str {
        self.mode
    }

    /// Returns the raw trailing digipeater slice (empty if none are present).
    #[must_use]
    pub const fn digipeaters_raw(&self) -> &'a str {
        self.digipeaters
    }

    /// Returns a zero-allocation iterator over the optional trailing digipeater tokens.
    #[must_use]
    pub fn digipeaters(&self) -> SplitWhitespace<'a> {
        self.digipeaters.split_whitespace()
    }
}

/// Validated zero-allocation view over `/proc/net/ax25_route`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ax25RouteTable<'a> {
    body: &'a str,
    count: usize,
}

impl<'a> Ax25RouteTable<'a> {
    /// Parses and validates a `/proc/net/ax25_route` snapshot without allocating.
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
    pub fn iter(&self) -> Ax25RouteIter<'a> {
        Ax25RouteIter {
            remaining: self.body,
        }
    }

    /// Finds the first route entry matching `callsign`.
    #[must_use]
    pub fn find_by_callsign(&self, callsign: &str) -> Option<Ax25RouteEntry<'a>> {
        self.iter().find(|entry| entry.callsign == callsign)
    }

    /// Finds the first route entry matching network device `dev`.
    #[must_use]
    pub fn find_by_dev(&self, dev: &str) -> Option<Ax25RouteEntry<'a>> {
        self.iter().find(|entry| entry.dev == dev)
    }

    /// Iterates over all route entries bound to network device `dev`.
    pub fn iter_by_dev(&self, dev: &'a str) -> impl Iterator<Item = Ax25RouteEntry<'a>> {
        self.iter().filter(move |entry| entry.dev == dev)
    }
}

/// Zero-allocation iterator over validated [`Ax25RouteEntry`] records.
#[derive(Clone, Debug)]
pub struct Ax25RouteIter<'a> {
    remaining: &'a str,
}

impl<'a> Iterator for Ax25RouteIter<'a> {
    type Item = Ax25RouteEntry<'a>;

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
        (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next()
        ),
        (
            Some("callsign"),
            Some("dev"),
            Some("mode"),
            Some("digipeaters"),
            None
        )
    )
}

fn next_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(idx) => {
            let tok = trimmed.get(..idx)?;
            let rest = trimmed.get(idx..)?;
            Some((tok, rest))
        }
        None => Some((trimmed, "")),
    }
}

fn parse_row<'a>(line: &'a str, line_num: usize) -> Result<Ax25RouteEntry<'a>, ParseError> {
    let (callsign, rest) = next_token(line).ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let (dev, rest) = next_token(rest).ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let (mode, rest) = next_token(rest).ok_or(ParseError::ColumnCountMismatch { line: line_num })?;

    if callsign.is_empty() {
        return Err(ParseError::EmptyField {
            line: line_num,
            field: "callsign",
        });
    }
    if dev.is_empty() {
        return Err(ParseError::EmptyField {
            line: line_num,
            field: "dev",
        });
    }
    if mode.is_empty() {
        return Err(ParseError::EmptyField {
            line: line_num,
            field: "mode",
        });
    }

    Ok(Ax25RouteEntry {
        callsign,
        dev,
        mode,
        digipeaters: rest.trim(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
callsign  dev  mode digipeaters
VK4ABC-1  ax0  VC   VK4RPT-1 VK4DIG-2
DEFAULT   ax1  -
";

    #[test]
    fn parses_header_and_rows() {
        let table = Ax25RouteTable::parse(SAMPLE);
        assert!(table.is_ok());
        if let Ok(t) = table {
            assert_eq!(t.count(), 2);
            assert!(!t.is_empty());

            let first = t.find_by_callsign("VK4ABC-1");
            assert!(first.is_some());
            if let Some(e) = first {
                assert_eq!(e.dev(), "ax0");
                assert_eq!(e.mode(), "VC");
                assert_eq!(e.digipeaters_raw(), "VK4RPT-1 VK4DIG-2");
                let mut digis = e.digipeaters();
                assert_eq!(digis.next(), Some("VK4RPT-1"));
                assert_eq!(digis.next(), Some("VK4DIG-2"));
                assert_eq!(digis.next(), None);
            }

            let def = t.find_by_dev("ax1");
            assert!(def.is_some());
            if let Some(e) = def {
                assert_eq!(e.callsign(), "DEFAULT");
                assert_eq!(e.mode(), "-");
                assert_eq!(e.digipeaters_raw(), "");
                assert_eq!(e.digipeaters().next(), None);
            }
        }
    }

    #[test]
    fn rejects_malformed_inputs() {
        assert_eq!(
            Ax25RouteTable::parse(""),
            Err(ParseError::MissingHeader)
        );
        assert_eq!(
            Ax25RouteTable::parse("   \r\n\n"),
            Err(ParseError::MissingHeader)
        );
        assert_eq!(
            Ax25RouteTable::parse("callsign dev mode\n"),
            Err(ParseError::MalformedHeader { line: 1 })
        );
        assert_eq!(
            Ax25RouteTable::parse("callsign  dev  mode digipeaters\nVK4ABC-1 ax0\n"),
            Err(ParseError::ColumnCountMismatch { line: 2 })
        );
    }
}
