//! Zero-allocation parser and lookup utilities for Linux `/proc/net/x25/route`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/x25/route` content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Input contained no header line.
    MissingHeader,
    /// Header line did not match `Address          Digits  Device`.
    MalformedHeader {
        /// 1-based line number of the malformed header.
        line: usize,
    },
    /// Data row did not contain exactly 3 whitespace-separated columns.
    ColumnCountMismatch {
        /// 1-based line number of the offending row.
        line: usize,
    },
    /// Address or device field was empty.
    EmptyField {
        /// 1-based line number of the offending row.
        line: usize,
        /// Field name (`"Address"` or `"Device"`).
        field: &'static str,
    },
    /// The `Digits` column could not be parsed as a `u8`.
    InvalidDigits {
        /// 1-based line number of the offending row.
        line: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MissingHeader => f.write_str("missing /proc/net/x25/route header line"),
            Self::MalformedHeader { line } => {
                write!(f, "malformed header line at line {line}")
            }
            Self::ColumnCountMismatch { line } => {
                write!(f, "expected 3 columns at line {line}")
            }
            Self::EmptyField { line, field } => {
                write!(f, "empty {field} field at line {line}")
            }
            Self::InvalidDigits { line } => {
                write!(f, "invalid digits value at line {line}")
            }
        }
    }
}

/// A single parsed X.25 route entry from `/proc/net/x25/route`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X25RouteEntry<'a> {
    address: &'a str,
    digits: u8,
    device: &'a str,
}

impl<'a> X25RouteEntry<'a> {
    /// Returns the route prefix address string.
    #[must_use]
    pub const fn address(&self) -> &'a str {
        self.address
    }

    /// Returns the number of significant prefix digits.
    #[must_use]
    pub const fn digits(&self) -> u8 {
        self.digits
    }

    /// Returns the outgoing device name.
    #[must_use]
    pub const fn device(&self) -> &'a str {
        self.device
    }

    /// Returns `true` if `target` matches this route's first `digits` prefix bytes.
    #[must_use]
    pub fn matches_prefix(&self, target: &str) -> bool {
        let len = usize::from(self.digits);
        if len == 0 {
            return true;
        }
        match (self.address.as_bytes().get(..len), target.as_bytes().get(..len)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

/// Validated zero-allocation view over `/proc/net/x25/route`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X25RouteTable<'a> {
    body: &'a str,
    count: usize,
}

impl<'a> X25RouteTable<'a> {
    /// Parses and validates a `/proc/net/x25/route` snapshot without allocating.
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
    pub fn iter(&self) -> X25RouteIter<'a> {
        X25RouteIter {
            remaining: self.body,
        }
    }

    /// Finds the first route entry matching `device`.
    #[must_use]
    pub fn find_by_device(&self, device: &str) -> Option<X25RouteEntry<'a>> {
        self.iter().find(|entry| entry.device == device)
    }

    /// Finds the first route entry with an exact `address` match.
    #[must_use]
    pub fn find_by_address(&self, address: &str) -> Option<X25RouteEntry<'a>> {
        self.iter().find(|entry| entry.address == address)
    }

    /// Returns the matching route with the longest prefix (`digits`).
    #[must_use]
    pub fn longest_prefix_match(&self, target: &str) -> Option<X25RouteEntry<'a>> {
        let mut best: Option<X25RouteEntry<'a>> = None;
        for entry in self.iter() {
            if entry.matches_prefix(target) {
                let take = match best {
                    None => true,
                    Some(prev) => entry.digits > prev.digits,
                };
                if take {
                    best = Some(entry);
                }
            }
        }
        best
    }
}

/// Zero-allocation iterator over validated [`X25RouteEntry`] records.
#[derive(Clone, Debug)]
pub struct X25RouteIter<'a> {
    remaining: &'a str,
}

impl<'a> Iterator for X25RouteIter<'a> {
    type Item = X25RouteEntry<'a>;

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
        (Some("Address"), Some("Digits"), Some("Device"), None)
    )
}

fn parse_row<'a>(line: &'a str, line_num: usize) -> Result<X25RouteEntry<'a>, ParseError> {
    let mut parts = line.split_whitespace();
    let address = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let digits_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let device = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;

    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line: line_num });
    }
    if address.is_empty() {
        return Err(ParseError::EmptyField {
            line: line_num,
            field: "Address",
        });
    }
    if device.is_empty() {
        return Err(ParseError::EmptyField {
            line: line_num,
            field: "Device",
        });
    }
    let digits = digits_tok
        .parse::<u8>()
        .map_err(|_| ParseError::InvalidDigits { line: line_num })?;

    Ok(X25RouteEntry {
        address,
        digits,
        device,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_routes_and_longest_prefix_matches() {
        let input = "\
Address          Digits  Device
0000000000       0       lapb0
5050120000       6       lapb1
5050123400       8       lapb2
";
        let table = match X25RouteTable::parse(input) {
            Ok(t) => t,
            Err(e) => {
                assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
                return;
            }
        };
        assert_eq!(table.count(), 3);
        assert!(!table.is_empty());

        assert_eq!(
            table.longest_prefix_match("5050123499").map(|r| r.device()),
            Some("lapb2")
        );
        assert_eq!(
            table.longest_prefix_match("5050129999").map(|r| r.device()),
            Some("lapb1")
        );
        assert_eq!(
            table.longest_prefix_match("9999999999").map(|r| r.device()),
            Some("lapb0")
        );
        assert_eq!(
            table.find_by_address("5050120000").map(|r| r.digits()),
            Some(6)
        );
        assert_eq!(
            table.find_by_device("lapb2").map(|r| r.digits()),
            Some(8)
        );
    }

    #[test]
    fn rejects_malformed_inputs() {
        assert_eq!(X25RouteTable::parse(""), Err(ParseError::MissingHeader));
        assert_eq!(
            X25RouteTable::parse("Address Digits\n"),
            Err(ParseError::MalformedHeader { line: 1 })
        );
        assert_eq!(
            X25RouteTable::parse("Address Digits Device\n5050 4\n"),
            Err(ParseError::ColumnCountMismatch { line: 2 })
        );
        assert_eq!(
            X25RouteTable::parse("Address Digits Device\n5050 999 lapb0\n"),
            Err(ParseError::InvalidDigits { line: 2 })
        );
    }
}
