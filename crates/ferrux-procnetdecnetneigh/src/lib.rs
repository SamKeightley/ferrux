//! Zero-allocation parser and lookup utilities for Linux `/proc/net/decnet_neigh`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/decnet_neigh` content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Input contained no header line.
    MissingHeader,
    /// Header line did not match `Addr Flags State Use Blksize Dev`.
    MalformedHeader {
        /// 1-based line number of the malformed header.
        line: usize,
    },
    /// Data row did not contain exactly 6 whitespace-separated columns.
    ColumnCountMismatch {
        /// 1-based line number of the offending row.
        line: usize,
    },
    /// A decimal integer field (`Use` or `Blksize`) was invalid.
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
            Self::MissingHeader => f.write_str("missing /proc/net/decnet_neigh header line"),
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

/// A single parsed DECnet neighbour entry from `/proc/net/decnet_neigh`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecnetNeighEntry<'a> {
    addr: &'a str,
    flags: &'a str,
    state: &'a str,
    use_count: u32,
    blksize: u32,
    dev: &'a str,
}

impl<'a> DecnetNeighEntry<'a> {
    /// Returns the neighbour DECnet address.
    #[must_use]
    pub const fn addr(&self) -> &'a str {
        self.addr
    }

    /// Returns the neighbour flags string.
    #[must_use]
    pub const fn flags(&self) -> &'a str {
        self.flags
    }

    /// Returns the neighbour state label.
    #[must_use]
    pub const fn state(&self) -> &'a str {
        self.state
    }

    /// Returns the reference/use count (`Use`).
    #[must_use]
    pub const fn use_count(&self) -> u32 {
        self.use_count
    }

    /// Returns the block size (`Blksize`).
    #[must_use]
    pub const fn blksize(&self) -> u32 {
        self.blksize
    }

    /// Returns the associated network device name (`Dev`).
    #[must_use]
    pub const fn dev(&self) -> &'a str {
        self.dev
    }
}

/// Validated zero-allocation view over `/proc/net/decnet_neigh`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecnetNeighTable<'a> {
    body: &'a str,
    count: usize,
}

impl<'a> DecnetNeighTable<'a> {
    /// Parses and validates a `/proc/net/decnet_neigh` snapshot without allocating.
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

    /// Returns the number of neighbour entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no neighbour entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns a zero-allocation iterator over all neighbour entries.
    #[must_use]
    pub fn iter(&self) -> DecnetNeighIter<'a> {
        DecnetNeighIter {
            remaining: self.body,
        }
    }

    /// Finds the first neighbour entry matching `addr`.
    #[must_use]
    pub fn find_by_addr(&self, addr: &str) -> Option<DecnetNeighEntry<'a>> {
        self.iter().find(|e| e.addr == addr)
    }

    /// Finds the first neighbour entry on device `dev`.
    #[must_use]
    pub fn find_by_dev(&self, dev: &str) -> Option<DecnetNeighEntry<'a>> {
        self.iter().find(|e| e.dev == dev)
    }

    /// Finds the first neighbour entry in `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<DecnetNeighEntry<'a>> {
        self.iter().find(|e| e.state == state)
    }
}

/// Zero-allocation iterator over validated [`DecnetNeighEntry`] records.
#[derive(Clone, Debug)]
pub struct DecnetNeighIter<'a> {
    remaining: &'a str,
}

impl<'a> Iterator for DecnetNeighIter<'a> {
    type Item = DecnetNeighEntry<'a>;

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
    const EXPECTED: [&str; 6] = ["Addr", "Flags", "State", "Use", "Blksize", "Dev"];
    let mut parts = line.split_whitespace();
    for expected in EXPECTED {
        if parts.next() != Some(expected) {
            return false;
        }
    }
    parts.next().is_none()
}

fn parse_row<'a>(line: &'a str, line_num: usize) -> Result<DecnetNeighEntry<'a>, ParseError> {
    let mut parts = line.split_whitespace();
    let addr = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let flags = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let state = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let use_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let blksize_tok = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;
    let dev = parts
        .next()
        .ok_or(ParseError::ColumnCountMismatch { line: line_num })?;

    if parts.next().is_some() {
        return Err(ParseError::ColumnCountMismatch { line: line_num });
    }

    let use_count = use_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger {
            line: line_num,
            field: "Use",
        })?;
    let blksize = blksize_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger {
            line: line_num,
            field: "Blksize",
        })?;

    Ok(DecnetNeighEntry {
        addr,
        flags,
        state,
        use_count,
        blksize,
        dev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_neighbours_and_lookups() {
        let input = "\
Addr    Flags State Use Blksize Dev
1.1     ---   40    02  1498    eth0
1.2     R--   40    01  1450    eth1
";
        let table = match DecnetNeighTable::parse(input) {
            Ok(t) => t,
            Err(e) => {
                assert_eq!(e, ParseError::MissingHeader, "unexpected parse error");
                return;
            }
        };
        assert_eq!(table.count(), 2);
        assert!(!table.is_empty());

        let e = table.find_by_addr("1.2");
        assert!(e.is_some());
        if let Some(entry) = e {
            assert_eq!(entry.flags(), "R--");
            assert_eq!(entry.state(), "40");
            assert_eq!(entry.use_count(), 1);
            assert_eq!(entry.blksize(), 1450);
            assert_eq!(entry.dev(), "eth1");
        }
    }

    #[test]
    fn rejects_bad_header_and_ints() {
        assert_eq!(DecnetNeighTable::parse(""), Err(ParseError::MissingHeader));
        assert_eq!(
            DecnetNeighTable::parse("Addr Flags State\n"),
            Err(ParseError::MalformedHeader { line: 1 })
        );
        let bad_use = "\
Addr    Flags State Use Blksize Dev
1.1     ---   40    abc 1498    eth0
";
        assert_eq!(
            DecnetNeighTable::parse(bad_use),
            Err(ParseError::InvalidInteger {
                line: 2,
                field: "Use"
            })
        );
        let bad_blk = "\
Addr    Flags State Use Blksize Dev
1.1     ---   40    02  nope    eth0
";
        assert_eq!(
            DecnetNeighTable::parse(bad_blk),
            Err(ParseError::InvalidInteger {
                line: 2,
                field: "Blksize"
            })
        );
    }
}
