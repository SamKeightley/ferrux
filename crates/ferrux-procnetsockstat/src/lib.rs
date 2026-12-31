//! Zero-allocation parser and lookup for Linux `/proc/net/sockstat` and `/proc/net/sockstat6`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/sockstat` or `/proc/net/sockstat6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockStatError {
    /// A line was missing a `:` separator after the protocol name.
    MissingColon,
    /// A row had an empty protocol name or no key-value pairs.
    InvalidRow,
    /// A row had a trailing key without a matching value.
    OddTokenCount,
    /// A counter value was not a valid unsigned 64-bit integer.
    InvalidNumber,
}

impl fmt::Display for SockStatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingColon => f.write_str("missing ':' after protocol name"),
            Self::InvalidRow => f.write_str("invalid /proc/net/sockstat row"),
            Self::OddTokenCount => f.write_str("odd number of key/value tokens in row"),
            Self::InvalidNumber => f.write_str("invalid u64 counter in /proc/net/sockstat row"),
        }
    }
}

/// A single `<key> <value>` entry inside a protocol section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockStatPair<'a> {
    /// Counter name (for example, `"inuse"` or `"used"`).
    pub key: &'a str,
    /// Counter value.
    pub value: u64,
}

/// A parsed protocol line (for example, `TCP: inuse 5 orphan 0 ...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockStatSection<'a> {
    /// Protocol section name without the trailing `:`.
    pub proto: &'a str,
    fields: &'a str,
}

impl<'a> SockStatSection<'a> {
    /// Returns a zero-allocation iterator over the key-value pairs in this section.
    pub fn pairs(&self) -> PairIter<'a> {
        PairIter { rest: self.fields }
    }

    /// Looks up the value for `key` inside this section.
    pub fn get(&self, key: &str) -> Result<Option<u64>, SockStatError> {
        for item in self.pairs() {
            let pair = item?;
            if pair.key == key {
                return Ok(Some(pair.value));
            }
        }
        Ok(None)
    }
}

/// A lazy `/proc/net/sockstat` (or `sockstat6`) parser borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockStat<'a> {
    input: &'a str,
}

impl<'a> SockStat<'a> {
    /// Creates a lazy parser over `/proc/net/sockstat` or `/proc/net/sockstat6` text.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a zero-allocation iterator over all non-empty protocol sections.
    pub fn sections(&self) -> SectionIter<'a> {
        SectionIter { rest: self.input }
    }

    /// Finds the protocol section matching `proto`.
    pub fn section(&self, proto: &str) -> Result<Option<SockStatSection<'a>>, SockStatError> {
        for item in self.sections() {
            let section = item?;
            if section.proto == proto {
                return Ok(Some(section));
            }
        }
        Ok(None)
    }

    /// Looks up the value for `(proto, key)`.
    pub fn get(&self, proto: &str, key: &str) -> Result<Option<u64>, SockStatError> {
        let Some(section) = self.section(proto)? else {
            return Ok(None);
        };
        section.get(key)
    }
}

/// Lazy iterator over [`SockStatSection`] rows.
#[derive(Debug, Clone)]
pub struct SectionIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for SectionIter<'a> {
    type Item = Result<SockStatSection<'a>, SockStatError>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_nonempty_line(&mut self.rest)?;
        Some(parse_section(line))
    }
}

/// Lazy iterator over [`SockStatPair`] items in a [`SockStatSection`].
#[derive(Debug, Clone)]
pub struct PairIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for PairIter<'a> {
    type Item = Result<SockStatPair<'a>, SockStatError>;

    fn next(&mut self) -> Option<Self::Item> {
        let key = take_token(&mut self.rest)?;
        let Some(val_raw) = take_token(&mut self.rest) else {
            return Some(Err(SockStatError::OddTokenCount));
        };
        let value = match val_raw.parse::<u64>() {
            Ok(v) => v,
            Err(_) => return Some(Err(SockStatError::InvalidNumber)),
        };
        Some(Ok(SockStatPair { key, value }))
    }
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn next_nonempty_line<'a>(rest: &mut &'a str) -> Option<&'a str> {
    loop {
        if rest.is_empty() {
            return None;
        }
        let (raw_line, next_rest) = match rest.split_once('\n') {
            Some((l, r)) => (l, r),
            None => (*rest, ""),
        };
        *rest = next_rest;
        let line = strip_cr(raw_line).trim();
        if !line.is_empty() {
            return Some(line);
        }
    }
}

fn take_token<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let trimmed = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        *rest = "";
        return None;
    }
    match trimmed.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => {
            let (tok, tail) = trimmed.split_at_checked(idx)?;
            *rest = tail;
            Some(tok)
        }
        None => {
            *rest = "";
            Some(trimmed)
        }
    }
}

fn parse_section(line: &str) -> Result<SockStatSection<'_>, SockStatError> {
    let (proto_raw, fields_raw) = line.split_once(':').ok_or(SockStatError::MissingColon)?;
    let proto = proto_raw.trim();
    let fields = fields_raw.trim();
    if proto.is_empty() || fields.is_empty() {
        return Err(SockStatError::InvalidRow);
    }

    // Validate all key-value pairs up front so malformed sections fail immediately.
    let mut check = PairIter { rest: fields };
    for item in &mut check {
        item?;
    }

    Ok(SockStatSection { proto, fields })
}
