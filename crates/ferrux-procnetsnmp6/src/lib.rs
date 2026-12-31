//! Zero-allocation parser and lookup for Linux `/proc/net/snmp6`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/snmp6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Snmp6Error {
    /// A row did not contain exactly two whitespace-separated tokens.
    InvalidRow,
    /// A counter value was not a valid base-10 `u64`.
    InvalidValue,
}

impl fmt::Display for Snmp6Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRow => f.write_str("invalid /proc/net/snmp6 row"),
            Self::InvalidValue => f.write_str("invalid /proc/net/snmp6 counter value"),
        }
    }
}

/// A parsed `<CounterName> <u64>` entry borrowing the key slice from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snmp6Entry<'a> {
    /// Counter name (for example, `"Ip6InReceives"` or `"Udp6InDatagrams"`).
    pub key: &'a str,
    /// Parsed unsigned counter value.
    pub value: u64,
}

/// A parsed `/proc/net/snmp6` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcNetSnmp6<'a> {
    input: &'a str,
}

impl<'a> ProcNetSnmp6<'a> {
    /// Creates a lazy parser over `/proc/net/snmp6` text.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a zero-allocation iterator over all non-empty rows.
    pub fn iter(&self) -> Snmp6Iter<'a> {
        Snmp6Iter { rest: self.input }
    }

    /// Looks up the value for the first row matching `key` exactly.
    pub fn get(&self, key: &str) -> Result<Option<u64>, Snmp6Error> {
        for item in self.iter() {
            let entry = item?;
            if entry.key == key {
                return Ok(Some(entry.value));
            }
        }
        Ok(None)
    }

    /// Returns a zero-allocation iterator yielding entries whose key starts with `prefix`.
    pub fn by_prefix<'p>(&self, prefix: &'p str) -> PrefixIter<'a, 'p> {
        PrefixIter {
            iter: self.iter(),
            prefix,
        }
    }
}

/// Lazy iterator over [`Snmp6Entry`] rows in a [`ProcNetSnmp6`] document.
#[derive(Debug, Clone)]
pub struct Snmp6Iter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Snmp6Iter<'a> {
    type Item = Result<Snmp6Entry<'a>, Snmp6Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_nonempty_line(&mut self.rest)?;
        let mut parts = line.split_ascii_whitespace();
        let key = match parts.next() {
            Some(k) => k,
            None => return Some(Err(Snmp6Error::InvalidRow)),
        };
        let val_raw = match parts.next() {
            Some(v) => v,
            None => return Some(Err(Snmp6Error::InvalidRow)),
        };
        if parts.next().is_some() {
            return Some(Err(Snmp6Error::InvalidRow));
        }
        let value = match val_raw.parse::<u64>() {
            Ok(v) => v,
            Err(_) => return Some(Err(Snmp6Error::InvalidValue)),
        };
        Some(Ok(Snmp6Entry { key, value }))
    }
}

/// Filtered iterator yielding only entries whose key starts with a given prefix.
#[derive(Debug, Clone)]
pub struct PrefixIter<'a, 'p> {
    iter: Snmp6Iter<'a>,
    prefix: &'p str,
}

impl<'a> Iterator for PrefixIter<'a, '_> {
    type Item = Result<Snmp6Entry<'a>, Snmp6Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) if entry.key.starts_with(self.prefix) => return Some(Ok(entry)),
                Ok(_) => {}
                Err(err) => return Some(Err(err)),
            }
        }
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
