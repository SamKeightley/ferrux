//! Zero-allocation parser and lookup for Linux `/proc/crypto`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/crypto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// A line inside a stanza was missing `:` or had an empty key.
    InvalidLine,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLine => f.write_str("invalid /proc/crypto key : value line"),
        }
    }
}

/// A parsed `/proc/crypto` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoTable<'a> {
    input: &'a str,
}

impl<'a> CryptoTable<'a> {
    /// Wraps a `/proc/crypto` text slice for zero-allocation stanza iteration and lookup.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a lazy iterator over blank-line-separated algorithm stanzas.
    pub fn stanzas(&self) -> StanzaIter<'a> {
        StanzaIter { rest: self.input }
    }

    /// Looks up the first stanza whose `name` field matches `name` exactly.
    pub fn find_by_name(&self, name: &str) -> Result<Option<CryptoStanza<'a>>, CryptoError> {
        for item in self.stanzas() {
            let stanza = item?;
            if stanza.get("name")? == Some(name) {
                return Ok(Some(stanza));
            }
        }
        Ok(None)
    }

    /// Looks up the first stanza whose `driver` field matches `driver` exactly.
    pub fn find_by_driver(&self, driver: &str) -> Result<Option<CryptoStanza<'a>>, CryptoError> {
        for item in self.stanzas() {
            let stanza = item?;
            if stanza.get("driver")? == Some(driver) {
                return Ok(Some(stanza));
            }
        }
        Ok(None)
    }
}

/// Lazy iterator over [`CryptoStanza`] blocks in a [`CryptoTable`].
#[derive(Debug, Clone)]
pub struct StanzaIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for StanzaIter<'a> {
    type Item = Result<CryptoStanza<'a>, CryptoError>;

    fn next(&mut self) -> Option<Self::Item> {
        // Skip leading blank lines.
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let (raw_line, next_rest) = split_line(self.rest);
            if strip_cr(raw_line).trim().is_empty() {
                self.rest = next_rest;
                continue;
            }
            break;
        }

        let start = self.rest;
        let mut consumed: usize = 0;
        let mut scan = self.rest;
        while !scan.is_empty() {
            let (raw_line, next_scan) = split_line(scan);
            if strip_cr(raw_line).trim().is_empty() {
                break;
            }
            if let Err(e) = parse_kv(strip_cr(raw_line).trim()) {
                self.rest = next_scan;
                return Some(Err(e));
            }
            let step = scan.len().saturating_sub(next_scan.len());
            consumed = consumed.checked_add(step).unwrap_or(start.len());
            scan = next_scan;
        }
        let body = start.get(..consumed).unwrap_or("");
        self.rest = scan;
        Some(Ok(CryptoStanza { body }))
    }
}

/// A validated blank-line-separated stanza from `/proc/crypto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoStanza<'a> {
    body: &'a str,
}

impl<'a> CryptoStanza<'a> {
    /// Returns a lazy iterator over all `(key, value)` pairs in this stanza.
    pub fn fields(&self) -> FieldIter<'a> {
        FieldIter { rest: self.body }
    }

    /// Looks up the value for an exact field key (for example, `"name"`, `"driver"`, or `"min keysize"`).
    pub fn get(&self, key: &str) -> Result<Option<&'a str>, CryptoError> {
        for item in self.fields() {
            let (k, v) = item?;
            if k == key {
                return Ok(Some(v));
            }
        }
        Ok(None)
    }

    /// Convenience accessor for the `name` field.
    pub fn name(&self) -> Result<Option<&'a str>, CryptoError> {
        self.get("name")
    }

    /// Convenience accessor for the `driver` field.
    pub fn driver(&self) -> Result<Option<&'a str>, CryptoError> {
        self.get("driver")
    }

    /// Convenience accessor for the `type` field.
    pub fn algo_type(&self) -> Result<Option<&'a str>, CryptoError> {
        self.get("type")
    }

    /// Convenience accessor parsing a numeric field (such as `priority`, `blocksize`, or `digestsize`) as `u64`.
    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key).ok()??.parse::<u64>().ok()
    }
}

/// Lazy iterator over `(key, value)` pairs in a [`CryptoStanza`].
#[derive(Debug, Clone)]
pub struct FieldIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for FieldIter<'a> {
    type Item = Result<(&'a str, &'a str), CryptoError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let line = strip_cr(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            return Some(parse_kv(line));
        }
    }
}

fn split_line(s: &str) -> (&str, &str) {
    match s.split_once('\n') {
        Some((line, rest)) => (line, rest),
        None => (s, ""),
    }
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn parse_kv(line: &str) -> Result<(&str, &str), CryptoError> {
    let (raw_key, raw_val) = line.split_once(':').ok_or(CryptoError::InvalidLine)?;
    let key = raw_key.trim();
    if key.is_empty() {
        return Err(CryptoError::InvalidLine);
    }
    Ok((key, raw_val.trim()))
}