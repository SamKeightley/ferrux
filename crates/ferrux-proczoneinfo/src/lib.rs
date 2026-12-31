//! Zero-allocation parser and lookup for Linux `/proc/zoneinfo`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/zoneinfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneInfoError {
    /// A metric or `protection:` line appeared before any `Node <id>, zone <name>` header.
    MissingHeader,
    /// A `Node <id>, zone <name>` header was malformed.
    InvalidHeader,
    /// A line inside a zone could not be parsed as a metric or `protection:` array.
    InvalidLine,
    /// A metric value was not a valid base-10 `u64`.
    InvalidValue,
    /// A `protection: (...)` array was malformed.
    InvalidProtection,
}

impl fmt::Display for ZoneInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeader => f.write_str("zone entry appeared before any Node header"),
            Self::InvalidHeader => f.write_str("invalid Node/zone header"),
            Self::InvalidLine => f.write_str("invalid zoneinfo line"),
            Self::InvalidValue => f.write_str("invalid zoneinfo metric value"),
            Self::InvalidProtection => f.write_str("invalid protection array"),
        }
    }
}

/// A parsed `/proc/zoneinfo` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneInfo<'a> {
    input: &'a str,
}

impl<'a> ZoneInfo<'a> {
    /// Wraps a `/proc/zoneinfo` text slice for zero-allocation iteration and lookup.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Iterates over all `Node <id>, zone <name>` sections.
    pub fn zones(&self) -> ZoneIter<'a> {
        ZoneIter { rest: self.input }
    }

    /// Looks up a zone section by NUMA node ID and zone name.
    pub fn find_zone(&self, node: u32, name: &str) -> Result<Option<Zone<'a>>, ZoneInfoError> {
        for item in self.zones() {
            let zone = item?;
            if zone.node() == node && zone.name() == name {
                return Ok(Some(zone));
            }
        }
        Ok(None)
    }

    /// Looks up a scalar metric by NUMA node ID, zone name, and metric key.
    pub fn metric(
        &self,
        node: u32,
        name: &str,
        key: &str,
    ) -> Result<Option<u64>, ZoneInfoError> {
        match self.find_zone(node, name)? {
            Some(zone) => zone.metric(key),
            None => Ok(None),
        }
    }

    /// Looks up the `protection: (...)` array for a given NUMA node ID and zone name.
    pub fn protection(
        &self,
        node: u32,
        name: &str,
    ) -> Result<Option<Protection<'a>>, ZoneInfoError> {
        match self.find_zone(node, name)? {
            Some(zone) => zone.protection(),
            None => Ok(None),
        }
    }
}

/// Lazy iterator over [`Zone`] sections in a [`ZoneInfo`] document.
#[derive(Debug, Clone)]
pub struct ZoneIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for ZoneIter<'a> {
    type Item = Result<Zone<'a>, ZoneInfoError>;

    fn next(&mut self) -> Option<Self::Item> {
        let (node, name) = loop {
            if self.rest.is_empty() {
                return None;
            }
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let line = strip_cr(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("Node ") {
                match parse_zone_header(line) {
                    Ok(header) => break header,
                    Err(e) => return Some(Err(e)),
                }
            }
            return Some(Err(ZoneInfoError::MissingHeader));
        };

        let body_start = self.rest;
        let mut consumed: usize = 0;
        let mut scan = self.rest;
        while !scan.is_empty() {
            let (raw_line, next_scan) = split_line(scan);
            let line = strip_cr(raw_line).trim();
            if line.starts_with("Node ") {
                break;
            }
            let step = scan.len().saturating_sub(next_scan.len());
            consumed = consumed.checked_add(step).unwrap_or(body_start.len());
            scan = next_scan;
        }
        let body = body_start.get(..consumed).unwrap_or("");
        self.rest = scan;
        Some(Ok(Zone { node, name, body }))
    }
}

/// A single `Node <id>, zone <name>` section borrowing from the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zone<'a> {
    node: u32,
    name: &'a str,
    body: &'a str,
}

impl<'a> Zone<'a> {
    /// Returns the NUMA node identifier.
    pub fn node(&self) -> u32 {
        self.node
    }

    /// Returns the zone name (for example, `"DMA"`, `"DMA32"`, or `"Normal"`).
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// Iterates over all parsed entries within this zone section.
    pub fn entries(&self) -> ZoneEntryIter<'a> {
        ZoneEntryIter { rest: self.body }
    }

    /// Looks up the first scalar metric matching `key` in this zone.
    pub fn metric(&self, key: &str) -> Result<Option<u64>, ZoneInfoError> {
        for item in self.entries() {
            if let ZoneEntry::Metric { key: k, value } = item?
                && k == key
            {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    /// Returns the `protection: (...)` array for this zone, if present.
    pub fn protection(&self) -> Result<Option<Protection<'a>>, ZoneInfoError> {
        for item in self.entries() {
            if let ZoneEntry::Protection(prot) = item? {
                return Ok(Some(prot));
            }
        }
        Ok(None)
    }
}

/// A parsed line inside a [`Zone`] section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneEntry<'a> {
    /// A key-value metric (for example, `pages free 3976` or `min 32`).
    Metric {
        /// Metric name.
        key: &'a str,
        /// Metric value.
        value: u64,
    },
    /// A `protection: (...)` array.
    Protection(Protection<'a>),
}

/// Lazy iterator over [`ZoneEntry`] items inside a [`Zone`].
#[derive(Debug, Clone)]
pub struct ZoneEntryIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for ZoneEntryIter<'a> {
    type Item = Result<ZoneEntry<'a>, ZoneInfoError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let line = strip_cr(raw_line).trim();
            if line.is_empty() || line == "pagesets" {
                continue;
            }
            return Some(parse_entry(line));
        }
    }
}

/// A validated `protection: (...)` array borrowing from the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection<'a> {
    inner: &'a str,
    count: usize,
}

impl<'a> Protection<'a> {
    /// Returns the number of entries in the protection array.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if the protection array has no entries.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns a zero-allocation iterator over the validated `u64` protection values.
    pub fn iter(&self) -> ProtectionIter<'a> {
        ProtectionIter {
            iter: self.inner.split(','),
        }
    }
}

/// Zero-allocation iterator over values in a [`Protection`] array.
#[derive(Debug, Clone)]
pub struct ProtectionIter<'a> {
    iter: core::str::Split<'a, char>,
}

impl Iterator for ProtectionIter<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        let token = self.iter.next()?.trim();
        if token.is_empty() {
            return None;
        }
        token.parse::<u64>().ok()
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

fn parse_zone_header(line: &str) -> Result<(u32, &str), ZoneInfoError> {
    let after_node = line
        .strip_prefix("Node ")
        .ok_or(ZoneInfoError::InvalidHeader)?;
    let (node_str, after_comma) = after_node
        .split_once(',')
        .ok_or(ZoneInfoError::InvalidHeader)?;
    let node = node_str
        .trim()
        .parse::<u32>()
        .map_err(|_| ZoneInfoError::InvalidHeader)?;
    let name = after_comma
        .trim_start()
        .strip_prefix("zone")
        .ok_or(ZoneInfoError::InvalidHeader)?
        .trim();
    if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(ZoneInfoError::InvalidHeader);
    }
    Ok((node, name))
}

fn parse_entry(line: &str) -> Result<ZoneEntry<'_>, ZoneInfoError> {
    if let Some(after_prot) = line.strip_prefix("protection:") {
        let trimmed = after_prot.trim();
        let inner = trimmed
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .ok_or(ZoneInfoError::InvalidProtection)?
            .trim();
        let mut count: usize = 0;
        if !inner.is_empty() {
            for part in inner.split(',') {
                let token = part.trim();
                let _ = token
                    .parse::<u64>()
                    .map_err(|_| ZoneInfoError::InvalidProtection)?;
                count = count
                    .checked_add(1)
                    .ok_or(ZoneInfoError::InvalidProtection)?;
            }
        }
        return Ok(ZoneEntry::Protection(Protection { inner, count }));
    }

    if let Some((raw_key, raw_val)) = line.split_once(':') {
        let key = raw_key.trim();
        let val_str = raw_val.trim();
        if key.is_empty() || val_str.is_empty() {
            return Err(ZoneInfoError::InvalidLine);
        }
        let value = val_str
            .parse::<u64>()
            .map_err(|_| ZoneInfoError::InvalidValue)?;
        return Ok(ZoneEntry::Metric { key, value });
    }

    let (raw_key, raw_val) = line
        .rsplit_once(|c: char| c.is_ascii_whitespace())
        .ok_or(ZoneInfoError::InvalidLine)?;
    let key = raw_key.trim();
    let val_str = raw_val.trim();
    if key.is_empty() || val_str.is_empty() {
        return Err(ZoneInfoError::InvalidLine);
    }
    let value = val_str
        .parse::<u64>()
        .map_err(|_| ZoneInfoError::InvalidValue)?;
    Ok(ZoneEntry::Metric { key, value })
}
