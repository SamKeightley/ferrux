//! Zero-allocation parser and lookup for Linux `/proc/slabinfo` version 2.1.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/slabinfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlabInfoError {
    /// No non-empty header line was found.
    MissingHeader,
    /// The header was not `slabinfo - version: 2.1`.
    UnsupportedVersion,
    /// A slab cache row was missing expected fields or section markers.
    InvalidRow,
    /// A numeric field in a slab cache row was not a valid base-10 `u64`.
    InvalidNumber,
}

impl fmt::Display for SlabInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeader => f.write_str("missing slabinfo header line"),
            Self::UnsupportedVersion => f.write_str("unsupported slabinfo version (expected 2.1)"),
            Self::InvalidRow => f.write_str("invalid slabinfo row"),
            Self::InvalidNumber => f.write_str("invalid numeric field in slabinfo row"),
        }
    }
}

/// A parsed `/proc/slabinfo` v2.1 document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabInfo<'a> {
    body: &'a str,
}

impl<'a> SlabInfo<'a> {
    /// Validates the `slabinfo - version: 2.1` header and prepares a lazy row iterator.
    pub fn new(input: &'a str) -> Result<Self, SlabInfoError> {
        let mut rest = input;
        loop {
            if rest.is_empty() {
                return Err(SlabInfoError::MissingHeader);
            }
            let (raw_line, next_rest) = split_line(rest);
            rest = next_rest;
            let line = strip_cr(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line != "slabinfo - version: 2.1" {
                return Err(SlabInfoError::UnsupportedVersion);
            }
            return Ok(Self { body: rest });
        }
    }

    /// Returns a zero-allocation iterator over all slab cache rows.
    pub fn iter(&self) -> SlabIter<'a> {
        SlabIter { rest: self.body }
    }

    /// Looks up a slab cache entry by exact cache name.
    pub fn find(&self, name: &str) -> Result<Option<SlabEntry<'a>>, SlabInfoError> {
        for item in self.iter() {
            let entry = item?;
            if entry.name == name {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}

/// Lazy iterator over [`SlabEntry`] rows in a [`SlabInfo`] table.
#[derive(Debug, Clone)]
pub struct SlabIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for SlabIter<'a> {
    type Item = Result<SlabEntry<'a>, SlabInfoError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let (raw_line, next_rest) = split_line(self.rest);
            self.rest = next_rest;
            let line = strip_cr(raw_line).trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            return Some(parse_row(line));
        }
    }
}

/// A single slab cache row from `/proc/slabinfo` v2.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabEntry<'a> {
    /// Cache name.
    pub name: &'a str,
    /// Number of active objects.
    pub active_objs: u64,
    /// Total number of allocated objects.
    pub num_objs: u64,
    /// Object size in bytes.
    pub objsize: u64,
    /// Objects stored per slab.
    pub objperslab: u64,
    /// Pages allocated per slab.
    pub pagesperslab: u64,
    /// Tunable `limit`.
    pub limit: u64,
    /// Tunable `batchcount`.
    pub batchcount: u64,
    /// Tunable `sharedfactor`.
    pub sharedfactor: u64,
    /// Number of active slabs.
    pub active_slabs: u64,
    /// Total number of slabs.
    pub num_slabs: u64,
    /// Shared available objects.
    pub sharedavail: u64,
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

fn next_u64(iter: &mut core::str::SplitAsciiWhitespace<'_>) -> Result<u64, SlabInfoError> {
    iter.next()
        .ok_or(SlabInfoError::InvalidRow)?
        .parse::<u64>()
        .map_err(|_| SlabInfoError::InvalidNumber)
}

fn expect_tok(
    iter: &mut core::str::SplitAsciiWhitespace<'_>,
    expected: &str,
) -> Result<(), SlabInfoError> {
    if iter.next() == Some(expected) {
        Ok(())
    } else {
        Err(SlabInfoError::InvalidRow)
    }
}

fn parse_row(line: &str) -> Result<SlabEntry<'_>, SlabInfoError> {
    let mut iter = line.split_ascii_whitespace();
    let name = iter.next().ok_or(SlabInfoError::InvalidRow)?;
    let active_objs = next_u64(&mut iter)?;
    let num_objs = next_u64(&mut iter)?;
    let objsize = next_u64(&mut iter)?;
    let objperslab = next_u64(&mut iter)?;
    let pagesperslab = next_u64(&mut iter)?;

    expect_tok(&mut iter, ":")?;
    expect_tok(&mut iter, "tunables")?;
    let limit = next_u64(&mut iter)?;
    let batchcount = next_u64(&mut iter)?;
    let sharedfactor = next_u64(&mut iter)?;

    expect_tok(&mut iter, ":")?;
    expect_tok(&mut iter, "slabdata")?;
    let active_slabs = next_u64(&mut iter)?;
    let num_slabs = next_u64(&mut iter)?;
    let sharedavail = next_u64(&mut iter)?;

    if iter.next().is_some() {
        return Err(SlabInfoError::InvalidRow);
    }

    Ok(SlabEntry {
        name,
        active_objs,
        num_objs,
        objsize,
        objperslab,
        pagesperslab,
        limit,
        batchcount,
        sharedfactor,
        active_slabs,
        num_slabs,
        sharedavail,
    })
}
