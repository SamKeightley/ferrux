//! Zero-allocation parser and lookup for Linux `/proc/diskstats`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/diskstats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskStatsError {
    /// A row had an unexpected number of fields.
    InvalidRow,
    /// A numeric field was not a valid base-10 integer.
    InvalidNumber,
}

impl fmt::Display for DiskStatsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRow => f.write_str("invalid diskstats row"),
            Self::InvalidNumber => f.write_str("invalid numeric field in diskstats row"),
        }
    }
}

/// A parsed `/proc/diskstats` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskStats<'a> {
    input: &'a str,
}

impl<'a> DiskStats<'a> {
    /// Wraps a `/proc/diskstats` text slice for zero-allocation iteration and lookup.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a lazy iterator over all non-empty rows.
    pub fn iter(&self) -> DiskStatsIter<'a> {
        DiskStatsIter { rest: self.input }
    }

    /// Looks up a device row by exact device name (for example, `"sda"` or `"nvme0n1p1"`).
    pub fn find_by_name(&self, name: &str) -> Result<Option<DiskStat<'a>>, DiskStatsError> {
        for item in self.iter() {
            let entry = item?;
            if entry.name == name {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// Looks up a device row by `(major, minor)` device number pair.
    pub fn find_by_dev(
        &self,
        major: u32,
        minor: u32,
    ) -> Result<Option<DiskStat<'a>>, DiskStatsError> {
        for item in self.iter() {
            let entry = item?;
            if entry.major == major && entry.minor == minor {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}

/// Lazy iterator over [`DiskStat`] rows in a [`DiskStats`] table.
#[derive(Debug, Clone)]
pub struct DiskStatsIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for DiskStatsIter<'a> {
    type Item = Result<DiskStat<'a>, DiskStatsError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let (raw_line, next_rest) = match self.rest.split_once('\n') {
                Some((l, r)) => (l, r),
                None => (self.rest, ""),
            };
            self.rest = next_rest;
            let line = strip_cr(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            return Some(parse_row(line));
        }
    }
}

/// Optional discard statistics introduced in Linux 4.18.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscardStats {
    /// Discards completed successfully.
    pub completed: u64,
    /// Discards merged.
    pub merged: u64,
    /// Sectors discarded.
    pub sectors: u64,
    /// Time spent discarding (ms).
    pub time_ms: u64,
}

/// Optional flush statistics introduced in Linux 5.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlushStats {
    /// Flush requests completed.
    pub completed: u64,
    /// Time spent flushing (ms).
    pub time_ms: u64,
}

/// A single device entry from `/proc/diskstats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskStat<'a> {
    /// Device major number.
    pub major: u32,
    /// Device minor number.
    pub minor: u32,
    /// Device name.
    pub name: &'a str,
    /// Reads completed successfully.
    pub reads_completed: u64,
    /// Reads merged.
    pub reads_merged: u64,
    /// Sectors read.
    pub sectors_read: u64,
    /// Time spent reading (ms).
    pub read_time_ms: u64,
    /// Writes completed successfully.
    pub writes_completed: u64,
    /// Writes merged.
    pub writes_merged: u64,
    /// Sectors written.
    pub sectors_written: u64,
    /// Time spent writing (ms).
    pub write_time_ms: u64,
    /// I/Os currently in progress.
    pub ios_in_progress: u64,
    /// Time spent doing I/Os (ms).
    pub io_time_ms: u64,
    /// Weighted time spent doing I/Os (ms).
    pub weighted_io_time_ms: u64,
    /// Optional discard counters (Linux 4.18+).
    pub discard: Option<DiscardStats>,
    /// Optional flush counters (Linux 5.5+).
    pub flush: Option<FlushStats>,
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn next_u32(iter: &mut core::str::SplitAsciiWhitespace<'_>) -> Result<u32, DiskStatsError> {
    iter.next()
        .ok_or(DiskStatsError::InvalidRow)?
        .parse::<u32>()
        .map_err(|_| DiskStatsError::InvalidNumber)
}

fn next_u64(iter: &mut core::str::SplitAsciiWhitespace<'_>) -> Result<u64, DiskStatsError> {
    iter.next()
        .ok_or(DiskStatsError::InvalidRow)?
        .parse::<u64>()
        .map_err(|_| DiskStatsError::InvalidNumber)
}

fn parse_row(line: &str) -> Result<DiskStat<'_>, DiskStatsError> {
    let mut iter = line.split_ascii_whitespace();
    let major = next_u32(&mut iter)?;
    let minor = next_u32(&mut iter)?;
    let name = iter.next().ok_or(DiskStatsError::InvalidRow)?;

    let reads_completed = next_u64(&mut iter)?;
    let reads_merged = next_u64(&mut iter)?;
    let sectors_read = next_u64(&mut iter)?;
    let read_time_ms = next_u64(&mut iter)?;
    let writes_completed = next_u64(&mut iter)?;
    let writes_merged = next_u64(&mut iter)?;
    let sectors_written = next_u64(&mut iter)?;
    let write_time_ms = next_u64(&mut iter)?;
    let ios_in_progress = next_u64(&mut iter)?;
    let io_time_ms = next_u64(&mut iter)?;
    let weighted_io_time_ms = next_u64(&mut iter)?;

    let discard = match iter.next() {
        None => None,
        Some(first) => {
            let completed = first
                .parse::<u64>()
                .map_err(|_| DiskStatsError::InvalidNumber)?;
            let merged = next_u64(&mut iter)?;
            let sectors = next_u64(&mut iter)?;
            let time_ms = next_u64(&mut iter)?;
            Some(DiscardStats {
                completed,
                merged,
                sectors,
                time_ms,
            })
        }
    };

    let flush = match iter.next() {
        None => None,
        Some(first) => {
            let completed = first
                .parse::<u64>()
                .map_err(|_| DiskStatsError::InvalidNumber)?;
            let time_ms = next_u64(&mut iter)?;
            Some(FlushStats { completed, time_ms })
        }
    };

    if iter.next().is_some() {
        return Err(DiskStatsError::InvalidRow);
    }

    Ok(DiskStat {
        major,
        minor,
        name,
        reads_completed,
        reads_merged,
        sectors_read,
        read_time_ms,
        writes_completed,
        writes_merged,
        sectors_written,
        write_time_ms,
        ios_in_progress,
        io_time_ms,
        weighted_io_time_ms,
        discard,
        flush,
    })
}
