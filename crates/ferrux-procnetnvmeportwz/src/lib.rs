//! Zero-allocation parser and lookup table for Linux NVMe-oF port-level
//! Write Zeroes throughput and deallocate-latency tables.
//!
//! Each data row has six whitespace-separated fields:
//!
//! ```text
//! port_id nsid wz_mbps avg_us throttled state
//! ```
//!
//! An optional header line `Port  Nsid  WzMbps  AvgUs  Throttled  State` is
//! accepted only as the first non-empty line. Duplicate or misplaced header
//! lines are rejected with [`Errno::Einval`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`NvmePortWzTable`].
pub const MAX_ENTRIES: usize = 64;

/// A single parsed NVMe-oF port-level Write Zeroes throughput entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmePortWzEntry<'a> {
    /// NVMe-oF target port identifier (`port_id`).
    pub port_id: u16,
    /// Namespace identifier (`nsid`).
    pub nsid: u32,
    /// Write Zeroes throughput in MiB/s (`wz_mbps`).
    pub wz_mbps: u32,
    /// Average deallocate latency in microseconds (`avg_us`).
    pub avg_us: u32,
    /// Count of throttled Write Zeroes operations (`throttled`).
    pub throttled: u64,
    /// Port policy state (for example `active`, `degraded`, or `disabled`).
    pub state: &'a str,
}

/// Fixed-capacity, zero-allocation table of [`NvmePortWzEntry`] rows borrowed
/// directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortWzTable<'a> {
    entries: [NvmePortWzEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl Default for NvmePortWzTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> NvmePortWzTable<'a> {
    /// Creates an empty [`NvmePortWzTable`].
    #[must_use]
    pub const fn new() -> Self {
        const EMPTY: NvmePortWzEntry<'static> = NvmePortWzEntry {
            port_id: 0,
            nsid: 0,
            wz_mbps: 0,
            avg_us: 0,
            throttled: 0,
            state: "",
        };
        Self {
            entries: [EMPTY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a complete table from `input`.
    ///
    /// Tolerates blank lines and `\r\n` line endings. Accepts the header line
    /// `Port  Nsid  WzMbps  AvgUs  Throttled  State` only as the first
    /// non-empty line.
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] for malformed rows, invalid integer fields,
    /// extra columns, or duplicate/misplaced header lines. Returns
    /// [`Errno::Eoverflow`] when more than [`MAX_ENTRIES`] data rows appear.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let mut table = Self::new();
        let mut saw_non_empty = false;

        for raw_line in input.split('\n') {
            let line = raw_line.trim_end_matches('\r').trim();
            if line.is_empty() {
                continue;
            }

            if is_header_line(line) {
                if saw_non_empty {
                    return Err(Errno::Einval);
                }
                saw_non_empty = true;
                continue;
            }

            saw_non_empty = true;
            let entry = parse_entry(line)?;
            table.push(entry)?;
        }

        Ok(table)
    }

    /// Returns the number of parsed entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the table contains no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the parsed entries as a slice.
    #[must_use]
    pub fn entries(&self) -> &[NvmePortWzEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries.
    pub fn iter(&self) -> core::slice::Iter<'_, NvmePortWzEntry<'a>> {
        self.entries().iter()
    }

    /// Returns the first entry whose `port_id` matches.
    #[must_use]
    pub fn find_by_port_id(&self, port_id: u16) -> Option<&NvmePortWzEntry<'a>> {
        self.entries().iter().find(|entry| entry.port_id == port_id)
    }

    /// Returns the first entry whose `nsid` matches.
    #[must_use]
    pub fn find_by_nsid(&self, nsid: u32) -> Option<&NvmePortWzEntry<'a>> {
        self.entries().iter().find(|entry| entry.nsid == nsid)
    }

    /// Returns the first entry whose `state` matches exactly.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&NvmePortWzEntry<'a>> {
        self.entries().iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `port_id`.
    #[must_use]
    pub fn count_by_port_id(&self, port_id: u16) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.port_id == port_id {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Counts entries matching `nsid`.
    #[must_use]
    pub fn count_by_nsid(&self, nsid: u32) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.nsid == nsid {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.entries() {
            if entry.state == state {
                count = count.saturating_add(1);
            }
        }
        count
    }

    fn push(&mut self, entry: NvmePortWzEntry<'a>) -> Result<(), Errno> {
        let next_len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Eoverflow)?;
        *slot = entry;
        self.len = next_len;
        Ok(())
    }
}

fn is_header_line(line: &str) -> bool {
    let mut fields = line.split_ascii_whitespace();
    matches!(
        (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ),
        (
            Some("Port"),
            Some("Nsid"),
            Some("WzMbps"),
            Some("AvgUs"),
            Some("Throttled"),
            Some("State"),
            None,
        )
    )
}

fn parse_entry(line: &str) -> Result<NvmePortWzEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let port_id_str = fields.next().ok_or(Errno::Einval)?;
    let nsid_str = fields.next().ok_or(Errno::Einval)?;
    let wz_mbps_str = fields.next().ok_or(Errno::Einval)?;
    let avg_us_str = fields.next().ok_or(Errno::Einval)?;
    let throttled_str = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = parse_u16(port_id_str)?;
    let nsid = parse_u32(nsid_str)?;
    let wz_mbps = parse_u32(wz_mbps_str)?;
    let avg_us = parse_u32(avg_us_str)?;
    let throttled = parse_u64(throttled_str)?;

    Ok(NvmePortWzEntry {
        port_id,
        nsid,
        wz_mbps,
        avg_us,
        throttled,
        state,
    })
}

fn parse_u16(token: &str) -> Result<u16, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u16>().map_err(|_| Errno::Einval)
}

fn parse_u32(token: &str) -> Result<u32, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u32>().map_err(|_| Errno::Einval)
}

fn parse_u64(token: &str) -> Result<u64, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u64>().map_err(|_| Errno::Einval)
}
