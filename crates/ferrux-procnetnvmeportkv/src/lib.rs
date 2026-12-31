//! Deterministic, zero-allocation parser and lookup table for Linux NVMe-oF
//! port-level Key-Value (KV) throughput and latency bucket records.
//!
//! Each data row contains six ASCII whitespace-separated fields:
//! `port_id nsid get_iops put_iops avg_us state`.
//! An optional header line `Port  Nsid  GetIops  PutIops  AvgUs  State` is
//! permitted only as the first non-empty line.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of entries stored in a [`PortKvTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = ["Port", "Nsid", "GetIops", "PutIops", "AvgUs", "State"];

/// A single NVMe-oF port-level KV throughput and latency entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortKvEntry<'a> {
    /// NVMe-oF port identifier.
    pub port_id: u16,
    /// Namespace identifier.
    pub nsid: u32,
    /// KV GET operations per second.
    pub get_iops: u64,
    /// KV PUT operations per second.
    pub put_iops: u64,
    /// Average request latency in microseconds.
    pub avg_us: u32,
    /// Bucket state token borrowed directly from the input buffer.
    pub state: &'a str,
}

impl PortKvEntry<'_> {
    const EMPTY: Self = Self {
        port_id: 0,
        nsid: 0,
        get_iops: 0,
        put_iops: 0,
        avg_us: 0,
        state: "",
    };
}

/// Fixed-capacity, zero-allocation table of [`PortKvEntry`] records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortKvTable<'a> {
    entries: [PortKvEntry<'a>; MAX_ENTRIES],
    len: usize,
}

impl<'a> PortKvTable<'a> {
    /// Creates an empty port-level KV throughput table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [PortKvEntry::EMPTY; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Parses a port-level KV throughput table from `input`.
    ///
    /// Blank lines and `\r\n` line endings are tolerated. An optional header
    /// line (`Port  Nsid  GetIops  PutIops  AvgUs  State`) is accepted only as
    /// the first non-empty line; duplicate or misplaced headers return
    /// [`Errno::Einval`]. If more than [`MAX_ENTRIES`] rows are present,
    /// [`Errno::Eoverflow`] is returned.
    ///
    /// # Errors
    ///
    /// Returns [`Errno::Einval`] for malformed rows, wrong column counts,
    /// integer parse failures, or duplicate/misplaced headers, and
    /// [`Errno::Eoverflow`] when the row count exceeds [`MAX_ENTRIES`].
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let mut table = Self::new();
        let mut saw_non_empty = false;

        for raw_line in input.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim_ascii();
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
            let entry = parse_row(line)?;
            let slot = table.entries.get_mut(table.len).ok_or(Errno::Eoverflow)?;
            *slot = entry;
            table.len = table.len.checked_add(1).ok_or(Errno::Eoverflow)?;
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

    /// Returns the parsed entries as a slice in input order.
    #[must_use]
    pub fn as_slice(&self) -> &[PortKvEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, PortKvEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the first entry matching `port_id`, if present.
    #[must_use]
    pub fn find_by_port_id(&self, port_id: u16) -> Option<PortKvEntry<'a>> {
        self.iter().copied().find(|entry| entry.port_id == port_id)
    }

    /// Returns the first entry matching `nsid`, if present.
    #[must_use]
    pub fn find_by_nsid(&self, nsid: u32) -> Option<PortKvEntry<'a>> {
        self.iter().copied().find(|entry| entry.nsid == nsid)
    }

    /// Returns the first entry matching `state`, if present.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<PortKvEntry<'a>> {
        self.iter().copied().find(|entry| entry.state == state)
    }

    /// Counts entries matching `port_id`.
    #[must_use]
    pub fn count_by_port_id(&self, port_id: u16) -> usize {
        self.iter().filter(|entry| entry.port_id == port_id).count()
    }

    /// Counts entries matching `nsid`.
    #[must_use]
    pub fn count_by_nsid(&self, nsid: u32) -> usize {
        self.iter().filter(|entry| entry.nsid == nsid).count()
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.iter().filter(|entry| entry.state == state).count()
    }

    /// Returns the saturating sum of `get_iops` across all entries.
    #[must_use]
    pub fn total_get_iops(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.iter() {
            total = total.saturating_add(entry.get_iops);
        }
        total
    }

    /// Returns the saturating sum of `put_iops` across all entries.
    #[must_use]
    pub fn total_put_iops(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.iter() {
            total = total.saturating_add(entry.put_iops);
        }
        total
    }
}

impl Default for PortKvTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

fn is_header_line(line: &str) -> bool {
    let mut parts = line.split_ascii_whitespace();
    for expected in HEADER_TOKENS {
        if parts.next() != Some(expected) {
            return false;
        }
    }
    parts.next().is_none()
}

fn parse_row(line: &str) -> Result<PortKvEntry<'_>, Errno> {
    let mut parts = line.split_ascii_whitespace();
    let port_tok = parts.next().ok_or(Errno::Einval)?;
    let nsid_tok = parts.next().ok_or(Errno::Einval)?;
    let get_tok = parts.next().ok_or(Errno::Einval)?;
    let put_tok = parts.next().ok_or(Errno::Einval)?;
    let avg_tok = parts.next().ok_or(Errno::Einval)?;
    let state = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = port_tok.parse::<u16>().map_err(|_| Errno::Einval)?;
    let nsid = nsid_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let get_iops = get_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let put_iops = put_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let avg_us = avg_tok.parse::<u32>().map_err(|_| Errno::Einval)?;

    Ok(PortKvEntry {
        port_id,
        nsid,
        get_iops,
        put_iops,
        avg_us,
        state,
    })
}
