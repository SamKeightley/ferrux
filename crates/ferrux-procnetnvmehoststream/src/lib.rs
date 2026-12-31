#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation parser for Linux NVMe-oF host streams
//! directive tables.
//!
//! Supported row format:
//! `hostnqn ctrl_id nsid stream_id gran_blocks state`
//!
//! Optional first non-empty line header:
//! `HostNQN  Ctrl  NSID  StreamId  GranBlocks  State`

use ferrux_types::Errno;

/// Maximum number of host stream directive entries stored in a table.
pub const MAX_ENTRIES: usize = 64;

/// A single parsed NVMe-oF host streams directive entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostStreamEntry<'a> {
    /// Host NVMe Qualified Name (NQN).
    pub hostnqn: &'a str,
    /// Controller identifier.
    pub ctrl_id: u32,
    /// Namespace identifier.
    pub nsid: u32,
    /// Stream directive identifier.
    pub stream_id: u32,
    /// Stream granularity in logical blocks.
    pub gran_blocks: u64,
    /// Current stream state token (e.g. `open`, `closed`, `disabled`).
    pub state: &'a str,
}

impl<'a> HostStreamEntry<'a> {
    const EMPTY: Self = Self {
        hostnqn: "",
        ctrl_id: 0,
        nsid: 0,
        stream_id: 0,
        gran_blocks: 0,
        state: "",
    };
}

/// Fixed-capacity table of parsed NVMe-oF host streams directive entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostStreamTable<'a> {
    entries: [HostStreamEntry<'a>; MAX_ENTRIES],
    len: usize,
    has_header: bool,
}

impl<'a> Default for HostStreamTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> HostStreamTable<'a> {
    /// Creates an empty host streams directive table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [HostStreamEntry::EMPTY; MAX_ENTRIES],
            len: 0,
            has_header: false,
        }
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

    /// Returns `true` if the input contained the optional header line.
    #[must_use]
    pub const fn has_header(&self) -> bool {
        self.has_header
    }

    /// Returns the populated entries as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[HostStreamEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the populated entries.
    pub fn iter(&self) -> core::slice::Iter<'_, HostStreamEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the entry at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&HostStreamEntry<'a>> {
        self.as_slice().get(index)
    }

    /// Finds the first entry matching `hostnqn`.
    #[must_use]
    pub fn find_by_hostnqn(&self, hostnqn: &str) -> Option<&HostStreamEntry<'a>> {
        self.iter().find(|entry| entry.hostnqn == hostnqn)
    }

    /// Counts entries matching `hostnqn`.
    #[must_use]
    pub fn count_by_hostnqn(&self, hostnqn: &str) -> usize {
        self.iter().filter(|entry| entry.hostnqn == hostnqn).count()
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u32) -> Option<&HostStreamEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u32) -> usize {
        self.iter()
            .filter(|entry| entry.ctrl_id == ctrl_id)
            .count()
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&HostStreamEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.iter().filter(|entry| entry.state == state).count()
    }
}

fn is_header_line(line: &str) -> bool {
    let mut parts = line.split_ascii_whitespace();
    matches!(
        (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ),
        (
            Some("HostNQN"),
            Some("Ctrl"),
            Some("NSID"),
            Some("StreamId"),
            Some("GranBlocks"),
            Some("State"),
            None,
        )
    )
}

fn parse_u32_decimal(token: &str) -> Result<u32, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u32>().map_err(|_| Errno::Einval)
}

fn parse_u64_decimal(token: &str) -> Result<u64, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u64>().map_err(|_| Errno::Einval)
}

fn parse_entry(line: &str) -> Result<HostStreamEntry<'_>, Errno> {
    let mut parts = line.split_ascii_whitespace();
    let hostnqn = parts.next().ok_or(Errno::Einval)?;
    let ctrl_tok = parts.next().ok_or(Errno::Einval)?;
    let nsid_tok = parts.next().ok_or(Errno::Einval)?;
    let stream_tok = parts.next().ok_or(Errno::Einval)?;
    let gran_tok = parts.next().ok_or(Errno::Einval)?;
    let state = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }

    let ctrl_id = parse_u32_decimal(ctrl_tok)?;
    let nsid = parse_u32_decimal(nsid_tok)?;
    let stream_id = parse_u32_decimal(stream_tok)?;
    let gran_blocks = parse_u64_decimal(gran_tok)?;

    Ok(HostStreamEntry {
        hostnqn,
        ctrl_id,
        nsid,
        stream_id,
        gran_blocks,
        state,
    })
}

/// Parses a Linux NVMe-oF host streams directive table.
///
/// Blank lines and CRLF line endings are tolerated. An optional first
/// non-empty header line (`HostNQN  Ctrl  NSID  StreamId  GranBlocks  State`) is
/// accepted; duplicate or misplaced headers return [`Errno::Einval`].
/// Inputs with more than [`MAX_ENTRIES`] data rows return [`Errno::Eoverflow`].
pub fn parse_host_stream_table<'a>(input: &'a str) -> Result<HostStreamTable<'a>, Errno> {
    let mut table = HostStreamTable::new();
    let mut seen_non_empty = false;

    for raw_line in input.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if is_header_line(line) {
            if seen_non_empty {
                return Err(Errno::Einval);
            }
            table.has_header = true;
            seen_non_empty = true;
            continue;
        }

        seen_non_empty = true;
        let entry = parse_entry(line)?;
        let slot = table.entries.get_mut(table.len).ok_or(Errno::Eoverflow)?;
        *slot = entry;
        table.len = table.len.checked_add(1).ok_or(Errno::Eoverflow)?;
    }

    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_and_rows() {
        let input = "\
HostNQN  Ctrl  NSID  StreamId  GranBlocks  State
nqn.2026-01.org.ferrux:host0  1  1  1  64   open
nqn.2026-01.org.ferrux:host1  2  2  2  128  closed
";
        let table = match parse_host_stream_table(input) {
            Ok(t) => t,
            Err(e) => panic!("unexpected parse error: {e:?}"),
        };
        assert!(table.has_header());
        assert_eq!(table.len(), 2);
        assert_eq!(table.count_by_hostnqn("nqn.2026-01.org.ferrux:host0"), 1);
        assert_eq!(table.count_by_ctrl_id(1), 1);
        assert_eq!(table.count_by_state("open"), 1);
        assert_eq!(
            table
                .find_by_hostnqn("nqn.2026-01.org.ferrux:host0")
                .map(|e| e.gran_blocks),
            Some(64)
        );
        assert_eq!(table.find_by_ctrl_id(2).map(|e| e.stream_id), Some(2));
        assert_eq!(table.find_by_state("closed").map(|e| e.ctrl_id), Some(2));
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
HostNQN  Ctrl  NSID  StreamId  GranBlocks  State
HostNQN  Ctrl  NSID  StreamId  GranBlocks  State
";
        assert_eq!(parse_host_stream_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2026-01.org.ferrux:host0  1  1  1  64  open
HostNQN  Ctrl  NSID  StreamId  GranBlocks  State
";
        assert_eq!(parse_host_stream_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut buf = String::new();
        for i in 0..=MAX_ENTRIES {
            buf.push_str(&format!(
                "nqn.2026-01.org.ferrux:host{i} {i} 1 1 64 open\n"
            ));
        }
        assert_eq!(parse_host_stream_table(&buf), Err(Errno::Eoverflow));
    }
}
