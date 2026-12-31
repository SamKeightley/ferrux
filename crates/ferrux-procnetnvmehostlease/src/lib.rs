//! Zero-allocation parser for Linux NVMe-oF host distributed lease policy
//! tables.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of distributed lease entries stored in a [`HostLeaseTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = [
    "HostNQN",
    "Ctrl",
    "LeaseID",
    "TTLMs",
    "RenewCount",
    "State",
];

/// A single NVMe-oF host distributed lease policy row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostLeaseEntry<'a> {
    /// Host NVMe Qualified Name borrowed from input.
    pub hostnqn: &'a str,
    /// Controller identifier associated with the lease.
    pub ctrl_id: u16,
    /// Distributed lease identifier.
    pub lease_id: u64,
    /// Lease time-to-live duration in milliseconds.
    pub ttl_ms: u32,
    /// Cumulative number of lease renewals.
    pub renew_count: u64,
    /// Current lease policy state token borrowed from input.
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`HostLeaseEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostLeaseTable<'a> {
    entries: [Option<HostLeaseEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for HostLeaseTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> HostLeaseTable<'a> {
    /// Creates an empty [`HostLeaseTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Returns the number of entries in the table.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the table contains no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the entry at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<HostLeaseEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates over all parsed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = HostLeaseEntry<'a>> + '_ {
        self.entries.iter().take(self.len).filter_map(|e| *e)
    }

    /// Finds the first entry matching `hostnqn`.
    #[must_use]
    pub fn find_by_hostnqn(&self, hostnqn: &str) -> Option<HostLeaseEntry<'a>> {
        self.iter().find(|entry| entry.hostnqn == hostnqn)
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<HostLeaseEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<HostLeaseEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `hostnqn`.
    #[must_use]
    pub fn count_by_hostnqn(&self, hostnqn: &str) -> usize {
        self.iter().filter(|entry| entry.hostnqn == hostnqn).count()
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.iter().filter(|entry| entry.ctrl_id == ctrl_id).count()
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.iter().filter(|entry| entry.state == state).count()
    }

    fn push(&mut self, entry: HostLeaseEntry<'a>) -> Result<(), Errno> {
        if self.len >= MAX_ENTRIES {
            return Err(Errno::Eoverflow);
        }
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Eoverflow)?;
        *slot = Some(entry);
        self.len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }
}

fn parse_u16_strict(token: &str) -> Result<u16, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u16>().map_err(|_| Errno::Einval)
}

fn parse_u32_strict(token: &str) -> Result<u32, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u32>().map_err(|_| Errno::Einval)
}

fn parse_u64_strict(token: &str) -> Result<u64, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u64>().map_err(|_| Errno::Einval)
}

fn is_header(tokens: [&str; 6]) -> bool {
    tokens == HEADER_TOKENS
}

fn split_six(line: &str) -> Result<[&str; 6], Errno> {
    let mut iter = line.split_whitespace();
    let t0 = iter.next().ok_or(Errno::Einval)?;
    let t1 = iter.next().ok_or(Errno::Einval)?;
    let t2 = iter.next().ok_or(Errno::Einval)?;
    let t3 = iter.next().ok_or(Errno::Einval)?;
    let t4 = iter.next().ok_or(Errno::Einval)?;
    let t5 = iter.next().ok_or(Errno::Einval)?;
    if iter.next().is_some() {
        return Err(Errno::Einval);
    }
    Ok([t0, t1, t2, t3, t4, t5])
}

/// Parses a Linux NVMe-oF host distributed lease policy table.
///
/// Accepts an optional first-line header of:
/// `HostNQN  Ctrl  LeaseID  TTLMs  RenewCount  State`
///
/// Duplicate or misplaced headers return [`Errno::Einval`].
/// Tables exceeding [`MAX_ENTRIES`] rows return [`Errno::Eoverflow`].
/// Blank lines and CRLF line endings are tolerated.
pub fn parse_host_lease_table<'a>(input: &'a str) -> Result<HostLeaseTable<'a>, Errno> {
    let mut table = HostLeaseTable::new();
    let mut saw_header = false;
    let mut saw_data = false;

    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        let tokens = split_six(line)?;
        if is_header(tokens) {
            if saw_header || saw_data {
                return Err(Errno::Einval);
            }
            saw_header = true;
            continue;
        }

        let [hostnqn, ctrl_tok, lease_tok, ttl_tok, renew_tok, state] = tokens;
        let entry = HostLeaseEntry {
            hostnqn,
            ctrl_id: parse_u16_strict(ctrl_tok)?,
            lease_id: parse_u64_strict(lease_tok)?,
            ttl_ms: parse_u32_strict(ttl_tok)?,
            renew_count: parse_u64_strict(renew_tok)?,
            state,
        };
        table.push(entry)?;
        saw_data = true;
    }

    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_and_rows() {
        let sample = "\
HostNQN                               Ctrl  LeaseID  TTLMs  RenewCount  State
nqn.2024-01.org.ferrux:host0          10    1001     5000   12          active
nqn.2024-01.org.ferrux:host0          11    1002     3000   4           active
nqn.2024-01.org.ferrux:host1          12    1003     1000   9           expired
";
        let table = match parse_host_lease_table(sample) {
            Ok(t) => t,
            Err(err) => {
                assert_eq!(err, Errno::Einval, "unexpected parse failure");
                return;
            }
        };
        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());
        assert_eq!(
            table.find_by_hostnqn("nqn.2024-01.org.ferrux:host0"),
            Some(HostLeaseEntry {
                hostnqn: "nqn.2024-01.org.ferrux:host0",
                ctrl_id: 10,
                lease_id: 1001,
                ttl_ms: 5000,
                renew_count: 12,
                state: "active",
            })
        );
        assert_eq!(table.find_by_ctrl_id(12).map(|e| e.ttl_ms), Some(1000));
        assert_eq!(table.find_by_state("expired").map(|e| e.renew_count), Some(9));
        assert_eq!(table.count_by_hostnqn("nqn.2024-01.org.ferrux:host0"), 2);
        assert_eq!(table.count_by_ctrl_id(10), 1);
        assert_eq!(table.count_by_state("active"), 2);
    }

    #[test]
    fn rejects_duplicate_and_misplaced_headers() {
        let dup = "\
HostNQN  Ctrl  LeaseID  TTLMs  RenewCount  State
HostNQN  Ctrl  LeaseID  TTLMs  RenewCount  State
nqn.2024-01.org.ferrux:host0  10  1001  5000  12  active
";
        assert_eq!(parse_host_lease_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2024-01.org.ferrux:host0  10  1001  5000  12  active
HostNQN  Ctrl  LeaseID  TTLMs  RenewCount  State
";
        assert_eq!(parse_host_lease_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(
            parse_host_lease_table("nqn.host 10 1001 5000 12"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_host_lease_table("nqn.host 10 1001 5000 12 active extra"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_host_lease_table("nqn.host abc 1001 5000 12 active"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_host_lease_table("nqn.host 10 -1 5000 12 active"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_host_lease_table("nqn.host 10 1001 +5000 12 active"),
            Err(Errno::Einval)
        );
    }
}
