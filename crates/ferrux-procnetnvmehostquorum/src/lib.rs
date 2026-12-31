//! Zero-allocation parser for Linux NVMe-oF host quorum membership policy
//! tables.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of quorum membership entries stored in a [`HostQuorumTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = [
    "HostNQN",
    "Ctrl",
    "Term",
    "Votes",
    "TotalMembers",
    "State",
];

/// A single NVMe-oF host quorum membership policy row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostQuorumEntry<'a> {
    /// Host NVMe Qualified Name borrowed from input.
    pub hostnqn: &'a str,
    /// Controller identifier associated with the quorum entry.
    pub ctrl_id: u16,
    /// Current quorum election term.
    pub term: u64,
    /// Number of votes recorded in the current term.
    pub votes: u32,
    /// Total number of voting members in the quorum group.
    pub total_members: u32,
    /// Current quorum policy state token borrowed from input.
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`HostQuorumEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostQuorumTable<'a> {
    entries: [Option<HostQuorumEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for HostQuorumTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> HostQuorumTable<'a> {
    /// Creates an empty [`HostQuorumTable`].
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
    pub fn get(&self, index: usize) -> Option<HostQuorumEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates over all parsed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = HostQuorumEntry<'a>> + '_ {
        self.entries.iter().take(self.len).filter_map(|e| *e)
    }

    /// Finds the first entry matching `hostnqn`.
    #[must_use]
    pub fn find_by_hostnqn(&self, hostnqn: &str) -> Option<HostQuorumEntry<'a>> {
        self.iter().find(|entry| entry.hostnqn == hostnqn)
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<HostQuorumEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<HostQuorumEntry<'a>> {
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

    fn push(&mut self, entry: HostQuorumEntry<'a>) -> Result<(), Errno> {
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

/// Parses a Linux NVMe-oF host quorum membership policy table.
///
/// Accepts an optional first-line header of:
/// `HostNQN  Ctrl  Term  Votes  TotalMembers  State`
///
/// Duplicate or misplaced headers return [`Errno::Einval`].
/// Tables exceeding [`MAX_ENTRIES`] rows return [`Errno::Eoverflow`].
/// Blank lines and CRLF line endings are tolerated.
pub fn parse_host_quorum_table<'a>(input: &'a str) -> Result<HostQuorumTable<'a>, Errno> {
    let mut table = HostQuorumTable::new();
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

        let [hostnqn, ctrl_tok, term_tok, votes_tok, total_tok, state] = tokens;
        let entry = HostQuorumEntry {
            hostnqn,
            ctrl_id: parse_u16_strict(ctrl_tok)?,
            term: parse_u64_strict(term_tok)?,
            votes: parse_u32_strict(votes_tok)?,
            total_members: parse_u32_strict(total_tok)?,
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
HostNQN                               Ctrl  Term  Votes  TotalMembers  State
nqn.2024-01.org.ferrux:host0          10    42    3      5             quorate
nqn.2024-01.org.ferrux:host0          11    42    3      5             quorate
nqn.2024-01.org.ferrux:host1          12    43    2      5             degraded
";
        let table = match parse_host_quorum_table(sample) {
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
            Some(HostQuorumEntry {
                hostnqn: "nqn.2024-01.org.ferrux:host0",
                ctrl_id: 10,
                term: 42,
                votes: 3,
                total_members: 5,
                state: "quorate",
            })
        );
        assert_eq!(table.find_by_ctrl_id(12).map(|e| e.votes), Some(2));
        assert_eq!(
            table.find_by_state("degraded").map(|e| e.total_members),
            Some(5)
        );
        assert_eq!(table.count_by_hostnqn("nqn.2024-01.org.ferrux:host0"), 2);
        assert_eq!(table.count_by_ctrl_id(10), 1);
        assert_eq!(table.count_by_state("quorate"), 2);
    }

    #[test]
    fn rejects_duplicate_and_misplaced_headers() {
        let dup = "\
HostNQN  Ctrl  Term  Votes  TotalMembers  State
HostNQN  Ctrl  Term  Votes  TotalMembers  State
nqn.2024-01.org.ferrux:host0  10  42  3  5  quorate
";
        assert_eq!(parse_host_quorum_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2024-01.org.ferrux:host0  10  42  3  5  quorate
HostNQN  Ctrl  Term  Votes  TotalMembers  State
";
        assert_eq!(parse_host_quorum_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(
            parse_host_quorum_table("nqn.host 10 42 3 5"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_host_quorum_table("nqn.host 10 42 3 5 quorate extra"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_host_quorum_table("nqn.host abc 42 3 5 quorate"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_host_quorum_table("nqn.host 10 -1 3 5 quorate"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_host_quorum_table("nqn.host 10 42 +3 5 quorate"),
            Err(Errno::Einval)
        );
    }
}
