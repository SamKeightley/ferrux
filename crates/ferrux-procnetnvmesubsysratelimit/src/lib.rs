//! Zero-allocation parser for Linux NVMe-oF subsystem-level request rate-limit
//! policy tables.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of rate-limit policy entries stored in a [`SubsysRateLimitTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = [
    "SubNQN",
    "Ctrl",
    "OpsPerSec",
    "WindowMs",
    "Throttled",
    "State",
];

/// A single NVMe-oF subsystem-level request rate-limit policy row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysRateLimitEntry<'a> {
    /// Subsystem NVMe Qualified Name borrowed from input.
    pub subnqn: &'a str,
    /// Controller identifier associated with the rate-limit policy.
    pub ctrl_id: u16,
    /// Configured maximum operations per second.
    pub ops_per_sec: u64,
    /// Rate-limit sampling window duration in milliseconds.
    pub window_ms: u32,
    /// Cumulative count of throttled requests.
    pub throttled: u64,
    /// Current rate-limit policy state token borrowed from input.
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`SubsysRateLimitEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysRateLimitTable<'a> {
    entries: [Option<SubsysRateLimitEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for SubsysRateLimitTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SubsysRateLimitTable<'a> {
    /// Creates an empty [`SubsysRateLimitTable`].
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
    pub fn get(&self, index: usize) -> Option<SubsysRateLimitEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates over all parsed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = SubsysRateLimitEntry<'a>> + '_ {
        self.entries.iter().take(self.len).filter_map(|e| *e)
    }

    /// Finds the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<SubsysRateLimitEntry<'a>> {
        self.iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<SubsysRateLimitEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<SubsysRateLimitEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        self.iter().filter(|entry| entry.subnqn == subnqn).count()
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

    fn push(&mut self, entry: SubsysRateLimitEntry<'a>) -> Result<(), Errno> {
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

/// Parses a Linux NVMe-oF subsystem-level request rate-limit policy table.
///
/// Accepts an optional first-line header of:
/// `SubNQN  Ctrl  OpsPerSec  WindowMs  Throttled  State`
///
/// Duplicate or misplaced headers return [`Errno::Einval`].
/// Tables exceeding [`MAX_ENTRIES`] rows return [`Errno::Eoverflow`].
/// Blank lines and CRLF line endings are tolerated.
pub fn parse_subsys_ratelimit_table<'a>(input: &'a str) -> Result<SubsysRateLimitTable<'a>, Errno> {
    let mut table = SubsysRateLimitTable::new();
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

        let [subnqn, ctrl_tok, ops_tok, window_tok, throttled_tok, state] = tokens;
        let entry = SubsysRateLimitEntry {
            subnqn,
            ctrl_id: parse_u16_strict(ctrl_tok)?,
            ops_per_sec: parse_u64_strict(ops_tok)?,
            window_ms: parse_u32_strict(window_tok)?,
            throttled: parse_u64_strict(throttled_tok)?,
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
SubNQN                                Ctrl  OpsPerSec  WindowMs  Throttled  State
nqn.2024-01.org.ferrux:subsys0        10    100000     1000      0          active
nqn.2024-01.org.ferrux:subsys0        11    50000      500       12         active
nqn.2024-01.org.ferrux:subsys1        12    25000      250       340        limited
";
        let table = match parse_subsys_ratelimit_table(sample) {
            Ok(t) => t,
            Err(err) => {
                assert_eq!(err, Errno::Einval, "unexpected parse failure");
                return;
            }
        };
        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());
        assert_eq!(
            table.find_by_subnqn("nqn.2024-01.org.ferrux:subsys0"),
            Some(SubsysRateLimitEntry {
                subnqn: "nqn.2024-01.org.ferrux:subsys0",
                ctrl_id: 10,
                ops_per_sec: 100_000,
                window_ms: 1000,
                throttled: 0,
                state: "active",
            })
        );
        assert_eq!(table.find_by_ctrl_id(12).map(|e| e.window_ms), Some(250));
        assert_eq!(table.find_by_state("limited").map(|e| e.throttled), Some(340));
        assert_eq!(table.count_by_subnqn("nqn.2024-01.org.ferrux:subsys0"), 2);
        assert_eq!(table.count_by_ctrl_id(10), 1);
        assert_eq!(table.count_by_state("active"), 2);
    }

    #[test]
    fn rejects_duplicate_and_misplaced_headers() {
        let dup = "\
SubNQN  Ctrl  OpsPerSec  WindowMs  Throttled  State
SubNQN  Ctrl  OpsPerSec  WindowMs  Throttled  State
nqn.2024-01.org.ferrux:subsys0  10  100000  1000  0  active
";
        assert_eq!(parse_subsys_ratelimit_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2024-01.org.ferrux:subsys0  10  100000  1000  0  active
SubNQN  Ctrl  OpsPerSec  WindowMs  Throttled  State
";
        assert_eq!(parse_subsys_ratelimit_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(
            parse_subsys_ratelimit_table("nqn.test 10 100000 1000 0"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_ratelimit_table("nqn.test 10 100000 1000 0 active extra"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_ratelimit_table("nqn.test abc 100000 1000 0 active"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_ratelimit_table("nqn.test 10 -1 1000 0 active"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_ratelimit_table("nqn.test 10 100000 +1000 0 active"),
            Err(Errno::Einval)
        );
    }
}
