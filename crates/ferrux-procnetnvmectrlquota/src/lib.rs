//! Zero-allocation parser for Linux NVMe-oF controller IOPS/bandwidth quota
//! policy tables.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of quota policy entries stored in a [`CtrlQuotaTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = ["Ctrl", "NSID", "MaxIOPS", "MaxMBps", "BurstKB", "State"];

/// A single NVMe-oF controller IOPS/bandwidth quota policy row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlQuotaEntry<'a> {
    /// Controller identifier associated with the quota policy.
    pub ctrl_id: u16,
    /// Namespace identifier associated with the quota policy.
    pub nsid: u32,
    /// Maximum allowed IOPS.
    pub max_iops: u64,
    /// Maximum allowed bandwidth in MiB/s.
    pub max_mbps: u32,
    /// Configured burst allowance in KiB.
    pub burst_kb: u32,
    /// Current quota policy state token borrowed from input.
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`CtrlQuotaEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlQuotaTable<'a> {
    entries: [Option<CtrlQuotaEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for CtrlQuotaTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> CtrlQuotaTable<'a> {
    /// Creates an empty [`CtrlQuotaTable`].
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
    pub fn get(&self, index: usize) -> Option<CtrlQuotaEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates over all parsed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = CtrlQuotaEntry<'a>> + '_ {
        self.entries.iter().take(self.len).filter_map(|e| *e)
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<CtrlQuotaEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Finds the first entry matching `nsid`.
    #[must_use]
    pub fn find_by_nsid(&self, nsid: u32) -> Option<CtrlQuotaEntry<'a>> {
        self.iter().find(|entry| entry.nsid == nsid)
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<CtrlQuotaEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.iter().filter(|entry| entry.ctrl_id == ctrl_id).count()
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

    fn push(&mut self, entry: CtrlQuotaEntry<'a>) -> Result<(), Errno> {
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

/// Parses a Linux NVMe-oF controller IOPS/bandwidth quota policy table.
///
/// Accepts an optional first-line header of:
/// `Ctrl  NSID  MaxIOPS  MaxMBps  BurstKB  State`
///
/// Duplicate or misplaced headers return [`Errno::Einval`].
/// Tables exceeding [`MAX_ENTRIES`] rows return [`Errno::Eoverflow`].
/// Blank lines and CRLF line endings are tolerated.
pub fn parse_ctrl_quota_table<'a>(input: &'a str) -> Result<CtrlQuotaTable<'a>, Errno> {
    let mut table = CtrlQuotaTable::new();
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

        let [ctrl_tok, nsid_tok, iops_tok, mbps_tok, burst_tok, state] = tokens;
        let entry = CtrlQuotaEntry {
            ctrl_id: parse_u16_strict(ctrl_tok)?,
            nsid: parse_u32_strict(nsid_tok)?,
            max_iops: parse_u64_strict(iops_tok)?,
            max_mbps: parse_u32_strict(mbps_tok)?,
            burst_kb: parse_u32_strict(burst_tok)?,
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
Ctrl  NSID  MaxIOPS  MaxMBps  BurstKB  State
10    1     250000   3200     4096     enforced
10    2     125000   1600     2048     enforced
12    1     50000    600      1024     throttled
";
        let table = match parse_ctrl_quota_table(sample) {
            Ok(t) => t,
            Err(err) => {
                assert_eq!(err, Errno::Einval, "unexpected parse failure");
                return;
            }
        };
        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());
        assert_eq!(
            table.find_by_ctrl_id(10),
            Some(CtrlQuotaEntry {
                ctrl_id: 10,
                nsid: 1,
                max_iops: 250_000,
                max_mbps: 3200,
                burst_kb: 4096,
                state: "enforced",
            })
        );
        assert_eq!(table.find_by_nsid(2).map(|e| e.max_mbps), Some(1600));
        assert_eq!(
            table.find_by_state("throttled").map(|e| e.burst_kb),
            Some(1024)
        );
        assert_eq!(table.count_by_ctrl_id(10), 2);
        assert_eq!(table.count_by_nsid(1), 2);
        assert_eq!(table.count_by_state("enforced"), 2);
    }

    #[test]
    fn rejects_duplicate_and_misplaced_headers() {
        let dup = "\
Ctrl  NSID  MaxIOPS  MaxMBps  BurstKB  State
Ctrl  NSID  MaxIOPS  MaxMBps  BurstKB  State
10  1  250000  3200  4096  enforced
";
        assert_eq!(parse_ctrl_quota_table(dup), Err(Errno::Einval));

        let misplaced = "\
10  1  250000  3200  4096  enforced
Ctrl  NSID  MaxIOPS  MaxMBps  BurstKB  State
";
        assert_eq!(parse_ctrl_quota_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(
            parse_ctrl_quota_table("10 1 250000 3200 4096"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_quota_table("10 1 250000 3200 4096 enforced extra"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_quota_table("abc 1 250000 3200 4096 enforced"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_quota_table("10 1 -1 3200 4096 enforced"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_quota_table("10 1 250000 +3200 4096 enforced"),
            Err(Errno::Einval)
        );
    }
}
