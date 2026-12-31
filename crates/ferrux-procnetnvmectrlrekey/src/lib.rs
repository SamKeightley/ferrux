//! Zero-allocation parser for Linux NVMe-oF controller TLS/DH-HMAC-CHAP
//! key-rotation (rekey) policy tables.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of rekey policy entries stored in a [`CtrlRekeyTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = [
    "Ctrl",
    "KeyGen",
    "IntervalSec",
    "LastRekeySec",
    "FailCount",
    "State",
];

/// A single NVMe-oF controller key-rotation (rekey) policy row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlRekeyEntry<'a> {
    /// Controller identifier associated with the policy.
    pub ctrl_id: u16,
    /// Active key generation counter.
    pub key_gen: u64,
    /// Configured key-rotation interval in seconds.
    pub interval_sec: u64,
    /// Timestamp/elapsed seconds of the last key rotation.
    pub last_rekey_sec: u64,
    /// Number of failed key-rotation attempts.
    pub fail_count: u64,
    /// Current rekey policy state token borrowed from input.
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`CtrlRekeyEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlRekeyTable<'a> {
    entries: [Option<CtrlRekeyEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for CtrlRekeyTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> CtrlRekeyTable<'a> {
    /// Creates an empty [`CtrlRekeyTable`].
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
    pub fn get(&self, index: usize) -> Option<CtrlRekeyEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates over all parsed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = CtrlRekeyEntry<'a>> + '_ {
        self.entries.iter().take(self.len).filter_map(|e| *e)
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<CtrlRekeyEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Finds the first entry matching `key_gen`.
    #[must_use]
    pub fn find_by_key_gen(&self, key_gen: u64) -> Option<CtrlRekeyEntry<'a>> {
        self.iter().find(|entry| entry.key_gen == key_gen)
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<CtrlRekeyEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.iter().filter(|entry| entry.ctrl_id == ctrl_id).count()
    }

    /// Counts entries matching `key_gen`.
    #[must_use]
    pub fn count_by_key_gen(&self, key_gen: u64) -> usize {
        self.iter().filter(|entry| entry.key_gen == key_gen).count()
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.iter().filter(|entry| entry.state == state).count()
    }

    fn push(&mut self, entry: CtrlRekeyEntry<'a>) -> Result<(), Errno> {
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

/// Parses a Linux NVMe-oF controller key-rotation (rekey) policy table.
///
/// Accepts an optional first-line header of:
/// `Ctrl  KeyGen  IntervalSec  LastRekeySec  FailCount  State`
///
/// Duplicate or misplaced headers return [`Errno::Einval`].
/// Tables exceeding [`MAX_ENTRIES`] rows return [`Errno::Eoverflow`].
/// Blank lines and CRLF line endings are tolerated.
pub fn parse_ctrl_rekey_table<'a>(input: &'a str) -> Result<CtrlRekeyTable<'a>, Errno> {
    let mut table = CtrlRekeyTable::new();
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

        let [ctrl_tok, key_gen_tok, interval_tok, last_tok, fail_tok, state] = tokens;
        let entry = CtrlRekeyEntry {
            ctrl_id: parse_u16_strict(ctrl_tok)?,
            key_gen: parse_u64_strict(key_gen_tok)?,
            interval_sec: parse_u64_strict(interval_tok)?,
            last_rekey_sec: parse_u64_strict(last_tok)?,
            fail_count: parse_u64_strict(fail_tok)?,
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
Ctrl  KeyGen  IntervalSec  LastRekeySec  FailCount  State
10    3       3600         1200          0          active
10    4       1800         1790          1          pending
12    1       86400        0             2          failed
";
        let table = match parse_ctrl_rekey_table(sample) {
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
            Some(CtrlRekeyEntry {
                ctrl_id: 10,
                key_gen: 3,
                interval_sec: 3600,
                last_rekey_sec: 1200,
                fail_count: 0,
                state: "active",
            })
        );
        assert_eq!(table.find_by_key_gen(1).map(|e| e.fail_count), Some(2));
        assert_eq!(table.find_by_state("pending").map(|e| e.key_gen), Some(4));
        assert_eq!(table.count_by_ctrl_id(10), 2);
        assert_eq!(table.count_by_key_gen(3), 1);
        assert_eq!(table.count_by_state("failed"), 1);
    }

    #[test]
    fn rejects_duplicate_and_misplaced_headers() {
        let dup = "\
Ctrl  KeyGen  IntervalSec  LastRekeySec  FailCount  State
Ctrl  KeyGen  IntervalSec  LastRekeySec  FailCount  State
10    3       3600         1200          0          active
";
        assert_eq!(parse_ctrl_rekey_table(dup), Err(Errno::Einval));

        let misplaced = "\
10    3       3600         1200          0          active
Ctrl  KeyGen  IntervalSec  LastRekeySec  FailCount  State
";
        assert_eq!(parse_ctrl_rekey_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(
            parse_ctrl_rekey_table("10 3 3600 1200 0"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_rekey_table("10 3 3600 1200 0 active extra"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_rekey_table("abc 3 3600 1200 0 active"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_rekey_table("10 +3 3600 1200 0 active"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_rekey_table("70000 3 3600 1200 0 active"),
            Err(Errno::Einval)
        );
    }
}
