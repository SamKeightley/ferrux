//! Zero-allocation parser for Linux NVMe-oF controller admin command audit
//! policy tables.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of audit policy entries stored in a [`CtrlAuditTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = [
    "Ctrl",
    "EventMask",
    "DropCount",
    "RingDepth",
    "LastSeq",
    "State",
];

/// A single NVMe-oF controller admin command audit policy row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlAuditEntry<'a> {
    /// Controller identifier associated with the audit policy.
    pub ctrl_id: u16,
    /// Event mask token (for example, `0x00ff`) borrowed from input.
    pub event_mask: &'a str,
    /// Number of dropped audit events.
    pub drop_count: u64,
    /// Configured audit ring depth.
    pub ring_depth: u32,
    /// Sequence number of the last recorded audit event.
    pub last_seq: u64,
    /// Current audit policy state token borrowed from input.
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`CtrlAuditEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlAuditTable<'a> {
    entries: [Option<CtrlAuditEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for CtrlAuditTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> CtrlAuditTable<'a> {
    /// Creates an empty [`CtrlAuditTable`].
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
    pub fn get(&self, index: usize) -> Option<CtrlAuditEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates over all parsed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = CtrlAuditEntry<'a>> + '_ {
        self.entries.iter().take(self.len).filter_map(|e| *e)
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<CtrlAuditEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Finds the first entry matching `event_mask`.
    #[must_use]
    pub fn find_by_event_mask(&self, event_mask: &str) -> Option<CtrlAuditEntry<'a>> {
        self.iter().find(|entry| entry.event_mask == event_mask)
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<CtrlAuditEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.iter().filter(|entry| entry.ctrl_id == ctrl_id).count()
    }

    /// Counts entries matching `event_mask`.
    #[must_use]
    pub fn count_by_event_mask(&self, event_mask: &str) -> usize {
        self.iter()
            .filter(|entry| entry.event_mask == event_mask)
            .count()
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.iter().filter(|entry| entry.state == state).count()
    }

    fn push(&mut self, entry: CtrlAuditEntry<'a>) -> Result<(), Errno> {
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

/// Parses a Linux NVMe-oF controller admin command audit policy table.
///
/// Accepts an optional first-line header of:
/// `Ctrl  EventMask  DropCount  RingDepth  LastSeq  State`
///
/// Duplicate or misplaced headers return [`Errno::Einval`].
/// Tables exceeding [`MAX_ENTRIES`] rows return [`Errno::Eoverflow`].
/// Blank lines and CRLF line endings are tolerated.
pub fn parse_ctrl_audit_table<'a>(input: &'a str) -> Result<CtrlAuditTable<'a>, Errno> {
    let mut table = CtrlAuditTable::new();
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

        let [ctrl_tok, event_mask, drop_tok, ring_tok, last_seq_tok, state] = tokens;
        let entry = CtrlAuditEntry {
            ctrl_id: parse_u16_strict(ctrl_tok)?,
            event_mask,
            drop_count: parse_u64_strict(drop_tok)?,
            ring_depth: parse_u32_strict(ring_tok)?,
            last_seq: parse_u64_strict(last_seq_tok)?,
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
Ctrl  EventMask  DropCount  RingDepth  LastSeq  State
10    0x00ff     0          1024       5001     active
10    0x003f     4          512        5009     active
12    0x000f     12         256        4200     paused
";
        let table = match parse_ctrl_audit_table(sample) {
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
            Some(CtrlAuditEntry {
                ctrl_id: 10,
                event_mask: "0x00ff",
                drop_count: 0,
                ring_depth: 1024,
                last_seq: 5001,
                state: "active",
            })
        );
        assert_eq!(
            table.find_by_event_mask("0x000f").map(|e| e.last_seq),
            Some(4200)
        );
        assert_eq!(
            table.find_by_state("paused").map(|e| e.drop_count),
            Some(12)
        );
        assert_eq!(table.count_by_ctrl_id(10), 2);
        assert_eq!(table.count_by_event_mask("0x00ff"), 1);
        assert_eq!(table.count_by_state("active"), 2);
    }

    #[test]
    fn rejects_duplicate_and_misplaced_headers() {
        let dup = "\
Ctrl  EventMask  DropCount  RingDepth  LastSeq  State
Ctrl  EventMask  DropCount  RingDepth  LastSeq  State
10  0x00ff  0  1024  5001  active
";
        assert_eq!(parse_ctrl_audit_table(dup), Err(Errno::Einval));

        let misplaced = "\
10  0x00ff  0  1024  5001  active
Ctrl  EventMask  DropCount  RingDepth  LastSeq  State
";
        assert_eq!(parse_ctrl_audit_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(
            parse_ctrl_audit_table("10 0x00ff 0 1024 5001"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_audit_table("10 0x00ff 0 1024 5001 active extra"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_audit_table("abc 0x00ff 0 1024 5001 active"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_audit_table("10 0x00ff -1 1024 5001 active"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_audit_table("10 0x00ff 0 1024 +5001 active"),
            Err(Errno::Einval)
        );
    }
}
