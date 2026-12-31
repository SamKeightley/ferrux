//! Zero-allocation parser for Linux NVMe-oF port-level Command & Feature
//! Lockdown policy tables.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of lockdown policy entries stored in a [`PortLockdownTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = [
    "Port",
    "Ctrl",
    "Scope",
    "OpcodeOrFid",
    "Source",
    "State",
];

/// A single NVMe-oF port-level Command & Feature Lockdown policy row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortLockdownEntry<'a> {
    /// NVMe-oF target port identifier.
    pub port_id: u16,
    /// Controller identifier associated with the lockdown entry.
    pub ctrl_id: u16,
    /// Lockdown scope token (for example, `admin`, `io`, or `feature`) borrowed from input.
    pub scope: &'a str,
    /// Command opcode or feature identifier token (decimal or hex) borrowed from input.
    pub opcode_or_fid: &'a str,
    /// Command source restriction token borrowed from input.
    pub source: &'a str,
    /// Current lockdown policy state token borrowed from input.
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`PortLockdownEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortLockdownTable<'a> {
    entries: [Option<PortLockdownEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for PortLockdownTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> PortLockdownTable<'a> {
    /// Creates an empty [`PortLockdownTable`].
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
    pub fn get(&self, index: usize) -> Option<PortLockdownEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates over all parsed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = PortLockdownEntry<'a>> + '_ {
        self.entries.iter().take(self.len).filter_map(|e| *e)
    }

    /// Finds the first entry matching `port_id`.
    #[must_use]
    pub fn find_by_port_id(&self, port_id: u16) -> Option<PortLockdownEntry<'a>> {
        self.iter().find(|entry| entry.port_id == port_id)
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<PortLockdownEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<PortLockdownEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `port_id`.
    #[must_use]
    pub fn count_by_port_id(&self, port_id: u16) -> usize {
        self.iter().filter(|entry| entry.port_id == port_id).count()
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

    fn push(&mut self, entry: PortLockdownEntry<'a>) -> Result<(), Errno> {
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

/// Parses a Linux NVMe-oF port-level Command & Feature Lockdown policy table.
///
/// Accepts an optional first-line header of:
/// `Port  Ctrl  Scope  OpcodeOrFid  Source  State`
///
/// Duplicate or misplaced headers return [`Errno::Einval`].
/// Tables exceeding [`MAX_ENTRIES`] rows return [`Errno::Eoverflow`].
/// Blank lines and CRLF line endings are tolerated.
pub fn parse_port_lockdown_table<'a>(input: &'a str) -> Result<PortLockdownTable<'a>, Errno> {
    let mut table = PortLockdownTable::new();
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

        let [port_tok, ctrl_tok, scope, opcode_or_fid, source, state] = tokens;
        let entry = PortLockdownEntry {
            port_id: parse_u16_strict(port_tok)?,
            ctrl_id: parse_u16_strict(ctrl_tok)?,
            scope,
            opcode_or_fid,
            source,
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
Port  Ctrl  Scope    OpcodeOrFid  Source   State
1     10    admin    0x80         inband   locked
1     11    feature  0x07         all      locked
2     12    io       0x04         oob      unlocked
";
        let table = match parse_port_lockdown_table(sample) {
            Ok(t) => t,
            Err(err) => {
                assert_eq!(err, Errno::Einval, "unexpected parse failure");
                return;
            }
        };
        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());
        assert_eq!(
            table.find_by_port_id(1),
            Some(PortLockdownEntry {
                port_id: 1,
                ctrl_id: 10,
                scope: "admin",
                opcode_or_fid: "0x80",
                source: "inband",
                state: "locked",
            })
        );
        assert_eq!(table.find_by_ctrl_id(12).map(|e| e.scope), Some("io"));
        assert_eq!(
            table.find_by_state("unlocked").map(|e| e.opcode_or_fid),
            Some("0x04")
        );
        assert_eq!(table.count_by_port_id(1), 2);
        assert_eq!(table.count_by_ctrl_id(10), 1);
        assert_eq!(table.count_by_state("locked"), 2);
    }

    #[test]
    fn rejects_duplicate_and_misplaced_headers() {
        let dup = "\
Port  Ctrl  Scope  OpcodeOrFid  Source  State
Port  Ctrl  Scope  OpcodeOrFid  Source  State
1     10    admin  0x80         inband  locked
";
        assert_eq!(parse_port_lockdown_table(dup), Err(Errno::Einval));

        let misplaced = "\
1     10    admin  0x80         inband  locked
Port  Ctrl  Scope  OpcodeOrFid  Source  State
";
        assert_eq!(parse_port_lockdown_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(
            parse_port_lockdown_table("1 10 admin 0x80 inband"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_port_lockdown_table("1 10 admin 0x80 inband locked extra"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_port_lockdown_table("abc 10 admin 0x80 inband locked"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_port_lockdown_table("1 +10 admin 0x80 inband locked"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_port_lockdown_table("70000 10 admin 0x80 inband locked"),
            Err(Errno::Einval)
        );
    }
}
