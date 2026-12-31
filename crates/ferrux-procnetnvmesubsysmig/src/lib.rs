//! Zero-allocation parser for Linux NVMe-oF subsystem-level controller
//! live-migration policy tables.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of migration entries stored in a [`SubsysMigTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = ["SubNQN", "Ctrl", "MigId", "SrcCtrl", "DstCtrl", "State"];

/// A single NVMe-oF subsystem-level controller live-migration policy row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysMigEntry<'a> {
    /// Subsystem NVMe Qualified Name borrowed from input.
    pub subnqn: &'a str,
    /// Controller identifier associated with the migration.
    pub ctrl_id: u16,
    /// Live-migration operation identifier.
    pub mig_id: u64,
    /// Source controller identifier.
    pub src_cntlid: u16,
    /// Destination controller identifier.
    pub dst_cntlid: u16,
    /// Current migration state token borrowed from input.
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`SubsysMigEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysMigTable<'a> {
    entries: [Option<SubsysMigEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for SubsysMigTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SubsysMigTable<'a> {
    /// Creates an empty [`SubsysMigTable`].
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
    pub fn get(&self, index: usize) -> Option<SubsysMigEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates over all parsed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = SubsysMigEntry<'a>> + '_ {
        self.entries.iter().take(self.len).filter_map(|e| *e)
    }

    /// Finds the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<SubsysMigEntry<'a>> {
        self.iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<SubsysMigEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<SubsysMigEntry<'a>> {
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

    fn push(&mut self, entry: SubsysMigEntry<'a>) -> Result<(), Errno> {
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

/// Parses a Linux NVMe-oF subsystem-level controller live-migration policy table.
///
/// Accepts an optional first-line header of:
/// `SubNQN  Ctrl  MigId  SrcCtrl  DstCtrl  State`
///
/// Duplicate or misplaced headers return [`Errno::Einval`].
/// Tables exceeding [`MAX_ENTRIES`] rows return [`Errno::Eoverflow`].
/// Blank lines and CRLF line endings are tolerated.
pub fn parse_subsys_mig_table<'a>(input: &'a str) -> Result<SubsysMigTable<'a>, Errno> {
    let mut table = SubsysMigTable::new();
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

        let [subnqn, ctrl_tok, mig_tok, src_tok, dst_tok, state] = tokens;
        let entry = SubsysMigEntry {
            subnqn,
            ctrl_id: parse_u16_strict(ctrl_tok)?,
            mig_id: parse_u64_strict(mig_tok)?,
            src_cntlid: parse_u16_strict(src_tok)?,
            dst_cntlid: parse_u16_strict(dst_tok)?,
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
SubNQN                                 Ctrl  MigId  SrcCtrl  DstCtrl  State
nqn.2026-12.io.ferrux:subsys-a         10    1001   10       20       migrating
nqn.2026-12.io.ferrux:subsys-a         11    1002   11       21       completed
nqn.2026-12.io.ferrux:subsys-b         12    1003   12       22       failed
";
        let table = match parse_subsys_mig_table(sample) {
            Ok(t) => t,
            Err(err) => {
                assert_eq!(err, Errno::Einval, "unexpected parse failure");
                return;
            }
        };
        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());
        assert_eq!(
            table.find_by_subnqn("nqn.2026-12.io.ferrux:subsys-a"),
            Some(SubsysMigEntry {
                subnqn: "nqn.2026-12.io.ferrux:subsys-a",
                ctrl_id: 10,
                mig_id: 1001,
                src_cntlid: 10,
                dst_cntlid: 20,
                state: "migrating",
            })
        );
        assert_eq!(table.find_by_ctrl_id(12).map(|e| e.mig_id), Some(1003));
        assert_eq!(table.find_by_state("completed").map(|e| e.ctrl_id), Some(11));
        assert_eq!(table.count_by_subnqn("nqn.2026-12.io.ferrux:subsys-a"), 2);
        assert_eq!(table.count_by_ctrl_id(10), 1);
        assert_eq!(table.count_by_state("failed"), 1);
    }

    #[test]
    fn rejects_duplicate_and_misplaced_headers() {
        let dup = "\
SubNQN  Ctrl  MigId  SrcCtrl  DstCtrl  State
SubNQN  Ctrl  MigId  SrcCtrl  DstCtrl  State
nqn.2026-12.io.ferrux:subsys-a  10  1001  10  20  migrating
";
        assert_eq!(parse_subsys_mig_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2026-12.io.ferrux:subsys-a  10  1001  10  20  migrating
SubNQN  Ctrl  MigId  SrcCtrl  DstCtrl  State
";
        assert_eq!(parse_subsys_mig_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(
            parse_subsys_mig_table("nqn.test:a 10 1001 10 20"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_mig_table("nqn.test:a 10 1001 10 20 migrating extra"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_mig_table("nqn.test:a abc 1001 10 20 migrating"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_mig_table("nqn.test:a +10 1001 10 20 migrating"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_mig_table("nqn.test:a 70000 1001 10 20 migrating"),
            Err(Errno::Einval)
        );
    }
}
