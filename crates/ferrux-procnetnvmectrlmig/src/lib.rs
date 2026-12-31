//! Zero-allocation parser for Linux NVMe-oF controller live-migration
//! tables.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of migration entries stored in a [`CtrlMigTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = ["Ctrl", "MigId", "SrcCtrl", "DstCtrl", "DirtyPages", "State"];

/// A single NVMe-oF controller live-migration row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlMigEntry<'a> {
    /// Controller identifier associated with the migration.
    pub ctrl_id: u16,
    /// Live-migration operation identifier.
    pub mig_id: u64,
    /// Source controller identifier.
    pub src_cntlid: u16,
    /// Destination controller identifier.
    pub dst_cntlid: u16,
    /// Number of dirty memory pages tracked for this migration.
    pub dirty_pages: u64,
    /// Current migration state token borrowed from input.
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`CtrlMigEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlMigTable<'a> {
    entries: [Option<CtrlMigEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for CtrlMigTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> CtrlMigTable<'a> {
    /// Creates an empty [`CtrlMigTable`].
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
    pub fn get(&self, index: usize) -> Option<CtrlMigEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates over all parsed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = CtrlMigEntry<'a>> + '_ {
        self.entries.iter().take(self.len).filter_map(|e| *e)
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<CtrlMigEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Finds the first entry matching `mig_id`.
    #[must_use]
    pub fn find_by_mig_id(&self, mig_id: u64) -> Option<CtrlMigEntry<'a>> {
        self.iter().find(|entry| entry.mig_id == mig_id)
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<CtrlMigEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.iter().filter(|entry| entry.ctrl_id == ctrl_id).count()
    }

    /// Counts entries matching `mig_id`.
    #[must_use]
    pub fn count_by_mig_id(&self, mig_id: u64) -> usize {
        self.iter().filter(|entry| entry.mig_id == mig_id).count()
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.iter().filter(|entry| entry.state == state).count()
    }

    fn push(&mut self, entry: CtrlMigEntry<'a>) -> Result<(), Errno> {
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

/// Parses a Linux NVMe-oF controller live-migration table.
///
/// Accepts an optional first-line header of:
/// `Ctrl  MigId  SrcCtrl  DstCtrl  DirtyPages  State`
///
/// Duplicate or misplaced headers return [`Errno::Einval`].
/// Tables exceeding [`MAX_ENTRIES`] rows return [`Errno::Eoverflow`].
/// Blank lines and CRLF line endings are tolerated.
pub fn parse_ctrl_mig_table<'a>(input: &'a str) -> Result<CtrlMigTable<'a>, Errno> {
    let mut table = CtrlMigTable::new();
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

        let [ctrl_tok, mig_tok, src_tok, dst_tok, dirty_tok, state] = tokens;
        let entry = CtrlMigEntry {
            ctrl_id: parse_u16_strict(ctrl_tok)?,
            mig_id: parse_u64_strict(mig_tok)?,
            src_cntlid: parse_u16_strict(src_tok)?,
            dst_cntlid: parse_u16_strict(dst_tok)?,
            dirty_pages: parse_u64_strict(dirty_tok)?,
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
Ctrl  MigId  SrcCtrl  DstCtrl  DirtyPages  State
10    1001   10       20       512         migrating
10    1002   10       21       0           completed
12    1003   12       22       128         failed
";
        let table = match parse_ctrl_mig_table(sample) {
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
            Some(CtrlMigEntry {
                ctrl_id: 10,
                mig_id: 1001,
                src_cntlid: 10,
                dst_cntlid: 20,
                dirty_pages: 512,
                state: "migrating",
            })
        );
        assert_eq!(table.find_by_mig_id(1003).map(|e| e.dirty_pages), Some(128));
        assert_eq!(table.find_by_state("completed").map(|e| e.mig_id), Some(1002));
        assert_eq!(table.count_by_ctrl_id(10), 2);
        assert_eq!(table.count_by_mig_id(1001), 1);
        assert_eq!(table.count_by_state("failed"), 1);
    }

    #[test]
    fn rejects_duplicate_and_misplaced_headers() {
        let dup = "\
Ctrl  MigId  SrcCtrl  DstCtrl  DirtyPages  State
Ctrl  MigId  SrcCtrl  DstCtrl  DirtyPages  State
10    1001   10       20       512         migrating
";
        assert_eq!(parse_ctrl_mig_table(dup), Err(Errno::Einval));

        let misplaced = "\
10    1001   10       20       512         migrating
Ctrl  MigId  SrcCtrl  DstCtrl  DirtyPages  State
";
        assert_eq!(parse_ctrl_mig_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(parse_ctrl_mig_table("10 1001 10 20 512"), Err(Errno::Einval));
        assert_eq!(
            parse_ctrl_mig_table("10 1001 10 20 512 migrating extra"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_mig_table("abc 1001 10 20 512 migrating"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_mig_table("10 1001 10 20 +512 migrating"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_ctrl_mig_table("70000 1001 10 20 512 migrating"),
            Err(Errno::Einval)
        );
    }
}
