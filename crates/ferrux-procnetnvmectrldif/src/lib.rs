#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation parser for Linux NVMe-oF controller
//! end-to-end data integrity / protection information (DIF/PI) tables.
//!
//! Supported row format:
//! `ctrl_id nsid pi_type meta_bytes pi_loc state`
//!
//! Optional first non-empty line header:
//! `Ctrl  NSID  PiType  MetaBytes  PiLoc  State`

use ferrux_types::Errno;

/// Maximum number of controller DIF/PI entries stored in a table.
pub const MAX_ENTRIES: usize = 64;

/// A single parsed NVMe-oF controller DIF/PI entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlDifEntry<'a> {
    /// Controller identifier.
    pub ctrl_id: u32,
    /// Namespace identifier.
    pub nsid: u32,
    /// Protection information type token (e.g. `type1`, `type2`, `type3`, `none`).
    pub pi_type: &'a str,
    /// Metadata size in bytes per logical block.
    pub meta_bytes: u32,
    /// Protection information location within metadata (e.g. `first`, `last`, `none`).
    pub pi_loc: &'a str,
    /// Current DIF/PI state token (e.g. `enabled`, `disabled`, `error`).
    pub state: &'a str,
}

impl<'a> CtrlDifEntry<'a> {
    const EMPTY: Self = Self {
        ctrl_id: 0,
        nsid: 0,
        pi_type: "",
        meta_bytes: 0,
        pi_loc: "",
        state: "",
    };
}

/// Fixed-capacity table of parsed NVMe-oF controller DIF/PI entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlDifTable<'a> {
    entries: [CtrlDifEntry<'a>; MAX_ENTRIES],
    len: usize,
    has_header: bool,
}

impl<'a> Default for CtrlDifTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> CtrlDifTable<'a> {
    /// Creates an empty controller DIF/PI table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [CtrlDifEntry::EMPTY; MAX_ENTRIES],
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
    pub fn as_slice(&self) -> &[CtrlDifEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the populated entries.
    pub fn iter(&self) -> core::slice::Iter<'_, CtrlDifEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the entry at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&CtrlDifEntry<'a>> {
        self.as_slice().get(index)
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u32) -> Option<&CtrlDifEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u32) -> usize {
        self.iter()
            .filter(|entry| entry.ctrl_id == ctrl_id)
            .count()
    }

    /// Finds the first entry matching `nsid`.
    #[must_use]
    pub fn find_by_nsid(&self, nsid: u32) -> Option<&CtrlDifEntry<'a>> {
        self.iter().find(|entry| entry.nsid == nsid)
    }

    /// Counts entries matching `nsid`.
    #[must_use]
    pub fn count_by_nsid(&self, nsid: u32) -> usize {
        self.iter().filter(|entry| entry.nsid == nsid).count()
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&CtrlDifEntry<'a>> {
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
            Some("Ctrl"),
            Some("NSID"),
            Some("PiType"),
            Some("MetaBytes"),
            Some("PiLoc"),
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

fn parse_entry(line: &str) -> Result<CtrlDifEntry<'_>, Errno> {
    let mut parts = line.split_ascii_whitespace();
    let ctrl_tok = parts.next().ok_or(Errno::Einval)?;
    let nsid_tok = parts.next().ok_or(Errno::Einval)?;
    let pi_type = parts.next().ok_or(Errno::Einval)?;
    let meta_tok = parts.next().ok_or(Errno::Einval)?;
    let pi_loc = parts.next().ok_or(Errno::Einval)?;
    let state = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }

    let ctrl_id = parse_u32_decimal(ctrl_tok)?;
    let nsid = parse_u32_decimal(nsid_tok)?;
    let meta_bytes = parse_u32_decimal(meta_tok)?;

    Ok(CtrlDifEntry {
        ctrl_id,
        nsid,
        pi_type,
        meta_bytes,
        pi_loc,
        state,
    })
}

/// Parses a Linux NVMe-oF controller DIF/PI table.
///
/// Blank lines and CRLF line endings are tolerated. An optional first
/// non-empty header line (`Ctrl  NSID  PiType  MetaBytes  PiLoc  State`) is
/// accepted; duplicate or misplaced headers return [`Errno::Einval`].
/// Inputs with more than [`MAX_ENTRIES`] data rows return [`Errno::Eoverflow`].
pub fn parse_ctrl_dif_table<'a>(input: &'a str) -> Result<CtrlDifTable<'a>, Errno> {
    let mut table = CtrlDifTable::new();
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
Ctrl  NSID  PiType  MetaBytes  PiLoc  State
1     1     type1   8          first  enabled
2     2     none    0          none   disabled
";
        let table = match parse_ctrl_dif_table(input) {
            Ok(t) => t,
            Err(e) => panic!("unexpected parse error: {e:?}"),
        };
        assert!(table.has_header());
        assert_eq!(table.len(), 2);
        assert_eq!(table.count_by_ctrl_id(1), 1);
        assert_eq!(table.count_by_nsid(1), 1);
        assert_eq!(table.count_by_state("enabled"), 1);
        assert_eq!(table.find_by_ctrl_id(1).map(|e| e.meta_bytes), Some(8));
        assert_eq!(table.find_by_nsid(2).map(|e| e.pi_loc), Some("none"));
        assert_eq!(table.find_by_state("disabled").map(|e| e.ctrl_id), Some(2));
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
Ctrl  NSID  PiType  MetaBytes  PiLoc  State
Ctrl  NSID  PiType  MetaBytes  PiLoc  State
";
        assert_eq!(parse_ctrl_dif_table(dup), Err(Errno::Einval));

        let misplaced = "\
1  1  type1  8  first  enabled
Ctrl  NSID  PiType  MetaBytes  PiLoc  State
";
        assert_eq!(parse_ctrl_dif_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut buf = String::new();
        for i in 0..=MAX_ENTRIES {
            buf.push_str(&format!("{i} 1 type1 8 first enabled\n"));
        }
        assert_eq!(parse_ctrl_dif_table(&buf), Err(Errno::Eoverflow));
    }
}
