#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation parser for Linux NVMe-oF subsystem-level
//! end-to-end data integrity / protection information (DIF/PI) policy tables.
//!
//! Supported row format:
//! `subnqn ctrl_id nsid pi_type meta_bytes state`
//!
//! Optional first non-empty line header:
//! `SubNQN  Ctrl  NSID  PiType  MetaBytes  State`

use ferrux_types::Errno;

/// Maximum number of subsystem DIF/PI entries stored in a table.
pub const MAX_ENTRIES: usize = 64;

/// A single parsed NVMe-oF subsystem-level DIF/PI policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysDifEntry<'a> {
    /// Subsystem NVMe Qualified Name (NQN).
    pub subnqn: &'a str,
    /// Controller identifier.
    pub ctrl_id: u32,
    /// Namespace identifier.
    pub nsid: u32,
    /// Protection information type token (e.g. `type1`, `type2`, `type3`, `none`).
    pub pi_type: &'a str,
    /// Metadata size in bytes per logical block.
    pub meta_bytes: u32,
    /// Current DIF/PI state token (e.g. `enabled`, `disabled`, `error`).
    pub state: &'a str,
}

impl<'a> SubsysDifEntry<'a> {
    const EMPTY: Self = Self {
        subnqn: "",
        ctrl_id: 0,
        nsid: 0,
        pi_type: "",
        meta_bytes: 0,
        state: "",
    };
}

/// Fixed-capacity table of parsed NVMe-oF subsystem-level DIF/PI policy entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysDifTable<'a> {
    entries: [SubsysDifEntry<'a>; MAX_ENTRIES],
    len: usize,
    has_header: bool,
}

impl<'a> Default for SubsysDifTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SubsysDifTable<'a> {
    /// Creates an empty subsystem DIF/PI table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [SubsysDifEntry::EMPTY; MAX_ENTRIES],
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
    pub fn as_slice(&self) -> &[SubsysDifEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over the populated entries.
    pub fn iter(&self) -> core::slice::Iter<'_, SubsysDifEntry<'a>> {
        self.as_slice().iter()
    }

    /// Returns the entry at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&SubsysDifEntry<'a>> {
        self.as_slice().get(index)
    }

    /// Finds the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&SubsysDifEntry<'a>> {
        self.iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        self.iter().filter(|entry| entry.subnqn == subnqn).count()
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u32) -> Option<&SubsysDifEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u32) -> usize {
        self.iter()
            .filter(|entry| entry.ctrl_id == ctrl_id)
            .count()
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&SubsysDifEntry<'a>> {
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
            Some("SubNQN"),
            Some("Ctrl"),
            Some("NSID"),
            Some("PiType"),
            Some("MetaBytes"),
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

fn parse_entry(line: &str) -> Result<SubsysDifEntry<'_>, Errno> {
    let mut parts = line.split_ascii_whitespace();
    let subnqn = parts.next().ok_or(Errno::Einval)?;
    let ctrl_tok = parts.next().ok_or(Errno::Einval)?;
    let nsid_tok = parts.next().ok_or(Errno::Einval)?;
    let pi_type = parts.next().ok_or(Errno::Einval)?;
    let meta_tok = parts.next().ok_or(Errno::Einval)?;
    let state = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }

    let ctrl_id = parse_u32_decimal(ctrl_tok)?;
    let nsid = parse_u32_decimal(nsid_tok)?;
    let meta_bytes = parse_u32_decimal(meta_tok)?;

    Ok(SubsysDifEntry {
        subnqn,
        ctrl_id,
        nsid,
        pi_type,
        meta_bytes,
        state,
    })
}

/// Parses a Linux NVMe-oF subsystem-level DIF/PI policy table.
///
/// Blank lines and CRLF line endings are tolerated. An optional first
/// non-empty header line (`SubNQN  Ctrl  NSID  PiType  MetaBytes  State`) is
/// accepted; duplicate or misplaced headers return [`Errno::Einval`].
/// Inputs with more than [`MAX_ENTRIES`] data rows return [`Errno::Eoverflow`].
pub fn parse_subsys_dif_table<'a>(input: &'a str) -> Result<SubsysDifTable<'a>, Errno> {
    let mut table = SubsysDifTable::new();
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
SubNQN  Ctrl  NSID  PiType  MetaBytes  State
nqn.2026-01.org.ferrux:subsys0  1  1  type1  8  enabled
nqn.2026-01.org.ferrux:subsys1  2  2  none   0  disabled
";
        let table = match parse_subsys_dif_table(input) {
            Ok(t) => t,
            Err(e) => panic!("unexpected parse error: {e:?}"),
        };
        assert!(table.has_header());
        assert_eq!(table.len(), 2);
        assert_eq!(table.count_by_subnqn("nqn.2026-01.org.ferrux:subsys0"), 1);
        assert_eq!(table.count_by_ctrl_id(1), 1);
        assert_eq!(table.count_by_state("enabled"), 1);
        assert_eq!(
            table
                .find_by_subnqn("nqn.2026-01.org.ferrux:subsys0")
                .map(|e| e.meta_bytes),
            Some(8)
        );
        assert_eq!(table.find_by_ctrl_id(2).map(|e| e.pi_type), Some("none"));
        assert_eq!(table.find_by_state("disabled").map(|e| e.ctrl_id), Some(2));
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
SubNQN  Ctrl  NSID  PiType  MetaBytes  State
SubNQN  Ctrl  NSID  PiType  MetaBytes  State
";
        assert_eq!(parse_subsys_dif_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2026-01.org.ferrux:subsys0  1  1  type1  8  enabled
SubNQN  Ctrl  NSID  PiType  MetaBytes  State
";
        assert_eq!(parse_subsys_dif_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut buf = String::new();
        for i in 0..=MAX_ENTRIES {
            buf.push_str(&format!(
                "nqn.2026-01.org.ferrux:subsys{i} {i} 1 type1 8 enabled\n"
            ));
        }
        assert_eq!(parse_subsys_dif_table(&buf), Err(Errno::Eoverflow));
    }
}
