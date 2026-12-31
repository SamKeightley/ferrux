#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser for Linux NVMe-oF host persistent reservation (PR)
//! tables.

use ferrux_types::Errno;

/// Maximum number of host reservation entries retained by [`HostResvTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_FIELDS: [&str; 6] = ["HostNQN", "Ctrl", "NSID", "RKey", "RType", "State"];

/// A single NVMe-oF host persistent reservation (PR) record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostResvEntry<'a> {
    /// Borrowed host NQN token.
    pub hostnqn: &'a str,
    /// NVMe-oF controller identifier.
    pub ctrl_id: u16,
    /// Namespace identifier (NSID).
    pub nsid: u32,
    /// Persistent reservation key.
    pub rkey: u64,
    /// Borrowed reservation type token (e.g. `we`, `ea`, `wero`).
    pub rtype: &'a str,
    /// Borrowed state token (e.g. `registered`, `held`, `released`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`HostResvEntry`] rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostResvTable<'a> {
    entries: [HostResvEntry<'a>; MAX_ENTRIES],
    len: usize,
    has_header: bool,
}

impl Default for HostResvTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> HostResvTable<'a> {
    /// Creates an empty [`HostResvTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [HostResvEntry {
                hostnqn: "",
                ctrl_id: 0,
                nsid: 0,
                rkey: 0,
                rtype: "",
                state: "",
            }; MAX_ENTRIES],
            len: 0,
            has_header: false,
        }
    }

    /// Returns the number of parsed entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no entries have been parsed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the optional first-line header was present.
    #[must_use]
    pub const fn has_header(&self) -> bool {
        self.has_header
    }

    /// Returns a slice of all parsed entries in input order.
    #[must_use]
    pub fn as_slice(&self) -> &[HostResvEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, HostResvEntry<'a>> {
        self.as_slice().iter()
    }

    /// Finds the first entry matching `hostnqn`.
    #[must_use]
    pub fn find_by_hostnqn(&self, hostnqn: &str) -> Option<&HostResvEntry<'a>> {
        self.as_slice().iter().find(|e| e.hostnqn == hostnqn)
    }

    /// Counts entries matching `hostnqn`.
    #[must_use]
    pub fn count_by_hostnqn(&self, hostnqn: &str) -> usize {
        self.as_slice()
            .iter()
            .filter(|e| e.hostnqn == hostnqn)
            .count()
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&HostResvEntry<'a>> {
        self.as_slice().iter().find(|e| e.ctrl_id == ctrl_id)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.as_slice()
            .iter()
            .filter(|e| e.ctrl_id == ctrl_id)
            .count()
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&HostResvEntry<'a>> {
        self.as_slice().iter().find(|e| e.state == state)
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.as_slice().iter().filter(|e| e.state == state).count()
    }
}

fn split_six(line: &str) -> Result<[&str; 6], Errno> {
    let mut parts = line.split_ascii_whitespace();
    let f0 = parts.next().ok_or(Errno::Einval)?;
    let f1 = parts.next().ok_or(Errno::Einval)?;
    let f2 = parts.next().ok_or(Errno::Einval)?;
    let f3 = parts.next().ok_or(Errno::Einval)?;
    let f4 = parts.next().ok_or(Errno::Einval)?;
    let f5 = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }
    Ok([f0, f1, f2, f3, f4, f5])
}

fn is_header(fields: &[&str; 6]) -> bool {
    *fields == HEADER_FIELDS
}

fn parse_u16_dec(s: &str) -> Result<u16, Errno> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    s.parse::<u16>().map_err(|_| Errno::Einval)
}

fn parse_u32_dec(s: &str) -> Result<u32, Errno> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    s.parse::<u32>().map_err(|_| Errno::Einval)
}

fn parse_u64_dec(s: &str) -> Result<u64, Errno> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    s.parse::<u64>().map_err(|_| Errno::Einval)
}

fn parse_row(fields: [&str; 6]) -> Result<HostResvEntry<'_>, Errno> {
    let [f0, f1, f2, f3, f4, f5] = fields;
    let hostnqn = f0;
    if hostnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let ctrl_id = parse_u16_dec(f1)?;
    let nsid = parse_u32_dec(f2)?;
    let rkey = parse_u64_dec(f3)?;
    let rtype = f4;
    if rtype.is_empty() {
        return Err(Errno::Einval);
    }
    let state = f5;
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    Ok(HostResvEntry {
        hostnqn,
        ctrl_id,
        nsid,
        rkey,
        rtype,
        state,
    })
}

/// Parses a Linux NVMe-oF host persistent reservation (PR) table.
///
/// # Errors
///
/// Returns [`Errno::Einval`] for malformed rows, duplicate headers, or headers
/// appearing after data rows, and [`Errno::Eoverflow`] when more than
/// [`MAX_ENTRIES`] rows are present.
pub fn parse_host_resv_table(input: &str) -> Result<HostResvTable<'_>, Errno> {
    let mut table = HostResvTable::new();
    let mut seen_non_empty = false;

    for raw_line in input.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        let fields = split_six(line)?;
        if is_header(&fields) {
            if seen_non_empty || table.has_header {
                return Err(Errno::Einval);
            }
            table.has_header = true;
            seen_non_empty = true;
            continue;
        }

        seen_non_empty = true;
        let entry = parse_row(fields)?;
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
    fn parses_header_and_rows() -> Result<(), Errno> {
        let input = "\
HostNQN                         Ctrl  NSID  RKey   RType  State
nqn.2024-01.org.ferrux:host0    10    1     12345  we     held
nqn.2024-01.org.ferrux:host1    10    2     67890  ea     registered
";
        let table = parse_host_resv_table(input)?;
        assert!(table.has_header());
        assert_eq!(table.len(), 2);
        let first = table.as_slice().first().ok_or(Errno::Einval)?;
        assert_eq!(first.hostnqn, "nqn.2024-01.org.ferrux:host0");
        assert_eq!(first.ctrl_id, 10);
        assert_eq!(first.nsid, 1);
        assert_eq!(first.rkey, 12345);
        assert_eq!(first.rtype, "we");
        assert_eq!(first.state, "held");
        assert_eq!(table.count_by_ctrl_id(10), 2);
        assert_eq!(table.count_by_state("registered"), 1);
        Ok(())
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
HostNQN  Ctrl  NSID  RKey  RType  State
HostNQN  Ctrl  NSID  RKey  RType  State
";
        assert_eq!(parse_host_resv_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2024-01.org.ferrux:host0  10  1  12345  we  held
HostNQN  Ctrl  NSID  RKey  RType  State
";
        assert_eq!(parse_host_resv_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut buf = String::new();
        for i in 0..=MAX_ENTRIES {
            use core::fmt::Write;
            let _ = writeln!(buf, "nqn.2024-01.org.ferrux:h{i} 1 {i} 100 we held");
        }
        assert_eq!(parse_host_resv_table(&buf), Err(Errno::Eoverflow));
    }
}
