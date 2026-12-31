#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser for Linux NVMe-oF subsystem-level SR-IOV (PF/VF
//! provisioning) policy tables.

use ferrux_types::Errno;

/// Maximum number of subsystem SR-IOV entries retained by [`SubsysSriovTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_FIELDS: [&str; 6] = ["SubNQN", "Ctrl", "VfId", "VqCount", "ViCount", "State"];

/// A single NVMe-oF subsystem-level SR-IOV (PF/VF provisioning) record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubsysSriovEntry<'a> {
    /// Borrowed subsystem NQN token.
    pub subnqn: &'a str,
    /// NVMe-oF controller identifier.
    pub ctrl_id: u16,
    /// Virtual function identifier.
    pub vf_id: u16,
    /// Assigned virtual queue resource count.
    pub vq_count: u16,
    /// Assigned virtual interrupt resource count.
    pub vi_count: u16,
    /// Borrowed state token (e.g. `online`, `offline`, `provisioning`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`SubsysSriovEntry`] rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysSriovTable<'a> {
    entries: [SubsysSriovEntry<'a>; MAX_ENTRIES],
    len: usize,
    has_header: bool,
}

impl Default for SubsysSriovTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SubsysSriovTable<'a> {
    /// Creates an empty [`SubsysSriovTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [SubsysSriovEntry {
                subnqn: "",
                ctrl_id: 0,
                vf_id: 0,
                vq_count: 0,
                vi_count: 0,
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
    pub fn as_slice(&self) -> &[SubsysSriovEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, SubsysSriovEntry<'a>> {
        self.as_slice().iter()
    }

    /// Finds the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&SubsysSriovEntry<'a>> {
        self.as_slice().iter().find(|e| e.subnqn == subnqn)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        self.as_slice()
            .iter()
            .filter(|e| e.subnqn == subnqn)
            .count()
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&SubsysSriovEntry<'a>> {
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
    pub fn find_by_state(&self, state: &str) -> Option<&SubsysSriovEntry<'a>> {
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

fn parse_row(fields: [&str; 6]) -> Result<SubsysSriovEntry<'_>, Errno> {
    let [f0, f1, f2, f3, f4, f5] = fields;
    let subnqn = f0;
    if subnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let ctrl_id = parse_u16_dec(f1)?;
    let vf_id = parse_u16_dec(f2)?;
    let vq_count = parse_u16_dec(f3)?;
    let vi_count = parse_u16_dec(f4)?;
    let state = f5;
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    Ok(SubsysSriovEntry {
        subnqn,
        ctrl_id,
        vf_id,
        vq_count,
        vi_count,
        state,
    })
}

/// Parses a Linux NVMe-oF subsystem-level SR-IOV (PF/VF provisioning) policy table.
///
/// # Errors
///
/// Returns [`Errno::Einval`] for malformed rows, duplicate headers, or headers
/// appearing after data rows, and [`Errno::Eoverflow`] when more than
/// [`MAX_ENTRIES`] rows are present.
pub fn parse_subsys_sriov_table(input: &str) -> Result<SubsysSriovTable<'_>, Errno> {
    let mut table = SubsysSriovTable::new();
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
SubNQN                          Ctrl  VfId  VqCount  ViCount  State
nqn.2024-01.org.ferrux:sub0     10    1     8        4        online
nqn.2024-01.org.ferrux:sub1     10    2     16       8        offline
";
        let table = parse_subsys_sriov_table(input)?;
        assert!(table.has_header());
        assert_eq!(table.len(), 2);
        let first = table.as_slice().first().ok_or(Errno::Einval)?;
        assert_eq!(first.subnqn, "nqn.2024-01.org.ferrux:sub0");
        assert_eq!(first.ctrl_id, 10);
        assert_eq!(first.vf_id, 1);
        assert_eq!(first.vq_count, 8);
        assert_eq!(first.vi_count, 4);
        assert_eq!(first.state, "online");
        assert_eq!(table.count_by_ctrl_id(10), 2);
        assert_eq!(table.count_by_state("offline"), 1);
        Ok(())
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
SubNQN  Ctrl  VfId  VqCount  ViCount  State
SubNQN  Ctrl  VfId  VqCount  ViCount  State
";
        assert_eq!(parse_subsys_sriov_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2024-01.org.ferrux:sub0  10  1  8  4  online
SubNQN  Ctrl  VfId  VqCount  ViCount  State
";
        assert_eq!(parse_subsys_sriov_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut buf = String::new();
        for i in 0..=MAX_ENTRIES {
            use core::fmt::Write;
            let _ = writeln!(buf, "nqn.2024-01.org.ferrux:s{i} 1 {i} 8 4 online");
        }
        assert_eq!(parse_subsys_sriov_table(&buf), Err(Errno::Eoverflow));
    }
}
