#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser for Linux NVMe-oF subsystem-level power management
//! policy tables.

use ferrux_types::Errno;

/// Maximum number of subsystem power entries retained by [`SubsysPowerTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_FIELDS: [&str; 6] = [
    "SubNQN",
    "Ctrl",
    "PowerState",
    "MaxPowerMw",
    "IdleMs",
    "State",
];

/// A single NVMe-oF subsystem-level power management policy record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubsysPowerEntry<'a> {
    /// Borrowed subsystem NQN identifier.
    pub subnqn: &'a str,
    /// NVMe-oF controller identifier.
    pub ctrl_id: u16,
    /// Active NVMe power state index.
    pub power_state: u8,
    /// Maximum power limit in milliwatts.
    pub max_power_mw: u32,
    /// Idle residency duration in milliseconds.
    pub idle_ms: u64,
    /// Borrowed state token (e.g. `active`, `idle`, `suspended`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`SubsysPowerEntry`] rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysPowerTable<'a> {
    entries: [SubsysPowerEntry<'a>; MAX_ENTRIES],
    len: usize,
    has_header: bool,
}

impl Default for SubsysPowerTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SubsysPowerTable<'a> {
    /// Creates an empty [`SubsysPowerTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [SubsysPowerEntry {
                subnqn: "",
                ctrl_id: 0,
                power_state: 0,
                max_power_mw: 0,
                idle_ms: 0,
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
    pub fn as_slice(&self) -> &[SubsysPowerEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, SubsysPowerEntry<'a>> {
        self.as_slice().iter()
    }

    /// Finds the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&SubsysPowerEntry<'a>> {
        self.as_slice().iter().find(|e| e.subnqn == subnqn)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        self.as_slice().iter().filter(|e| e.subnqn == subnqn).count()
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&SubsysPowerEntry<'a>> {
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
    pub fn find_by_state(&self, state: &str) -> Option<&SubsysPowerEntry<'a>> {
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

fn parse_u8_dec(s: &str) -> Result<u8, Errno> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    s.parse::<u8>().map_err(|_| Errno::Einval)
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

fn parse_row(fields: [&str; 6]) -> Result<SubsysPowerEntry<'_>, Errno> {
    let subnqn = fields[0];
    if subnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let ctrl_id = parse_u16_dec(fields[1])?;
    let power_state = parse_u8_dec(fields[2])?;
    let max_power_mw = parse_u32_dec(fields[3])?;
    let idle_ms = parse_u64_dec(fields[4])?;
    let state = fields[5];
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    Ok(SubsysPowerEntry {
        subnqn,
        ctrl_id,
        power_state,
        max_power_mw,
        idle_ms,
        state,
    })
}

/// Parses a Linux NVMe-oF subsystem-level power management policy table.
///
/// # Errors
///
/// Returns [`Errno::Einval`] for malformed rows, duplicate headers, or headers
/// appearing after data rows, and [`Errno::Eoverflow`] when more than
/// [`MAX_ENTRIES`] rows are present.
pub fn parse_subsys_power_table(input: &str) -> Result<SubsysPowerTable<'_>, Errno> {
    let mut table = SubsysPowerTable::new();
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
SubNQN  Ctrl  PowerState  MaxPowerMw  IdleMs  State
nqn.2014-08.org.nvmexpress:subsys-a  10  0  9000  0    active
nqn.2014-08.org.nvmexpress:subsys-a  11  3  1200  500  idle
";
        let table = parse_subsys_power_table(input)?;
        assert!(table.has_header());
        assert_eq!(table.len(), 2);
        let first = table.as_slice().first().ok_or(Errno::Einval)?;
        assert_eq!(first.subnqn, "nqn.2014-08.org.nvmexpress:subsys-a");
        assert_eq!(first.ctrl_id, 10);
        assert_eq!(first.power_state, 0);
        assert_eq!(first.max_power_mw, 9000);
        assert_eq!(first.idle_ms, 0);
        assert_eq!(first.state, "active");
        assert_eq!(
            table.count_by_subnqn("nqn.2014-08.org.nvmexpress:subsys-a"),
            2
        );
        assert_eq!(table.count_by_state("idle"), 1);
        Ok(())
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
SubNQN  Ctrl  PowerState  MaxPowerMw  IdleMs  State
SubNQN  Ctrl  PowerState  MaxPowerMw  IdleMs  State
";
        assert_eq!(parse_subsys_power_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2014-08.org.nvmexpress:subsys-a  10  0  9000  0  active
SubNQN  Ctrl  PowerState  MaxPowerMw  IdleMs  State
";
        assert_eq!(parse_subsys_power_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut buf = String::new();
        for i in 0..=MAX_ENTRIES {
            use core::fmt::Write;
            let _ = writeln!(buf, "nqn.2014-08.org.nvmexpress:sub-{i} 1 0 5000 100 active");
        }
        assert_eq!(parse_subsys_power_table(&buf), Err(Errno::Eoverflow));
    }
}
