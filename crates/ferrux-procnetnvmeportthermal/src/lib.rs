#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser for Linux NVMe-oF port-level thermal monitoring
//! tables.

use ferrux_types::Errno;

/// Maximum number of port thermal entries retained by [`PortThermalTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_FIELDS: [&str; 6] = ["Port", "Ctrl", "TempK", "WarnK", "CritK", "State"];

/// A single NVMe-oF port-level thermal monitoring record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortThermalEntry<'a> {
    /// NVMe-oF port identifier.
    pub port_id: u16,
    /// NVMe-oF controller identifier.
    pub ctrl_id: u16,
    /// Current composite temperature in Kelvin.
    pub temp_k: u16,
    /// Warning temperature threshold in Kelvin.
    pub warn_k: u16,
    /// Critical temperature threshold in Kelvin.
    pub crit_k: u16,
    /// Borrowed state token (e.g. `ok`, `warn`, `critical`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`PortThermalEntry`] rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortThermalTable<'a> {
    entries: [PortThermalEntry<'a>; MAX_ENTRIES],
    len: usize,
    has_header: bool,
}

impl Default for PortThermalTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> PortThermalTable<'a> {
    /// Creates an empty [`PortThermalTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [PortThermalEntry {
                port_id: 0,
                ctrl_id: 0,
                temp_k: 0,
                warn_k: 0,
                crit_k: 0,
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
    pub fn as_slice(&self) -> &[PortThermalEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, PortThermalEntry<'a>> {
        self.as_slice().iter()
    }

    /// Finds the first entry matching `port_id`.
    #[must_use]
    pub fn find_by_port_id(&self, port_id: u16) -> Option<&PortThermalEntry<'a>> {
        self.as_slice().iter().find(|e| e.port_id == port_id)
    }

    /// Counts entries matching `port_id`.
    #[must_use]
    pub fn count_by_port_id(&self, port_id: u16) -> usize {
        self.as_slice()
            .iter()
            .filter(|e| e.port_id == port_id)
            .count()
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&PortThermalEntry<'a>> {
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
    pub fn find_by_state(&self, state: &str) -> Option<&PortThermalEntry<'a>> {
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

fn parse_row(fields: [&str; 6]) -> Result<PortThermalEntry<'_>, Errno> {
    let port_id = parse_u16_dec(fields[0])?;
    let ctrl_id = parse_u16_dec(fields[1])?;
    let temp_k = parse_u16_dec(fields[2])?;
    let warn_k = parse_u16_dec(fields[3])?;
    let crit_k = parse_u16_dec(fields[4])?;
    let state = fields[5];
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    Ok(PortThermalEntry {
        port_id,
        ctrl_id,
        temp_k,
        warn_k,
        crit_k,
        state,
    })
}

/// Parses a Linux NVMe-oF port-level thermal monitoring table.
///
/// # Errors
///
/// Returns [`Errno::Einval`] for malformed rows, duplicate headers, or headers
/// appearing after data rows, and [`Errno::Eoverflow`] when more than
/// [`MAX_ENTRIES`] rows are present.
pub fn parse_port_thermal_table(input: &str) -> Result<PortThermalTable<'_>, Errno> {
    let mut table = PortThermalTable::new();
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
Port  Ctrl  TempK  WarnK  CritK  State
1     10    312    353    363    ok
2     10    355    353    363    warn
";
        let table = parse_port_thermal_table(input)?;
        assert!(table.has_header());
        assert_eq!(table.len(), 2);
        let first = table.as_slice().first().ok_or(Errno::Einval)?;
        assert_eq!(first.port_id, 1);
        assert_eq!(first.ctrl_id, 10);
        assert_eq!(first.temp_k, 312);
        assert_eq!(first.warn_k, 353);
        assert_eq!(first.crit_k, 363);
        assert_eq!(first.state, "ok");
        assert_eq!(table.count_by_ctrl_id(10), 2);
        assert_eq!(table.count_by_state("warn"), 1);
        Ok(())
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
Port  Ctrl  TempK  WarnK  CritK  State
Port  Ctrl  TempK  WarnK  CritK  State
";
        assert_eq!(parse_port_thermal_table(dup), Err(Errno::Einval));

        let misplaced = "\
1  10  312  353  363  ok
Port  Ctrl  TempK  WarnK  CritK  State
";
        assert_eq!(parse_port_thermal_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut buf = String::new();
        for i in 0..=MAX_ENTRIES {
            use core::fmt::Write;
            let _ = writeln!(buf, "{i} 1 310 350 360 ok");
        }
        assert_eq!(parse_port_thermal_table(&buf), Err(Errno::Eoverflow));
    }
}
