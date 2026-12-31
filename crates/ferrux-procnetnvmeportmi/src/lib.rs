#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser for Linux NVMe-oF port-level Management Interface
//! (MI / MCTP) tables.

use ferrux_types::Errno;

/// Maximum number of port MI entries retained by [`PortMiTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_FIELDS: [&str; 6] = ["Port", "Ctrl", "MctpEid", "MTU", "MsgType", "State"];

/// A single NVMe-oF port-level Management Interface (MI / MCTP) record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortMiEntry<'a> {
    /// NVMe-oF port identifier.
    pub port_id: u16,
    /// NVMe-oF controller identifier.
    pub ctrl_id: u16,
    /// MCTP endpoint identifier (EID).
    pub mctp_eid: u8,
    /// Maximum transmission unit in bytes.
    pub mtu: u16,
    /// Borrowed MCTP message type token (e.g. `nvme-mi`, `pldm`).
    pub msg_type: &'a str,
    /// Borrowed state token (e.g. `ready`, `busy`, `offline`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`PortMiEntry`] rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortMiTable<'a> {
    entries: [PortMiEntry<'a>; MAX_ENTRIES],
    len: usize,
    has_header: bool,
}

impl Default for PortMiTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> PortMiTable<'a> {
    /// Creates an empty [`PortMiTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [PortMiEntry {
                port_id: 0,
                ctrl_id: 0,
                mctp_eid: 0,
                mtu: 0,
                msg_type: "",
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
    pub fn as_slice(&self) -> &[PortMiEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, PortMiEntry<'a>> {
        self.as_slice().iter()
    }

    /// Finds the first entry matching `port_id`.
    #[must_use]
    pub fn find_by_port_id(&self, port_id: u16) -> Option<&PortMiEntry<'a>> {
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
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&PortMiEntry<'a>> {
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
    pub fn find_by_state(&self, state: &str) -> Option<&PortMiEntry<'a>> {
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

fn parse_u8_dec(s: &str) -> Result<u8, Errno> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    s.parse::<u8>().map_err(|_| Errno::Einval)
}

fn parse_u16_dec(s: &str) -> Result<u16, Errno> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    s.parse::<u16>().map_err(|_| Errno::Einval)
}

fn parse_row(fields: [&str; 6]) -> Result<PortMiEntry<'_>, Errno> {
    let port_id = parse_u16_dec(fields[0])?;
    let ctrl_id = parse_u16_dec(fields[1])?;
    let mctp_eid = parse_u8_dec(fields[2])?;
    let mtu = parse_u16_dec(fields[3])?;
    let msg_type = fields[4];
    if msg_type.is_empty() {
        return Err(Errno::Einval);
    }
    let state = fields[5];
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    Ok(PortMiEntry {
        port_id,
        ctrl_id,
        mctp_eid,
        mtu,
        msg_type,
        state,
    })
}

/// Parses a Linux NVMe-oF port-level Management Interface (MI / MCTP) table.
///
/// # Errors
///
/// Returns [`Errno::Einval`] for malformed rows, duplicate headers, or headers
/// appearing after data rows, and [`Errno::Eoverflow`] when more than
/// [`MAX_ENTRIES`] rows are present.
pub fn parse_port_mi_table(input: &str) -> Result<PortMiTable<'_>, Errno> {
    let mut table = PortMiTable::new();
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
Port  Ctrl  MctpEid  MTU   MsgType  State
1     10    8        256   nvme-mi  ready
2     10    12       64    pldm     busy
";
        let table = parse_port_mi_table(input)?;
        assert!(table.has_header());
        assert_eq!(table.len(), 2);
        let first = table.as_slice().first().ok_or(Errno::Einval)?;
        assert_eq!(first.port_id, 1);
        assert_eq!(first.ctrl_id, 10);
        assert_eq!(first.mctp_eid, 8);
        assert_eq!(first.mtu, 256);
        assert_eq!(first.msg_type, "nvme-mi");
        assert_eq!(first.state, "ready");
        assert_eq!(table.count_by_ctrl_id(10), 2);
        assert_eq!(table.count_by_state("busy"), 1);
        Ok(())
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
Port  Ctrl  MctpEid  MTU  MsgType  State
Port  Ctrl  MctpEid  MTU  MsgType  State
";
        assert_eq!(parse_port_mi_table(dup), Err(Errno::Einval));

        let misplaced = "\
1  10  8  256  nvme-mi  ready
Port  Ctrl  MctpEid  MTU  MsgType  State
";
        assert_eq!(parse_port_mi_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut buf = String::new();
        for i in 0..=MAX_ENTRIES {
            use core::fmt::Write;
            let _ = writeln!(buf, "{i} 1 8 256 nvme-mi ready");
        }
        assert_eq!(parse_port_mi_table(&buf), Err(Errno::Eoverflow));
    }
}
