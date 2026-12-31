#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser for Linux NVMe-oF controller Management Interface
//! (MI / MCTP) tables.

use ferrux_types::Errno;

/// Maximum number of controller MI entries retained by [`CtrlMiTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_FIELDS: [&str; 6] = ["Ctrl", "MctpEid", "MTU", "MsgType", "RespUs", "State"];

/// A single NVMe-oF controller Management Interface (MI / MCTP) record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CtrlMiEntry<'a> {
    /// NVMe-oF controller identifier.
    pub ctrl_id: u16,
    /// MCTP endpoint identifier (EID).
    pub mctp_eid: u8,
    /// Maximum transmission unit in bytes.
    pub mtu: u16,
    /// Borrowed MCTP message type token (e.g. `nvme-mi`, `pldm`).
    pub msg_type: &'a str,
    /// Observed MI response latency in microseconds.
    pub resp_us: u64,
    /// Borrowed state token (e.g. `ready`, `busy`, `offline`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`CtrlMiEntry`] rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlMiTable<'a> {
    entries: [CtrlMiEntry<'a>; MAX_ENTRIES],
    len: usize,
    has_header: bool,
}

impl Default for CtrlMiTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> CtrlMiTable<'a> {
    /// Creates an empty [`CtrlMiTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [CtrlMiEntry {
                ctrl_id: 0,
                mctp_eid: 0,
                mtu: 0,
                msg_type: "",
                resp_us: 0,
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
    pub fn as_slice(&self) -> &[CtrlMiEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, CtrlMiEntry<'a>> {
        self.as_slice().iter()
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&CtrlMiEntry<'a>> {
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

    /// Finds the first entry matching `mctp_eid`.
    #[must_use]
    pub fn find_by_mctp_eid(&self, mctp_eid: u8) -> Option<&CtrlMiEntry<'a>> {
        self.as_slice().iter().find(|e| e.mctp_eid == mctp_eid)
    }

    /// Counts entries matching `mctp_eid`.
    #[must_use]
    pub fn count_by_mctp_eid(&self, mctp_eid: u8) -> usize {
        self.as_slice()
            .iter()
            .filter(|e| e.mctp_eid == mctp_eid)
            .count()
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&CtrlMiEntry<'a>> {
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

fn parse_u64_dec(s: &str) -> Result<u64, Errno> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    s.parse::<u64>().map_err(|_| Errno::Einval)
}

fn parse_row(fields: [&str; 6]) -> Result<CtrlMiEntry<'_>, Errno> {
    let [f0, f1, f2, f3, f4, f5] = fields;
    let ctrl_id = parse_u16_dec(f0)?;
    let mctp_eid = parse_u8_dec(f1)?;
    let mtu = parse_u16_dec(f2)?;
    let msg_type = f3;
    if msg_type.is_empty() {
        return Err(Errno::Einval);
    }
    let resp_us = parse_u64_dec(f4)?;
    let state = f5;
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    Ok(CtrlMiEntry {
        ctrl_id,
        mctp_eid,
        mtu,
        msg_type,
        resp_us,
        state,
    })
}

/// Parses a Linux NVMe-oF controller Management Interface (MI / MCTP) table.
///
/// # Errors
///
/// Returns [`Errno::Einval`] for malformed rows, duplicate headers, or headers
/// appearing after data rows, and [`Errno::Eoverflow`] when more than
/// [`MAX_ENTRIES`] rows are present.
pub fn parse_ctrl_mi_table(input: &str) -> Result<CtrlMiTable<'_>, Errno> {
    let mut table = CtrlMiTable::new();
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
Ctrl  MctpEid  MTU  MsgType  RespUs  State
10    8        256  nvme-mi  420     ready
11    12       64   pldm     1500    busy
";
        let table = parse_ctrl_mi_table(input)?;
        assert!(table.has_header());
        assert_eq!(table.len(), 2);
        let first = table.as_slice().first().ok_or(Errno::Einval)?;
        assert_eq!(first.ctrl_id, 10);
        assert_eq!(first.mctp_eid, 8);
        assert_eq!(first.mtu, 256);
        assert_eq!(first.msg_type, "nvme-mi");
        assert_eq!(first.resp_us, 420);
        assert_eq!(first.state, "ready");
        assert_eq!(table.count_by_ctrl_id(10), 1);
        assert_eq!(table.count_by_mctp_eid(12), 1);
        assert_eq!(table.count_by_state("busy"), 1);
        Ok(())
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
Ctrl  MctpEid  MTU  MsgType  RespUs  State
Ctrl  MctpEid  MTU  MsgType  RespUs  State
";
        assert_eq!(parse_ctrl_mi_table(dup), Err(Errno::Einval));

        let misplaced = "\
10  8  256  nvme-mi  420  ready
Ctrl  MctpEid  MTU  MsgType  RespUs  State
";
        assert_eq!(parse_ctrl_mi_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut buf = String::new();
        for i in 0..=MAX_ENTRIES {
            use core::fmt::Write;
            let _ = writeln!(buf, "{i} 8 256 nvme-mi 100 ready");
        }
        assert_eq!(parse_ctrl_mi_table(&buf), Err(Errno::Eoverflow));
    }
}
