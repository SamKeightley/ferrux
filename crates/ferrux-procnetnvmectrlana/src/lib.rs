#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF controller-to-ANA-group failover state table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id ana_grp ana_state change_count inflight state`
//! with an optional header line:
//! `Ctrl  ANAGrp  ANAState  ChgCnt  Inflight  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF controller-to-ANA-group failover state entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlAnaEntry<'a> {
    /// Controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// Asymmetric Namespace Access (ANA) group identifier (`u32`).
    pub ana_grp: u32,
    /// ANA state string (e.g. `optimized`, `non-optimized`, `inaccessible`).
    pub ana_state: &'a str,
    /// State change counter (`u64`).
    pub change_count: u64,
    /// In-flight I/O count (`u32`).
    pub inflight: u32,
    /// Failover state string (e.g. `live`, `draining`, `failed`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF controller-to-ANA-group table header.
fn is_header_line(line: &str) -> bool {
    let mut fields = line.split_ascii_whitespace();
    matches!(
        (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ),
        (
            Some(c0),
            Some(c1),
            Some(c2),
            Some(c3),
            Some(c4),
            Some(c5),
            None,
        ) if c0.eq_ignore_ascii_case("Ctrl")
            && c1.eq_ignore_ascii_case("ANAGrp")
            && c2.eq_ignore_ascii_case("ANAState")
            && c3.eq_ignore_ascii_case("ChgCnt")
            && c4.eq_ignore_ascii_case("Inflight")
            && c5.eq_ignore_ascii_case("State")
    )
}

/// Parses a single non-header, non-empty line into an [`NvmeCtrlAnaEntry`].
pub fn parse_line(line: &str) -> Result<NvmeCtrlAnaEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let ana_grp_tok = fields.next().ok_or(Errno::Einval)?;
    let ana_state = fields.next().ok_or(Errno::Einval)?;
    let change_count_tok = fields.next().ok_or(Errno::Einval)?;
    let inflight_tok = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let ana_grp = ana_grp_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let change_count = change_count_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let inflight = inflight_tok.parse::<u32>().map_err(|_| Errno::Einval)?;

    Ok(NvmeCtrlAnaEntry {
        ctrl_id,
        ana_grp,
        ana_state,
        change_count,
        inflight,
        state,
    })
}

/// Zero-allocation iterator over parsed NVMe-oF controller-to-ANA-group failover state entries.
#[derive(Debug, Clone)]
pub struct NvmeCtrlAnaIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmeCtrlAnaIter<'a> {
    type Item = Result<NvmeCtrlAnaEntry<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        for raw in self.lines.by_ref() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if !self.saw_entry && is_header_line(line) {
                continue;
            }
            self.saw_entry = true;
            return Some(parse_line(line));
        }
        None
    }
}

/// Returns a zero-allocation iterator over `input`, skipping blank lines and an optional header.
pub fn iter_entries(input: &str) -> NvmeCtrlAnaIter<'_> {
    NvmeCtrlAnaIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe-oF controller-to-ANA-group failover state entries in `input`, failing on any malformed line.
pub fn count_entries(input: &str) -> Result<usize, Errno> {
    let mut count: usize = 0;
    for item in iter_entries(input) {
        let _ = item?;
        count = count.checked_add(1).ok_or(Errno::Einval)?;
    }
    Ok(count)
}

/// Parses all entries in `input` into the caller-provided slice `out`.
///
/// Returns the number of entries written, or [`Errno::Enomem`] if `out` is too small.
pub fn parse_into<'a>(
    input: &'a str,
    out: &mut [NvmeCtrlAnaEntry<'a>],
) -> Result<usize, Errno> {
    let mut idx: usize = 0;
    for item in iter_entries(input) {
        let entry = item?;
        let slot = out.get_mut(idx).ok_or(Errno::Enomem)?;
        *slot = entry;
        idx = idx.checked_add(1).ok_or(Errno::Einval)?;
    }
    Ok(idx)
}

/// Finds the first entry matching `ctrl_id` (case-sensitive exact match).
pub fn find_by_ctrl_id<'a>(
    input: &'a str,
    ctrl_id: &str,
) -> Result<Option<NvmeCtrlAnaEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ctrl_id == ctrl_id {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `ana_grp`.
pub fn find_by_ana_grp<'a>(
    input: &'a str,
    ana_grp: u32,
) -> Result<Option<NvmeCtrlAnaEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ana_grp == ana_grp {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `ana_state` (case-sensitive exact match).
pub fn find_by_ana_state<'a>(
    input: &'a str,
    ana_state: &str,
) -> Result<Option<NvmeCtrlAnaEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ana_state == ana_state {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
