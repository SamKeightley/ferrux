#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF controller-to-namespace active mapping table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id nsid ana_grp ana_state queue_count state`
//! with an optional header line:
//! `Ctrl  NSID  ANAGrp  ANAState  Queues  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF controller-to-namespace active mapping entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlNsEntry<'a> {
    /// Controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Asymmetric Namespace Access (ANA) group identifier (`u32`).
    pub ana_grp: u32,
    /// ANA state string (e.g. `optimized`, `non-optimized`, `inaccessible`).
    pub ana_state: &'a str,
    /// Number of active I/O queues (`u16`).
    pub queue_count: u16,
    /// Mapping state string (e.g. `live`, `removing`, `resetting`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF controller-to-namespace table header.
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
            && c1.eq_ignore_ascii_case("NSID")
            && c2.eq_ignore_ascii_case("ANAGrp")
            && c3.eq_ignore_ascii_case("ANAState")
            && c4.eq_ignore_ascii_case("Queues")
            && c5.eq_ignore_ascii_case("State")
    )
}

/// Parses a single non-header, non-empty line into an [`NvmeCtrlNsEntry`].
pub fn parse_line(line: &str) -> Result<NvmeCtrlNsEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let nsid_tok = fields.next().ok_or(Errno::Einval)?;
    let ana_grp_tok = fields.next().ok_or(Errno::Einval)?;
    let ana_state = fields.next().ok_or(Errno::Einval)?;
    let queues_tok = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nsid = nsid_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let ana_grp = ana_grp_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let queue_count = queues_tok.parse::<u16>().map_err(|_| Errno::Einval)?;

    Ok(NvmeCtrlNsEntry {
        ctrl_id,
        nsid,
        ana_grp,
        ana_state,
        queue_count,
        state,
    })
}

/// Zero-allocation iterator over parsed NVMe-oF controller-to-namespace mapping entries.
#[derive(Debug, Clone)]
pub struct NvmeCtrlNsIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmeCtrlNsIter<'a> {
    type Item = Result<NvmeCtrlNsEntry<'a>, Errno>;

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
pub fn iter_entries(input: &str) -> NvmeCtrlNsIter<'_> {
    NvmeCtrlNsIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe-oF controller-to-namespace mapping entries in `input`, failing on any malformed line.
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
    out: &mut [NvmeCtrlNsEntry<'a>],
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
) -> Result<Option<NvmeCtrlNsEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ctrl_id == ctrl_id {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `nsid`.
pub fn find_by_nsid<'a>(
    input: &'a str,
    nsid: u32,
) -> Result<Option<NvmeCtrlNsEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.nsid == nsid {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `ana_state` (case-sensitive exact match).
pub fn find_by_ana_state<'a>(
    input: &'a str,
    ana_state: &str,
) -> Result<Option<NvmeCtrlNsEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ana_state == ana_state {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
