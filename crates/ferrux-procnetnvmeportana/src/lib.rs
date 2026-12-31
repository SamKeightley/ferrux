#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF port-to-ANA-group listener state table parser and lookup crate.
//!
//! Parses lines of the form:
//! `port_id ana_grp ana_state change_count weight state`
//! with an optional header line:
//! `Port  ANAGrp  ANAState  ChgCnt  Weight  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF port-to-ANA-group listener state entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortAnaEntry<'a> {
    /// Target port identifier (`u16`).
    pub port_id: u16,
    /// Asymmetric Namespace Access (ANA) group identifier (`u32`).
    pub ana_grp: u32,
    /// ANA state string (e.g. `optimized`, `non-optimized`, `inaccessible`).
    pub ana_state: &'a str,
    /// State change counter (`u64`).
    pub change_count: u64,
    /// Listener scheduling weight (`u16`).
    pub weight: u16,
    /// Listener state string (e.g. `live`, `down`, `draining`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF port-to-ANA-group table header.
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
        ) if c0.eq_ignore_ascii_case("Port")
            && c1.eq_ignore_ascii_case("ANAGrp")
            && c2.eq_ignore_ascii_case("ANAState")
            && c3.eq_ignore_ascii_case("ChgCnt")
            && c4.eq_ignore_ascii_case("Weight")
            && c5.eq_ignore_ascii_case("State")
    )
}

/// Parses a single non-header, non-empty line into an [`NvmePortAnaEntry`].
pub fn parse_line(line: &str) -> Result<NvmePortAnaEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let port_id_tok = fields.next().ok_or(Errno::Einval)?;
    let ana_grp_tok = fields.next().ok_or(Errno::Einval)?;
    let ana_state = fields.next().ok_or(Errno::Einval)?;
    let change_count_tok = fields.next().ok_or(Errno::Einval)?;
    let weight_tok = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = port_id_tok.parse::<u16>().map_err(|_| Errno::Einval)?;
    let ana_grp = ana_grp_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let change_count = change_count_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let weight = weight_tok.parse::<u16>().map_err(|_| Errno::Einval)?;

    Ok(NvmePortAnaEntry {
        port_id,
        ana_grp,
        ana_state,
        change_count,
        weight,
        state,
    })
}

/// Zero-allocation iterator over parsed NVMe-oF port-to-ANA-group listener state entries.
#[derive(Debug, Clone)]
pub struct NvmePortAnaIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmePortAnaIter<'a> {
    type Item = Result<NvmePortAnaEntry<'a>, Errno>;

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
pub fn iter_entries(input: &str) -> NvmePortAnaIter<'_> {
    NvmePortAnaIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe-oF port-to-ANA-group listener state entries in `input`, failing on any malformed line.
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
    out: &mut [NvmePortAnaEntry<'a>],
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

/// Finds the first entry matching `port_id`.
pub fn find_by_port_id<'a>(
    input: &'a str,
    port_id: u16,
) -> Result<Option<NvmePortAnaEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.port_id == port_id {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `ana_grp`.
pub fn find_by_ana_grp<'a>(
    input: &'a str,
    ana_grp: u32,
) -> Result<Option<NvmePortAnaEntry<'a>>, Errno> {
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
) -> Result<Option<NvmePortAnaEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ana_state == ana_state {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
