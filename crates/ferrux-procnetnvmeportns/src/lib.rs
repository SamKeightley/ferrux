#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF port-to-namespace export path table parser and lookup crate.
//!
//! Parses lines of the form:
//! `port_id subnqn nsid trtype ana_grp state`
//! with an optional header line:
//! `Port  SubNQN  NSID  TrType  ANAGrp  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF port-to-namespace export path table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortNsEntry<'a> {
    /// Target port identifier (`u16`).
    pub port_id: u16,
    /// Subsystem NVMe Qualified Name (NQN).
    pub subnqn: &'a str,
    /// Namespace identifier (`u32`).
    pub nsid: u32,
    /// Transport type string (e.g. `tcp`, `rdma`, `fc`, `loop`).
    pub trtype: &'a str,
    /// Asymmetric Namespace Access (ANA) group identifier (`u32`).
    pub ana_grp: u32,
    /// Export path state string (e.g. `live`, `disabled`, `inaccessible`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF port-to-namespace table header.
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
            && c1.eq_ignore_ascii_case("SubNQN")
            && c2.eq_ignore_ascii_case("NSID")
            && c3.eq_ignore_ascii_case("TrType")
            && c4.eq_ignore_ascii_case("ANAGrp")
            && c5.eq_ignore_ascii_case("State")
    )
}

/// Parses a single non-header, non-empty line into an [`NvmePortNsEntry`].
pub fn parse_line(line: &str) -> Result<NvmePortNsEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let port_id_tok = fields.next().ok_or(Errno::Einval)?;
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let nsid_tok = fields.next().ok_or(Errno::Einval)?;
    let trtype = fields.next().ok_or(Errno::Einval)?;
    let ana_grp_tok = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = port_id_tok.parse::<u16>().map_err(|_| Errno::Einval)?;
    let nsid = nsid_tok.parse::<u32>().map_err(|_| Errno::Einval)?;
    let ana_grp = ana_grp_tok.parse::<u32>().map_err(|_| Errno::Einval)?;

    Ok(NvmePortNsEntry {
        port_id,
        subnqn,
        nsid,
        trtype,
        ana_grp,
        state,
    })
}

/// Zero-allocation iterator over parsed NVMe-oF port-to-namespace export path entries.
#[derive(Debug, Clone)]
pub struct NvmePortNsIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmePortNsIter<'a> {
    type Item = Result<NvmePortNsEntry<'a>, Errno>;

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
pub fn iter_entries(input: &str) -> NvmePortNsIter<'_> {
    NvmePortNsIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe-oF port-to-namespace export path entries in `input`, failing on any malformed line.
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
    out: &mut [NvmePortNsEntry<'a>],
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
) -> Result<Option<NvmePortNsEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.port_id == port_id {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `subnqn` (case-sensitive exact match).
pub fn find_by_subnqn<'a>(
    input: &'a str,
    subnqn: &str,
) -> Result<Option<NvmePortNsEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.subnqn == subnqn {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `nsid`.
pub fn find_by_nsid<'a>(
    input: &'a str,
    nsid: u32,
) -> Result<Option<NvmePortNsEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.nsid == nsid {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
