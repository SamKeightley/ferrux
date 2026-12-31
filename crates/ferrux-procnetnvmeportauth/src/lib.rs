#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF port-to-subsystem authentication requirement table parser and lookup crate.
//!
//! Parses lines of the form:
//! `port_id subnqn auth_mode tls_mode psk_key_id state`
//! with an optional header line:
//! `Port  SubNQN  Auth  TLS  PSKId  State`

use ferrux_types::Errno;

/// A single parsed NVMe-oF port-to-subsystem authentication requirement entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePortAuthEntry<'a> {
    /// Target port identifier (`u16`).
    pub port_id: u16,
    /// Subsystem NVMe Qualified Name (NQN).
    pub subnqn: &'a str,
    /// Authentication mode string (e.g. `dhchap`, `none`, `bi-dir`).
    pub auth_mode: &'a str,
    /// TLS mode string (e.g. `tls13`, `required`, `none`).
    pub tls_mode: &'a str,
    /// Pre-shared key identifier (e.g. `psk-01`, `-`).
    pub psk_key_id: &'a str,
    /// Policy state string (e.g. `enforced`, `optional`, `disabled`).
    pub state: &'a str,
}

/// Returns `true` if `line` matches the optional NVMe-oF port authentication table header.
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
            && c2.eq_ignore_ascii_case("Auth")
            && c3.eq_ignore_ascii_case("TLS")
            && c4.eq_ignore_ascii_case("PSKId")
            && c5.eq_ignore_ascii_case("State")
    )
}

/// Parses a single non-header, non-empty line into an [`NvmePortAuthEntry`].
pub fn parse_line(line: &str) -> Result<NvmePortAuthEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let port_id_tok = fields.next().ok_or(Errno::Einval)?;
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let auth_mode = fields.next().ok_or(Errno::Einval)?;
    let tls_mode = fields.next().ok_or(Errno::Einval)?;
    let psk_key_id = fields.next().ok_or(Errno::Einval)?;
    let state = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let port_id = port_id_tok.parse::<u16>().map_err(|_| Errno::Einval)?;

    Ok(NvmePortAuthEntry {
        port_id,
        subnqn,
        auth_mode,
        tls_mode,
        psk_key_id,
        state,
    })
}

/// Zero-allocation iterator over parsed NVMe-oF port authentication requirement entries.
#[derive(Debug, Clone)]
pub struct NvmePortAuthIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmePortAuthIter<'a> {
    type Item = Result<NvmePortAuthEntry<'a>, Errno>;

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
pub fn iter_entries(input: &str) -> NvmePortAuthIter<'_> {
    NvmePortAuthIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe-oF port authentication requirement entries in `input`, failing on any malformed line.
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
    out: &mut [NvmePortAuthEntry<'a>],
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
) -> Result<Option<NvmePortAuthEntry<'a>>, Errno> {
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
) -> Result<Option<NvmePortAuthEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.subnqn == subnqn {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `tls_mode` (case-sensitive exact match).
pub fn find_by_tls_mode<'a>(
    input: &'a str,
    tls_mode: &str,
) -> Result<Option<NvmePortAuthEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.tls_mode == tls_mode {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
