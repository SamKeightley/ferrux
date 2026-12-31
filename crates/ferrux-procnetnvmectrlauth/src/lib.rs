#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe-oF controller-to-subsystem active authentication session table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id subnqn hash_algo dh_group auth_state rekey_cnt`
//! with an optional header line:
//! `Ctrl  SubNQN  Hash  DHGroup  AuthState  RekeyCnt`

use ferrux_types::Errno;

/// A single parsed NVMe-oF controller-to-subsystem active authentication session entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCtrlAuthEntry<'a> {
    /// Controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// Subsystem NVMe Qualified Name (NQN).
    pub subnqn: &'a str,
    /// DH-HMAC-CHAP hash algorithm string (e.g. `sha256`, `sha384`, `sha512`).
    pub hash_algo: &'a str,
    /// Diffie-Hellman group string (e.g. `ffdhe2048`, `ffdhe4096`, `null`).
    pub dh_group: &'a str,
    /// Session authentication state (e.g. `authenticated`, `rekeying`, `failed`).
    pub auth_state: &'a str,
    /// Number of completed rekey operations (`u64`).
    pub rekey_cnt: u64,
}

/// Returns `true` if `line` matches the optional NVMe-oF controller auth session table header.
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
            && c1.eq_ignore_ascii_case("SubNQN")
            && c2.eq_ignore_ascii_case("Hash")
            && c3.eq_ignore_ascii_case("DHGroup")
            && c4.eq_ignore_ascii_case("AuthState")
            && c5.eq_ignore_ascii_case("RekeyCnt")
    )
}

/// Parses a single non-header, non-empty line into an [`NvmeCtrlAuthEntry`].
pub fn parse_line(line: &str) -> Result<NvmeCtrlAuthEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let subnqn = fields.next().ok_or(Errno::Einval)?;
    let hash_algo = fields.next().ok_or(Errno::Einval)?;
    let dh_group = fields.next().ok_or(Errno::Einval)?;
    let auth_state = fields.next().ok_or(Errno::Einval)?;
    let rekey_cnt_tok = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let rekey_cnt = rekey_cnt_tok.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(NvmeCtrlAuthEntry {
        ctrl_id,
        subnqn,
        hash_algo,
        dh_group,
        auth_state,
        rekey_cnt,
    })
}

/// Zero-allocation iterator over parsed NVMe-oF controller auth session entries.
#[derive(Debug, Clone)]
pub struct NvmeCtrlAuthIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmeCtrlAuthIter<'a> {
    type Item = Result<NvmeCtrlAuthEntry<'a>, Errno>;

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
pub fn iter_entries(input: &str) -> NvmeCtrlAuthIter<'_> {
    NvmeCtrlAuthIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe-oF controller auth session entries in `input`, failing on any malformed line.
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
    out: &mut [NvmeCtrlAuthEntry<'a>],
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
) -> Result<Option<NvmeCtrlAuthEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ctrl_id == ctrl_id {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `subnqn` (case-sensitive exact match).
pub fn find_by_subnqn<'a>(
    input: &'a str,
    subnqn: &str,
) -> Result<Option<NvmeCtrlAuthEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.subnqn == subnqn {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `auth_state` (case-sensitive exact match).
pub fn find_by_auth_state<'a>(
    input: &'a str,
    auth_state: &str,
) -> Result<Option<NvmeCtrlAuthEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.auth_state == auth_state {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
