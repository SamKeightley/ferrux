#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe Predictable Latency Mode (PLM) per-NVM-set log table parser and lookup crate.
//!
//! Parses lines of the form:
//! `ctrl_id nvmset_id window_mode dtwin_reads dtwin_writes dtwin_time_ms`
//! with an optional header line:
//! `Ctrl  NVMSet  Window  DTWINReads  DTWINWrites  DTWINTimeMs`

use ferrux_types::Errno;

/// A single parsed NVMe Predictable Latency Mode (PLM) per-NVM-set log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmePredictEntry<'a> {
    /// NVMe controller identifier (e.g. `nvme0`).
    pub ctrl_id: &'a str,
    /// NVM Set identifier (`u16`).
    pub nvmset_id: u16,
    /// Current PLM window mode (e.g. `dtwin`, `ndwin`).
    pub window_mode: &'a str,
    /// DTWIN read estimate/counter (`u64`).
    pub dtwin_reads: u64,
    /// DTWIN write estimate/counter (`u64`).
    pub dtwin_writes: u64,
    /// DTWIN time window in milliseconds (`u64`).
    pub dtwin_time_ms: u64,
}

/// Returns `true` if `line` matches the optional NVMe PLM log table header.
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
            && c1.eq_ignore_ascii_case("NVMSet")
            && c2.eq_ignore_ascii_case("Window")
            && c3.eq_ignore_ascii_case("DTWINReads")
            && c4.eq_ignore_ascii_case("DTWINWrites")
            && c5.eq_ignore_ascii_case("DTWINTimeMs")
    )
}

/// Parses a single non-header, non-empty line into an [`NvmePredictEntry`].
pub fn parse_line(line: &str) -> Result<NvmePredictEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let ctrl_id = fields.next().ok_or(Errno::Einval)?;
    let nvmset_id_tok = fields.next().ok_or(Errno::Einval)?;
    let window_mode = fields.next().ok_or(Errno::Einval)?;
    let dtwin_reads_tok = fields.next().ok_or(Errno::Einval)?;
    let dtwin_writes_tok = fields.next().ok_or(Errno::Einval)?;
    let dtwin_time_tok = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let nvmset_id = nvmset_id_tok.parse::<u16>().map_err(|_| Errno::Einval)?;
    let dtwin_reads = dtwin_reads_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let dtwin_writes = dtwin_writes_tok.parse::<u64>().map_err(|_| Errno::Einval)?;
    let dtwin_time_ms = dtwin_time_tok.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(NvmePredictEntry {
        ctrl_id,
        nvmset_id,
        window_mode,
        dtwin_reads,
        dtwin_writes,
        dtwin_time_ms,
    })
}

/// Zero-allocation iterator over parsed NVMe PLM per-NVM-set log entries.
#[derive(Debug, Clone)]
pub struct NvmePredictIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmePredictIter<'a> {
    type Item = Result<NvmePredictEntry<'a>, Errno>;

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
pub fn iter_entries(input: &str) -> NvmePredictIter<'_> {
    NvmePredictIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe PLM log entries in `input`, failing on any malformed line.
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
    out: &mut [NvmePredictEntry<'a>],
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
) -> Result<Option<NvmePredictEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.ctrl_id == ctrl_id {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `nvmset_id`.
pub fn find_by_nvmset_id<'a>(
    input: &'a str,
    nvmset_id: u16,
) -> Result<Option<NvmePredictEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.nvmset_id == nvmset_id {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `window_mode` (case-sensitive exact match).
pub fn find_by_window_mode<'a>(
    input: &'a str,
    window_mode: &str,
) -> Result<Option<NvmePredictEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.window_mode == window_mode {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
