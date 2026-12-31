#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation Linux NVMe PCIe drive/controller inventory table parser and lookup crate.
//!
//! Parses lines of the form:
//! `dev bdf model serial fw_rev size_gb`
//! with an optional header line:
//! `Dev  BDF  Model  Serial  FWRev  SizeGB`

use ferrux_types::Errno;

/// A single parsed NVMe PCIe drive/controller inventory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeDriveEntry<'a> {
    /// NVMe device name (e.g. `nvme0n1`).
    pub dev: &'a str,
    /// PCIe bus/device/function address (e.g. `0000:01:00.0`).
    pub bdf: &'a str,
    /// Drive model string.
    pub model: &'a str,
    /// Drive serial number string.
    pub serial: &'a str,
    /// Firmware revision string.
    pub fw_rev: &'a str,
    /// Drive capacity in gigabytes (`u64`).
    pub size_gb: u64,
}

/// Returns `true` if `line` matches the optional NVMe drive inventory table header.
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
        ) if c0.eq_ignore_ascii_case("Dev")
            && c1.eq_ignore_ascii_case("BDF")
            && c2.eq_ignore_ascii_case("Model")
            && c3.eq_ignore_ascii_case("Serial")
            && c4.eq_ignore_ascii_case("FWRev")
            && c5.eq_ignore_ascii_case("SizeGB")
    )
}

/// Parses a single non-header, non-empty line into an [`NvmeDriveEntry`].
pub fn parse_line(line: &str) -> Result<NvmeDriveEntry<'_>, Errno> {
    let mut fields = line.split_ascii_whitespace();
    let dev = fields.next().ok_or(Errno::Einval)?;
    let bdf = fields.next().ok_or(Errno::Einval)?;
    let model = fields.next().ok_or(Errno::Einval)?;
    let serial = fields.next().ok_or(Errno::Einval)?;
    let fw_rev = fields.next().ok_or(Errno::Einval)?;
    let size_tok = fields.next().ok_or(Errno::Einval)?;

    if fields.next().is_some() {
        return Err(Errno::Einval);
    }

    let size_gb = size_tok.parse::<u64>().map_err(|_| Errno::Einval)?;

    Ok(NvmeDriveEntry {
        dev,
        bdf,
        model,
        serial,
        fw_rev,
        size_gb,
    })
}

/// Zero-allocation iterator over parsed NVMe drive inventory entries.
#[derive(Debug, Clone)]
pub struct NvmeDriveIter<'a> {
    lines: core::str::Lines<'a>,
    saw_entry: bool,
}

impl<'a> Iterator for NvmeDriveIter<'a> {
    type Item = Result<NvmeDriveEntry<'a>, Errno>;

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
pub fn iter_entries(input: &str) -> NvmeDriveIter<'_> {
    NvmeDriveIter {
        lines: input.lines(),
        saw_entry: false,
    }
}

/// Counts valid NVMe drive inventory entries in `input`, failing on any malformed line.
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
    out: &mut [NvmeDriveEntry<'a>],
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

/// Finds the first entry matching `dev` (case-sensitive exact match).
pub fn find_by_dev<'a>(
    input: &'a str,
    dev: &str,
) -> Result<Option<NvmeDriveEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.dev == dev {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `bdf` (case-sensitive exact match).
pub fn find_by_bdf<'a>(
    input: &'a str,
    bdf: &str,
) -> Result<Option<NvmeDriveEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.bdf == bdf {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Finds the first entry matching `serial` (case-sensitive exact match).
pub fn find_by_serial<'a>(
    input: &'a str,
    serial: &str,
) -> Result<Option<NvmeDriveEntry<'a>>, Errno> {
    for item in iter_entries(input) {
        let entry = item?;
        if entry.serial == serial {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}
