#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe SMART/Health log entry
/// (`ctrl_id temp_c spare_pct used_pct media_errors crit_warn`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeSmartEntry {
    /// Numeric NVMe controller ID (e.g. `0`, `1`).
    pub ctrl_id: u32,
    /// Composite temperature in degrees Celsius.
    pub temp_c: i32,
    /// Available spare percentage (`0..=100`).
    pub spare_pct: u8,
    /// Percentage used (`0..=255`).
    pub used_pct: u8,
    /// Media and data integrity error count.
    pub media_errors: u64,
    /// Critical warning bitmask (decimal or `0x`-prefixed hex).
    pub crit_warn: u8,
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn parse_u8_dec_or_hex(s: &str) -> Result<u8, Errno> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16).map_err(|_| Errno::Einval)
    } else {
        s.parse::<u8>().map_err(|_| Errno::Einval)
    }
}

fn is_header_line(line: &str) -> bool {
    let mut cols = line.split_ascii_whitespace();
    let (Some(c0), Some(c1), Some(c2), Some(c3), Some(c4), Some(c5), None) = (
        cols.next(),
        cols.next(),
        cols.next(),
        cols.next(),
        cols.next(),
        cols.next(),
        cols.next(),
    ) else {
        return false;
    };
    c0.eq_ignore_ascii_case("Ctrl")
        && c1.eq_ignore_ascii_case("TempC")
        && c2.eq_ignore_ascii_case("SparePct")
        && c3.eq_ignore_ascii_case("UsedPct")
        && c4.eq_ignore_ascii_case("MediaErrors")
        && c5.eq_ignore_ascii_case("CritWarn")
}

/// Parses a single NVMe SMART/Health log table row
/// (`ctrl_id temp_c spare_pct used_pct media_errors crit_warn`).
///
/// Rejects blank lines, invalid integers, and column-count mismatches with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeSmartEntry, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
    let ctrl_id = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u32>()
        .map_err(|_| Errno::Einval)?;
    let temp_c = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<i32>()
        .map_err(|_| Errno::Einval)?;
    let spare_pct = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u8>()
        .map_err(|_| Errno::Einval)?;
    let used_pct = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u8>()
        .map_err(|_| Errno::Einval)?;
    let media_errors = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u64>()
        .map_err(|_| Errno::Einval)?;
    let crit_warn = parse_u8_dec_or_hex(cols.next().ok_or(Errno::Einval)?)?;

    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(NvmeSmartEntry {
        ctrl_id,
        temp_c,
        spare_pct,
        used_pct,
        media_errors,
        crit_warn,
    })
}

/// Zero-allocation validated view over a Linux NVMe SMART/Health log table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeSmartTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeSmartTable<'a> {
    /// Validates the full NVMe SMART/Health log table text (skipping blank/CRLF lines and an
    /// optional leading `Ctrl  TempC  SparePct  UsedPct  MediaErrors  CritWarn` header line).
    ///
    /// Returns `Errno::Einval` on any malformed row, column-count mismatch, invalid integer,
    /// or duplicate/misplaced header line.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let mut saw_any_non_blank = false;
        let mut count = 0usize;

        for raw_line in input.split('\n') {
            let line = strip_cr(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if is_header_line(line) {
                if saw_any_non_blank {
                    return Err(Errno::Einval);
                }
                saw_any_non_blank = true;
                continue;
            }
            saw_any_non_blank = true;
            let _entry = parse_line(line)?;
            count = count.checked_add(1).ok_or(Errno::Eoverflow)?;
        }

        Ok(Self { input, count })
    }

    /// Returns the number of SMART/Health entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no SMART/Health entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated SMART/Health entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeSmartIter<'a> {
        NvmeSmartIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first SMART/Health entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u32) -> Option<NvmeSmartEntry> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Looks up the first SMART/Health entry matching `temp_c`.
    #[must_use]
    pub fn find_by_temp_c(&self, temp_c: i32) -> Option<NvmeSmartEntry> {
        self.iter().find(|entry| entry.temp_c == temp_c)
    }

    /// Looks up the first SMART/Health entry with a non-zero `crit_warn` bitmask.
    #[must_use]
    pub fn find_first_crit_warn(&self) -> Option<NvmeSmartEntry> {
        self.iter().find(|entry| entry.crit_warn != 0)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeSmartEntry`] rows in an
/// [`NvmeSmartTable`].
#[derive(Debug, Clone)]
pub struct NvmeSmartIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl Iterator for NvmeSmartIter<'_> {
    type Item = NvmeSmartEntry;

    fn next(&mut self) -> Option<Self::Item> {
        for raw_line in &mut self.lines {
            let line = strip_cr(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if !self.saw_any_non_blank && is_header_line(line) {
                self.saw_any_non_blank = true;
                continue;
            }
            self.saw_any_non_blank = true;
            if let Ok(entry) = parse_line(line) {
                return Some(entry);
            }
        }
        None
    }
}
