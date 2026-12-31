#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe Device Self-Test log entry
/// (`ctrl_id dst_code status segment poh failing_lba`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeSelfTestEntry<'a> {
    /// Numeric NVMe controller ID (e.g. `0`, `1`).
    pub ctrl_id: u32,
    /// Device self-test code (`1` short, `2` extended, etc., decimal or `0x`-prefixed hex).
    pub dst_code: u8,
    /// Self-test result status (e.g. `completed`, `aborted`, `failed`, `in_progress`).
    pub status: &'a str,
    /// Failing segment number (e.g. `0`, `1`, `7`).
    pub segment: u8,
    /// Power-on hours recorded at test completion/failure.
    pub poh: u64,
    /// Failing logical block address (decimal or `0x`-prefixed hex).
    pub failing_lba: u64,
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

fn parse_u64_dec_or_hex(s: &str) -> Result<u64, Errno> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| Errno::Einval)
    } else {
        s.parse::<u64>().map_err(|_| Errno::Einval)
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
        && c1.eq_ignore_ascii_case("DSTCode")
        && c2.eq_ignore_ascii_case("Status")
        && c3.eq_ignore_ascii_case("Segment")
        && c4.eq_ignore_ascii_case("POH")
        && c5.eq_ignore_ascii_case("FailingLBA")
}

/// Parses a single NVMe Device Self-Test log table row
/// (`ctrl_id dst_code status segment poh failing_lba`).
///
/// Rejects blank lines, empty fields, invalid integers, and column-count mismatches
/// with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeSelfTestEntry<'_>, Errno> {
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
    let dst_code = parse_u8_dec_or_hex(cols.next().ok_or(Errno::Einval)?)?;
    let status = cols.next().ok_or(Errno::Einval)?;
    if status.is_empty() {
        return Err(Errno::Einval);
    }
    let segment = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u8>()
        .map_err(|_| Errno::Einval)?;
    let poh = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u64>()
        .map_err(|_| Errno::Einval)?;
    let failing_lba = parse_u64_dec_or_hex(cols.next().ok_or(Errno::Einval)?)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(NvmeSelfTestEntry {
        ctrl_id,
        dst_code,
        status,
        segment,
        poh,
        failing_lba,
    })
}

/// Zero-allocation validated view over a Linux NVMe Device Self-Test log table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeSelfTestTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeSelfTestTable<'a> {
    /// Validates the full NVMe Device Self-Test log table text (skipping blank/CRLF lines and an
    /// optional leading `Ctrl  DSTCode  Status  Segment  POH  FailingLBA` header line).
    ///
    /// Returns `Errno::Einval` on any malformed row, column-count mismatch, empty field,
    /// invalid integer, or duplicate/misplaced header line.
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

    /// Returns the number of device self-test entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no device self-test entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated device self-test entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeSelfTestIter<'a> {
        NvmeSelfTestIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first device self-test entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u32) -> Option<NvmeSelfTestEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Looks up the first device self-test entry matching `status`.
    #[must_use]
    pub fn find_by_status(&self, status: &str) -> Option<NvmeSelfTestEntry<'a>> {
        self.iter().find(|entry| entry.status == status)
    }

    /// Looks up the first device self-test entry matching `segment`.
    #[must_use]
    pub fn find_by_segment(&self, segment: u8) -> Option<NvmeSelfTestEntry<'a>> {
        self.iter().find(|entry| entry.segment == segment)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeSelfTestEntry`] rows in an
/// [`NvmeSelfTestTable`].
#[derive(Debug, Clone)]
pub struct NvmeSelfTestIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeSelfTestIter<'a> {
    type Item = NvmeSelfTestEntry<'a>;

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
