#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe Sanitize status log entry
/// (`ctrl_id status progress action est_overwrite_sec est_block_sec`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeSanitizeEntry<'a> {
    /// Numeric NVMe controller ID (e.g. `0`, `1`).
    pub ctrl_id: u32,
    /// Sanitize operation status (e.g. `completed`, `in_progress`, `failed`, `never_sanitized`).
    pub status: &'a str,
    /// Sanitize progress value (`SPROG`, `0..=65535`).
    pub progress: u16,
    /// Sanitize action (e.g. `block_erase`, `overwrite`, `crypto_erase`, `exit_failure`).
    pub action: &'a str,
    /// Estimated time for overwrite sanitize in seconds.
    pub est_overwrite_sec: u32,
    /// Estimated time for block erase sanitize in seconds.
    pub est_block_sec: u32,
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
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
        && c1.eq_ignore_ascii_case("Status")
        && c2.eq_ignore_ascii_case("Progress")
        && c3.eq_ignore_ascii_case("Action")
        && c4.eq_ignore_ascii_case("EstOverwrite")
        && c5.eq_ignore_ascii_case("EstBlock")
}

/// Parses a single NVMe Sanitize status log table row
/// (`ctrl_id status progress action est_overwrite_sec est_block_sec`).
///
/// Rejects blank lines, empty fields, invalid integers, and column-count mismatches
/// with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeSanitizeEntry<'_>, Errno> {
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
    let status = cols.next().ok_or(Errno::Einval)?;
    if status.is_empty() {
        return Err(Errno::Einval);
    }
    let progress = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u16>()
        .map_err(|_| Errno::Einval)?;
    let action = cols.next().ok_or(Errno::Einval)?;
    if action.is_empty() {
        return Err(Errno::Einval);
    }
    let est_overwrite_sec = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u32>()
        .map_err(|_| Errno::Einval)?;
    let est_block_sec = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u32>()
        .map_err(|_| Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(NvmeSanitizeEntry {
        ctrl_id,
        status,
        progress,
        action,
        est_overwrite_sec,
        est_block_sec,
    })
}

/// Zero-allocation validated view over a Linux NVMe Sanitize status log table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeSanitizeTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeSanitizeTable<'a> {
    /// Validates the full NVMe Sanitize status log table text (skipping blank/CRLF lines and an
    /// optional leading `Ctrl  Status  Progress  Action  EstOverwrite  EstBlock` header line).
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

    /// Returns the number of sanitize status entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no sanitize status entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated sanitize status entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeSanitizeIter<'a> {
        NvmeSanitizeIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first sanitize status entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u32) -> Option<NvmeSanitizeEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Looks up the first sanitize status entry matching `status`.
    #[must_use]
    pub fn find_by_status(&self, status: &str) -> Option<NvmeSanitizeEntry<'a>> {
        self.iter().find(|entry| entry.status == status)
    }

    /// Looks up the first sanitize status entry matching `action`.
    #[must_use]
    pub fn find_by_action(&self, action: &str) -> Option<NvmeSanitizeEntry<'a>> {
        self.iter().find(|entry| entry.action == action)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeSanitizeEntry`] rows in an
/// [`NvmeSanitizeTable`].
#[derive(Debug, Clone)]
pub struct NvmeSanitizeIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeSanitizeIter<'a> {
    type Item = NvmeSanitizeEntry<'a>;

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
