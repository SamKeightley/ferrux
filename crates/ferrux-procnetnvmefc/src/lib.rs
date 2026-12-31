#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe-oF Fibre Channel (FC) controller entry
/// (`ctrl_id wwnn wwpn subnqn state queue_count`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeFcEntry<'a> {
    /// Controller identifier (e.g. `nvme0`, `nvme1`).
    pub ctrl_id: &'a str,
    /// World Wide Node Name (`wwnn`).
    pub wwnn: &'a str,
    /// World Wide Port Name (`wwpn`).
    pub wwpn: &'a str,
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Controller state (e.g. `live`, `connecting`, `resetting`, `deleting`).
    pub state: &'a str,
    /// Active queue count (`u32`).
    pub queue_count: u32,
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
        && c1.eq_ignore_ascii_case("WWNN")
        && c2.eq_ignore_ascii_case("WWPN")
        && c3.eq_ignore_ascii_case("SubNQN")
        && c4.eq_ignore_ascii_case("State")
        && c5.eq_ignore_ascii_case("Queues")
}

fn parse_u32_strict(raw: &str) -> Result<u32, Errno> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    raw.parse::<u32>().map_err(|_| Errno::Einval)
}

/// Parses a single NVMe-oF FC controller entry line
/// (`ctrl_id wwnn wwpn subnqn state queue_count`).
///
/// Rejects blank lines, empty fields, column-count mismatches, and invalid `u32` integers
/// with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeFcEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
    let ctrl_id = cols.next().ok_or(Errno::Einval)?;
    if ctrl_id.is_empty() {
        return Err(Errno::Einval);
    }
    let wwnn = cols.next().ok_or(Errno::Einval)?;
    if wwnn.is_empty() {
        return Err(Errno::Einval);
    }
    let wwpn = cols.next().ok_or(Errno::Einval)?;
    if wwpn.is_empty() {
        return Err(Errno::Einval);
    }
    let subnqn = cols.next().ok_or(Errno::Einval)?;
    if subnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let state = cols.next().ok_or(Errno::Einval)?;
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    let queues_raw = cols.next().ok_or(Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    let queue_count = parse_u32_strict(queues_raw)?;

    Ok(NvmeFcEntry {
        ctrl_id,
        wwnn,
        wwpn,
        subnqn,
        state,
        queue_count,
    })
}

/// Zero-allocation validated view over a Linux NVMe-oF FC controller table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeFcTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeFcTable<'a> {
    /// Validates the full NVMe-oF FC table text (skipping blank/CRLF lines and an optional
    /// leading `Ctrl  WWNN  WWPN  SubNQN  State  Queues` header line).
    ///
    /// Returns `Errno::Einval` on any malformed row, column-count mismatch, empty field,
    /// duplicate/misplaced header line, or invalid `u32` integer.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let mut saw_any_non_blank = false;
        let mut count = 0usize;

        for raw_line in input.split('\n') {
            let line = strip_cr(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if !saw_any_non_blank && is_header_line(line) {
                saw_any_non_blank = true;
                continue;
            }
            saw_any_non_blank = true;
            let _entry = parse_line(line)?;
            count = count.checked_add(1).ok_or(Errno::Eoverflow)?;
        }

        Ok(Self { input, count })
    }

    /// Returns the number of controller entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no controller entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated controller entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeFcIter<'a> {
        NvmeFcIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first controller entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: &str) -> Option<NvmeFcEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Looks up the first controller entry matching `wwnn`.
    #[must_use]
    pub fn find_by_wwnn(&self, wwnn: &str) -> Option<NvmeFcEntry<'a>> {
        self.iter().find(|entry| entry.wwnn == wwnn)
    }

    /// Looks up the first controller entry matching `wwpn`.
    #[must_use]
    pub fn find_by_wwpn(&self, wwpn: &str) -> Option<NvmeFcEntry<'a>> {
        self.iter().find(|entry| entry.wwpn == wwpn)
    }

    /// Looks up the first controller entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<NvmeFcEntry<'a>> {
        self.iter().find(|entry| entry.subnqn == subnqn)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeFcEntry`] rows in an [`NvmeFcTable`].
#[derive(Debug, Clone)]
pub struct NvmeFcIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeFcIter<'a> {
    type Item = NvmeFcEntry<'a>;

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
