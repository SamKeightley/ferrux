#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe Asymmetric Namespace Access (ANA) state entry
/// (`ctrl_id ana_group state nsid_count`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeAnaEntry<'a> {
    /// Controller identifier (e.g. `nvme0`, `nvme1`).
    pub ctrl_id: &'a str,
    /// ANA Group Identifier (`u32`).
    pub ana_group: u32,
    /// ANA state (e.g. `optimized`, `non-optimized`, `inaccessible`, `persistent-loss`).
    pub state: &'a str,
    /// Number of namespaces belonging to this ANA group (`u32`).
    pub nsid_count: u32,
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn is_header_line(line: &str) -> bool {
    let mut cols = line.split_ascii_whitespace();
    let (Some(c0), Some(c1), Some(c2), Some(c3), None) =
        (cols.next(), cols.next(), cols.next(), cols.next(), cols.next())
    else {
        return false;
    };
    c0.eq_ignore_ascii_case("Ctrl")
        && c1.eq_ignore_ascii_case("ANAGroup")
        && c2.eq_ignore_ascii_case("State")
        && c3.eq_ignore_ascii_case("NSIDs")
}

fn parse_u32_strict(raw: &str) -> Result<u32, Errno> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    raw.parse::<u32>().map_err(|_| Errno::Einval)
}

/// Parses a single NVMe ANA state entry line (`ctrl_id ana_group state nsid_count`).
///
/// Rejects blank lines, empty fields, column-count mismatches, and invalid `u32` integers
/// with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeAnaEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
    let ctrl_id = cols.next().ok_or(Errno::Einval)?;
    if ctrl_id.is_empty() {
        return Err(Errno::Einval);
    }
    let ana_group_raw = cols.next().ok_or(Errno::Einval)?;
    let state = cols.next().ok_or(Errno::Einval)?;
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    let nsid_count_raw = cols.next().ok_or(Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    let ana_group = parse_u32_strict(ana_group_raw)?;
    let nsid_count = parse_u32_strict(nsid_count_raw)?;

    Ok(NvmeAnaEntry {
        ctrl_id,
        ana_group,
        state,
        nsid_count,
    })
}

/// Zero-allocation validated view over a Linux NVMe ANA state table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeAnaTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeAnaTable<'a> {
    /// Validates the full NVMe ANA table text (skipping blank/CRLF lines and an optional
    /// leading `Ctrl  ANAGroup  State  NSIDs` header line).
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

    /// Returns the number of ANA entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no ANA entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated ANA entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeAnaIter<'a> {
        NvmeAnaIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first ANA entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: &str) -> Option<NvmeAnaEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Looks up the first ANA entry matching `ana_group`.
    #[must_use]
    pub fn find_by_ana_group(&self, ana_group: u32) -> Option<NvmeAnaEntry<'a>> {
        self.iter().find(|entry| entry.ana_group == ana_group)
    }

    /// Looks up the first ANA entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<NvmeAnaEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeAnaEntry`] rows in an [`NvmeAnaTable`].
#[derive(Debug, Clone)]
pub struct NvmeAnaIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeAnaIter<'a> {
    type Item = NvmeAnaEntry<'a>;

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
