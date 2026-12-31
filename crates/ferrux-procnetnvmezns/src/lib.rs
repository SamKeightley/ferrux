#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe Zoned Namespaces (ZNS) zone descriptor entry
/// (`dev zone_start capacity write_ptr state zone_type`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeZnsEntry<'a> {
    /// Zoned block device name (e.g. `nvme0n1`).
    pub dev: &'a str,
    /// Starting sector/LBA of the zone (decimal or `0x`-prefixed hex).
    pub zone_start: u64,
    /// Writable capacity of the zone in sectors/blocks (decimal or `0x`-prefixed hex).
    pub capacity: u64,
    /// Current write pointer position (decimal or `0x`-prefixed hex).
    pub write_ptr: u64,
    /// Zone state (e.g. `empty`, `implicit_open`, `explicit_open`, `closed`, `full`).
    pub state: &'a str,
    /// Zone type (e.g. `seq_write_required`, `conventional`).
    pub zone_type: &'a str,
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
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
    c0.eq_ignore_ascii_case("Dev")
        && c1.eq_ignore_ascii_case("Start")
        && c2.eq_ignore_ascii_case("Cap")
        && c3.eq_ignore_ascii_case("WP")
        && c4.eq_ignore_ascii_case("State")
        && c5.eq_ignore_ascii_case("Type")
}

/// Parses a single NVMe ZNS zone descriptor table row
/// (`dev zone_start capacity write_ptr state zone_type`).
///
/// Rejects blank lines, empty fields, invalid integers, and column-count mismatches
/// with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeZnsEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
    let dev = cols.next().ok_or(Errno::Einval)?;
    if dev.is_empty() {
        return Err(Errno::Einval);
    }
    let zone_start = parse_u64_dec_or_hex(cols.next().ok_or(Errno::Einval)?)?;
    let capacity = parse_u64_dec_or_hex(cols.next().ok_or(Errno::Einval)?)?;
    let write_ptr = parse_u64_dec_or_hex(cols.next().ok_or(Errno::Einval)?)?;
    let state = cols.next().ok_or(Errno::Einval)?;
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    let zone_type = cols.next().ok_or(Errno::Einval)?;
    if zone_type.is_empty() {
        return Err(Errno::Einval);
    }
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(NvmeZnsEntry {
        dev,
        zone_start,
        capacity,
        write_ptr,
        state,
        zone_type,
    })
}

/// Zero-allocation validated view over a Linux NVMe ZNS zone descriptor table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeZnsTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeZnsTable<'a> {
    /// Validates the full NVMe ZNS zone descriptor table text (skipping blank/CRLF lines and an
    /// optional leading `Dev  Start  Cap  WP  State  Type` header line).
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

    /// Returns the number of zone descriptor entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no zone descriptor entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated zone descriptor entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeZnsIter<'a> {
        NvmeZnsIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first zone descriptor entry matching `dev`.
    #[must_use]
    pub fn find_by_dev(&self, dev: &str) -> Option<NvmeZnsEntry<'a>> {
        self.iter().find(|entry| entry.dev == dev)
    }

    /// Looks up the first zone descriptor entry matching `zone_start`.
    #[must_use]
    pub fn find_by_zone_start(&self, zone_start: u64) -> Option<NvmeZnsEntry<'a>> {
        self.iter().find(|entry| entry.zone_start == zone_start)
    }

    /// Looks up the first zone descriptor entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<NvmeZnsEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeZnsEntry`] rows in an
/// [`NvmeZnsTable`].
#[derive(Debug, Clone)]
pub struct NvmeZnsIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeZnsIter<'a> {
    type Item = NvmeZnsEntry<'a>;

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
