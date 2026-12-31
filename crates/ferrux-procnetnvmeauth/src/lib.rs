#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe-oF DH-HMAC-CHAP authentication entry
/// (`ctrl_id hostnqn hash dhgroup mode status`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeAuthEntry<'a> {
    /// Numeric NVMe controller ID (e.g. `0`, `1`).
    pub ctrl_id: u32,
    /// Host NVMe Qualified Name (`hostnqn`).
    pub hostnqn: &'a str,
    /// HMAC hash algorithm (e.g. `hmac(sha256)`, `hmac(sha384)`, `hmac(sha512)`).
    pub hash: &'a str,
    /// Diffie-Hellman group (e.g. `ffdhe2048`, `ffdhe3072`, `null`).
    pub dhgroup: &'a str,
    /// Authentication mode (e.g. `bidirectional`, `unidirectional`).
    pub mode: &'a str,
    /// Authentication status (e.g. `authenticated`, `failed`, `pending`).
    pub status: &'a str,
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
        && c1.eq_ignore_ascii_case("HostNQN")
        && c2.eq_ignore_ascii_case("Hash")
        && c3.eq_ignore_ascii_case("DHGroup")
        && c4.eq_ignore_ascii_case("Mode")
        && c5.eq_ignore_ascii_case("Status")
}

/// Parses a single NVMe-oF DH-HMAC-CHAP authentication table row
/// (`ctrl_id hostnqn hash dhgroup mode status`).
///
/// Rejects blank lines, empty fields, invalid integers, and column-count mismatches
/// with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeAuthEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
    let ctrl_str = cols.next().ok_or(Errno::Einval)?;
    let ctrl_id = ctrl_str.parse::<u32>().map_err(|_| Errno::Einval)?;
    let hostnqn = cols.next().ok_or(Errno::Einval)?;
    if hostnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let hash = cols.next().ok_or(Errno::Einval)?;
    if hash.is_empty() {
        return Err(Errno::Einval);
    }
    let dhgroup = cols.next().ok_or(Errno::Einval)?;
    if dhgroup.is_empty() {
        return Err(Errno::Einval);
    }
    let mode = cols.next().ok_or(Errno::Einval)?;
    if mode.is_empty() {
        return Err(Errno::Einval);
    }
    let status = cols.next().ok_or(Errno::Einval)?;
    if status.is_empty() {
        return Err(Errno::Einval);
    }
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(NvmeAuthEntry {
        ctrl_id,
        hostnqn,
        hash,
        dhgroup,
        mode,
        status,
    })
}

/// Zero-allocation validated view over a Linux NVMe-oF DH-HMAC-CHAP authentication table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeAuthTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeAuthTable<'a> {
    /// Validates the full NVMe-oF authentication table text (skipping blank/CRLF lines and an
    /// optional leading `Ctrl  HostNQN  Hash  DHGroup  Mode  Status` header line).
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

    /// Returns the number of authentication entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no authentication entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated authentication entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeAuthIter<'a> {
        NvmeAuthIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first authentication entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u32) -> Option<NvmeAuthEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Looks up the first authentication entry matching `hostnqn`.
    #[must_use]
    pub fn find_by_hostnqn(&self, hostnqn: &str) -> Option<NvmeAuthEntry<'a>> {
        self.iter().find(|entry| entry.hostnqn == hostnqn)
    }

    /// Looks up the first authentication entry matching `hash`.
    #[must_use]
    pub fn find_by_hash(&self, hash: &str) -> Option<NvmeAuthEntry<'a>> {
        self.iter().find(|entry| entry.hash == hash)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeAuthEntry`] rows in an
/// [`NvmeAuthTable`].
#[derive(Debug, Clone)]
pub struct NvmeAuthIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeAuthIter<'a> {
    type Item = NvmeAuthEntry<'a>;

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
