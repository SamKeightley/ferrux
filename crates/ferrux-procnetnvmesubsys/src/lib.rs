#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe-oF subsystem entry
/// (`subnqn model serial firmware ports state`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeSubsysEntry<'a> {
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Controller/subsystem model string (whitespace-free token).
    pub model: &'a str,
    /// Subsystem serial number.
    pub serial: &'a str,
    /// Firmware revision string.
    pub firmware: &'a str,
    /// Number of ports exposed by the subsystem.
    pub ports: u32,
    /// Subsystem state (e.g. `live`, `connecting`, `dead`).
    pub state: &'a str,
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
    c0.eq_ignore_ascii_case("SubNQN")
        && c1.eq_ignore_ascii_case("Model")
        && c2.eq_ignore_ascii_case("Serial")
        && c3.eq_ignore_ascii_case("Firmware")
        && c4.eq_ignore_ascii_case("Ports")
        && c5.eq_ignore_ascii_case("State")
}

/// Parses a single NVMe-oF subsystem table row
/// (`subnqn model serial firmware ports state`).
///
/// Rejects blank lines, empty fields, invalid integers, and column-count mismatches
/// with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeSubsysEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
    let subnqn = cols.next().ok_or(Errno::Einval)?;
    if subnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let model = cols.next().ok_or(Errno::Einval)?;
    if model.is_empty() {
        return Err(Errno::Einval);
    }
    let serial = cols.next().ok_or(Errno::Einval)?;
    if serial.is_empty() {
        return Err(Errno::Einval);
    }
    let firmware = cols.next().ok_or(Errno::Einval)?;
    if firmware.is_empty() {
        return Err(Errno::Einval);
    }
    let ports_str = cols.next().ok_or(Errno::Einval)?;
    let ports = ports_str.parse::<u32>().map_err(|_| Errno::Einval)?;
    let state = cols.next().ok_or(Errno::Einval)?;
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(NvmeSubsysEntry {
        subnqn,
        model,
        serial,
        firmware,
        ports,
        state,
    })
}

/// Zero-allocation validated view over a Linux NVMe-oF subsystem table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeSubsysTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeSubsysTable<'a> {
    /// Validates the full NVMe-oF subsystem table text (skipping blank/CRLF lines and an
    /// optional leading `SubNQN  Model  Serial  Firmware  Ports  State` header line).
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

    /// Returns the number of subsystem entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no subsystem entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated subsystem entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeSubsysIter<'a> {
        NvmeSubsysIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first subsystem entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<NvmeSubsysEntry<'a>> {
        self.iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Looks up the first subsystem entry matching `serial`.
    #[must_use]
    pub fn find_by_serial(&self, serial: &str) -> Option<NvmeSubsysEntry<'a>> {
        self.iter().find(|entry| entry.serial == serial)
    }

    /// Looks up the first subsystem entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<NvmeSubsysEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeSubsysEntry`] rows in an
/// [`NvmeSubsysTable`].
#[derive(Debug, Clone)]
pub struct NvmeSubsysIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeSubsysIter<'a> {
    type Item = NvmeSubsysEntry<'a>;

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
