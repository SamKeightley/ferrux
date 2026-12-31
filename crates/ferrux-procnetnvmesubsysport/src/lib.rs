#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe-oF subsystem-to-port binding entry
/// (`subnqn port_id trtype adrfam traddr state`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeSubsysPortEntry<'a> {
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// NVMe-oF target port identifier (`0..=65535`).
    pub port_id: u16,
    /// Transport type (e.g. `tcp`, `rdma`, `fc`, `loop`).
    pub trtype: &'a str,
    /// Address family (e.g. `ipv4`, `ipv6`, `fc`, `loop`).
    pub adrfam: &'a str,
    /// Transport address (e.g. `10.0.0.10`, `fe80::1`).
    pub traddr: &'a str,
    /// Binding state (e.g. `enabled`, `disabled`, `pending`).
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
        && c1.eq_ignore_ascii_case("Port")
        && c2.eq_ignore_ascii_case("TrType")
        && c3.eq_ignore_ascii_case("AdrFam")
        && c4.eq_ignore_ascii_case("TrAddr")
        && c5.eq_ignore_ascii_case("State")
}

/// Parses a single NVMe-oF subsystem-to-port binding table row
/// (`subnqn port_id trtype adrfam traddr state`).
///
/// Rejects blank lines, empty fields, invalid integers, and column-count mismatches
/// with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeSubsysPortEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
    let subnqn = cols.next().ok_or(Errno::Einval)?;
    if subnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let port_id = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u16>()
        .map_err(|_| Errno::Einval)?;
    let trtype = cols.next().ok_or(Errno::Einval)?;
    if trtype.is_empty() {
        return Err(Errno::Einval);
    }
    let adrfam = cols.next().ok_or(Errno::Einval)?;
    if adrfam.is_empty() {
        return Err(Errno::Einval);
    }
    let traddr = cols.next().ok_or(Errno::Einval)?;
    if traddr.is_empty() {
        return Err(Errno::Einval);
    }
    let state = cols.next().ok_or(Errno::Einval)?;
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(NvmeSubsysPortEntry {
        subnqn,
        port_id,
        trtype,
        adrfam,
        traddr,
        state,
    })
}

/// Zero-allocation validated view over a Linux NVMe-oF subsystem-to-port binding table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeSubsysPortTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeSubsysPortTable<'a> {
    /// Validates the full NVMe-oF subsystem-to-port binding table text (skipping blank/CRLF
    /// lines and an optional leading `SubNQN  Port  TrType  AdrFam  TrAddr  State` header line).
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

    /// Returns the number of subsystem-to-port binding entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no subsystem-to-port binding entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated subsystem-to-port binding entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeSubsysPortIter<'a> {
        NvmeSubsysPortIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first binding entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<NvmeSubsysPortEntry<'a>> {
        self.iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Looks up the first binding entry matching `port_id`.
    #[must_use]
    pub fn find_by_port_id(&self, port_id: u16) -> Option<NvmeSubsysPortEntry<'a>> {
        self.iter().find(|entry| entry.port_id == port_id)
    }

    /// Looks up the first binding entry matching `trtype`.
    #[must_use]
    pub fn find_by_trtype(&self, trtype: &str) -> Option<NvmeSubsysPortEntry<'a>> {
        self.iter().find(|entry| entry.trtype == trtype)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeSubsysPortEntry`] rows in an
/// [`NvmeSubsysPortTable`].
#[derive(Debug, Clone)]
pub struct NvmeSubsysPortIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeSubsysPortIter<'a> {
    type Item = NvmeSubsysPortEntry<'a>;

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
