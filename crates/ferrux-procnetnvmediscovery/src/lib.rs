#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe-oF Discovery Log entry
/// (`trtype adrfam traddr trsvcid subnqn subtype`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeDiscoveryEntry<'a> {
    /// Transport type (e.g. `tcp`, `rdma`, `fc`, `loop`).
    pub trtype: &'a str,
    /// Address family (e.g. `ipv4`, `ipv6`, `fc`, `loop`).
    pub adrfam: &'a str,
    /// Transport address (e.g. `10.0.0.10`, `0x2100000000000001`).
    pub traddr: &'a str,
    /// Transport service ID / port (e.g. `4420`, `8009`, `none`).
    pub trsvcid: &'a str,
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Subsystem type (e.g. `nvm`, `discovery`, `current`).
    pub subtype: &'a str,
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
    c0.eq_ignore_ascii_case("TrType")
        && c1.eq_ignore_ascii_case("AdrFam")
        && c2.eq_ignore_ascii_case("TrAddr")
        && c3.eq_ignore_ascii_case("TrSvcID")
        && c4.eq_ignore_ascii_case("SubNQN")
        && c5.eq_ignore_ascii_case("SubType")
}

/// Parses a single NVMe-oF Discovery Log entry line
/// (`trtype adrfam traddr trsvcid subnqn subtype`).
///
/// Rejects blank lines, empty fields, and column-count mismatches with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeDiscoveryEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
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
    let trsvcid = cols.next().ok_or(Errno::Einval)?;
    if trsvcid.is_empty() {
        return Err(Errno::Einval);
    }
    let subnqn = cols.next().ok_or(Errno::Einval)?;
    if subnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let subtype = cols.next().ok_or(Errno::Einval)?;
    if subtype.is_empty() {
        return Err(Errno::Einval);
    }
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(NvmeDiscoveryEntry {
        trtype,
        adrfam,
        traddr,
        trsvcid,
        subnqn,
        subtype,
    })
}

/// Zero-allocation validated view over a Linux NVMe-oF Discovery Log table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeDiscoveryTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeDiscoveryTable<'a> {
    /// Validates the full NVMe-oF Discovery Log text (skipping blank/CRLF lines and an
    /// optional leading `TrType  AdrFam  TrAddr  TrSvcID  SubNQN  SubType` header line).
    ///
    /// Returns `Errno::Einval` on any malformed row, column-count mismatch, empty field,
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

    /// Returns the number of discovery log entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no discovery log entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated discovery log entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeDiscoveryIter<'a> {
        NvmeDiscoveryIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first discovery entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<NvmeDiscoveryEntry<'a>> {
        self.iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Looks up the first discovery entry matching `traddr`.
    #[must_use]
    pub fn find_by_traddr(&self, traddr: &str) -> Option<NvmeDiscoveryEntry<'a>> {
        self.iter().find(|entry| entry.traddr == traddr)
    }

    /// Looks up the first discovery entry matching `trtype`.
    #[must_use]
    pub fn find_by_trtype(&self, trtype: &str) -> Option<NvmeDiscoveryEntry<'a>> {
        self.iter().find(|entry| entry.trtype == trtype)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeDiscoveryEntry`] rows in an
/// [`NvmeDiscoveryTable`].
#[derive(Debug, Clone)]
pub struct NvmeDiscoveryIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeDiscoveryIter<'a> {
    type Item = NvmeDiscoveryEntry<'a>;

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
