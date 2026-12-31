#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe-oF discovery service port listener entry
/// (`port_id trtype adrfam traddr trsvcid genctr`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeDiscPortEntry<'a> {
    /// Discovery listener port identifier (`port_id`).
    pub port_id: u16,
    /// Transport type (e.g. `tcp`, `rdma`, `fc`, `loop`).
    pub trtype: &'a str,
    /// Address family (e.g. `ipv4`, `ipv6`, `ib`, `fc`, `loop`).
    pub adrfam: &'a str,
    /// Transport address (e.g. IP address, WWPN, or `none`).
    pub traddr: &'a str,
    /// Transport service identifier / port (`trsvcid`).
    pub trsvcid: u16,
    /// Discovery log generation counter (`genctr`).
    pub genctr: u64,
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
    c0.eq_ignore_ascii_case("Port")
        && c1.eq_ignore_ascii_case("TrType")
        && c2.eq_ignore_ascii_case("AdrFam")
        && c3.eq_ignore_ascii_case("TrAddr")
        && c4.eq_ignore_ascii_case("TrSvcId")
        && c5.eq_ignore_ascii_case("GenCtr")
}

/// Parses a single NVMe-oF discovery service port listener table row
/// (`port_id trtype adrfam traddr trsvcid genctr`).
///
/// Rejects blank lines, empty fields, invalid integers, and column-count mismatches
/// with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeDiscPortEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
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
    let trsvcid = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u16>()
        .map_err(|_| Errno::Einval)?;
    let genctr = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u64>()
        .map_err(|_| Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(NvmeDiscPortEntry {
        port_id,
        trtype,
        adrfam,
        traddr,
        trsvcid,
        genctr,
    })
}

/// Zero-allocation validated view over a Linux NVMe-oF discovery service port listener table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeDiscPortTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeDiscPortTable<'a> {
    /// Validates the full NVMe-oF discovery service port listener table text (skipping
    /// blank/CRLF lines and an optional leading `Port  TrType  AdrFam  TrAddr  TrSvcId  GenCtr`
    /// header line).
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

    /// Returns the number of discovery service port listener entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no discovery service port listener entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated discovery service port listener entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeDiscPortIter<'a> {
        NvmeDiscPortIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first entry matching `port_id`.
    #[must_use]
    pub fn find_by_port_id(&self, port_id: u16) -> Option<NvmeDiscPortEntry<'a>> {
        self.iter().find(|entry| entry.port_id == port_id)
    }

    /// Looks up the first entry matching `trtype` (ASCII case-insensitive).
    #[must_use]
    pub fn find_by_trtype(&self, trtype: &str) -> Option<NvmeDiscPortEntry<'a>> {
        self.iter()
            .find(|entry| entry.trtype.eq_ignore_ascii_case(trtype))
    }

    /// Looks up the first entry matching `traddr`.
    #[must_use]
    pub fn find_by_traddr(&self, traddr: &str) -> Option<NvmeDiscPortEntry<'a>> {
        self.iter().find(|entry| entry.traddr == traddr)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeDiscPortEntry`] rows in an
/// [`NvmeDiscPortTable`].
#[derive(Debug, Clone)]
pub struct NvmeDiscPortIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeDiscPortIter<'a> {
    type Item = NvmeDiscPortEntry<'a>;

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
