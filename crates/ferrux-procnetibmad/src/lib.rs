#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux InfiniBand MAD/UMAD agent table entry
/// (`device port agent_id mgmt_class version qpn`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MadAgentEntry<'a> {
    /// InfiniBand device name (e.g. `mlx5_0`, `hfi1_0`).
    pub device: &'a str,
    /// Port number (`u8`).
    pub port: u8,
    /// UMAD agent identifier (`u32`).
    pub agent_id: u32,
    /// MAD management class (`u8`, parsed as hex with optional `0x`/`0X` prefix).
    pub mgmt_class: u8,
    /// MAD class version (`u8`).
    pub version: u8,
    /// Queue Pair Number (`u32`).
    pub qpn: u32,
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
    c0.eq_ignore_ascii_case("Device")
        && c1.eq_ignore_ascii_case("Port")
        && c2.eq_ignore_ascii_case("Agent")
        && c3.eq_ignore_ascii_case("Class")
        && c4.eq_ignore_ascii_case("Version")
        && c5.eq_ignore_ascii_case("QPN")
}

fn parse_u8_strict(raw: &str) -> Result<u8, Errno> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    raw.parse::<u8>().map_err(|_| Errno::Einval)
}

fn parse_u8_hex_strict(raw: &str) -> Result<u8, Errno> {
    let digits = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Errno::Einval);
    }
    u8::from_str_radix(digits, 16).map_err(|_| Errno::Einval)
}

fn parse_u32_strict(raw: &str) -> Result<u32, Errno> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    raw.parse::<u32>().map_err(|_| Errno::Einval)
}

/// Parses a single InfiniBand MAD/UMAD agent table line
/// (`device port agent_id mgmt_class version qpn`).
///
/// `mgmt_class` is parsed as hexadecimal with an optional `0x`/`0X` prefix.
/// Rejects blank lines, empty device names, column-count mismatches, and invalid
/// hex/integer values with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<MadAgentEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
    let device = cols.next().ok_or(Errno::Einval)?;
    if device.is_empty() {
        return Err(Errno::Einval);
    }
    let port_raw = cols.next().ok_or(Errno::Einval)?;
    let agent_id_raw = cols.next().ok_or(Errno::Einval)?;
    let class_raw = cols.next().ok_or(Errno::Einval)?;
    let version_raw = cols.next().ok_or(Errno::Einval)?;
    let qpn_raw = cols.next().ok_or(Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    let port = parse_u8_strict(port_raw)?;
    let agent_id = parse_u32_strict(agent_id_raw)?;
    let mgmt_class = parse_u8_hex_strict(class_raw)?;
    let version = parse_u8_strict(version_raw)?;
    let qpn = parse_u32_strict(qpn_raw)?;

    Ok(MadAgentEntry {
        device,
        port,
        agent_id,
        mgmt_class,
        version,
        qpn,
    })
}

/// Zero-allocation validated view over a Linux InfiniBand MAD/UMAD agent table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MadAgentTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> MadAgentTable<'a> {
    /// Validates the full MAD/UMAD agent table text (skipping blank/CRLF lines and an optional
    /// leading `Device  Port  Agent  Class  Version  QPN` header line).
    ///
    /// Returns `Errno::Einval` on any malformed row, column-count mismatch, empty device,
    /// duplicate/misplaced header line, or invalid hex/integer value.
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

    /// Returns the number of agent entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no agent entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated agent entries in original order.
    #[must_use]
    pub fn iter(&self) -> MadAgentIter<'a> {
        MadAgentIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first agent entry matching `device`.
    #[must_use]
    pub fn find_by_device(&self, device: &str) -> Option<MadAgentEntry<'a>> {
        self.iter().find(|entry| entry.device == device)
    }

    /// Looks up the first agent entry matching `(device, port)`.
    #[must_use]
    pub fn find_by_device_port(&self, device: &str, port: u8) -> Option<MadAgentEntry<'a>> {
        self.iter()
            .find(|entry| entry.device == device && entry.port == port)
    }

    /// Looks up the first agent entry matching `agent_id`.
    #[must_use]
    pub fn find_by_agent_id(&self, agent_id: u32) -> Option<MadAgentEntry<'a>> {
        self.iter().find(|entry| entry.agent_id == agent_id)
    }
}

/// Deterministic zero-allocation iterator over [`MadAgentEntry`] rows in a [`MadAgentTable`].
#[derive(Debug, Clone)]
pub struct MadAgentIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for MadAgentIter<'a> {
    type Item = MadAgentEntry<'a>;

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
