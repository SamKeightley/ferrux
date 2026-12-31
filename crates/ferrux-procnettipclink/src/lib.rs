#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux TIPC link status entry (`link state mtu priority tolerance window`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct LinkEntry<'a> {
    /// Link identifier (e.g. `1001001:eth0-1001002:eth0`).
    pub link: &'a str,
    /// Link state (e.g. `up`, `down`, `resetting`).
    pub state: &'a str,
    /// Link MTU in bytes.
    pub mtu: u32,
    /// Link priority.
    pub priority: u32,
    /// Link tolerance in milliseconds.
    pub tolerance: u32,
    /// Link congestion window in packets.
    pub window: u32,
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
    c0.eq_ignore_ascii_case("Link")
        && c1.eq_ignore_ascii_case("State")
        && c2.eq_ignore_ascii_case("MTU")
        && c3.eq_ignore_ascii_case("Priority")
        && c4.eq_ignore_ascii_case("Tolerance")
        && c5.eq_ignore_ascii_case("Window")
}

fn parse_u32_strict(raw: &str) -> Result<u32, Errno> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    raw.parse::<u32>().map_err(|_| Errno::Einval)
}

/// Parses a single TIPC link status entry line (`link state mtu priority tolerance window`).
///
/// Rejects blank lines, empty link/state names, column-count mismatches, and invalid `u32`
/// integers with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<LinkEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
    let link = cols.next().ok_or(Errno::Einval)?;
    if link.is_empty() {
        return Err(Errno::Einval);
    }
    let state = cols.next().ok_or(Errno::Einval)?;
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    let mtu_raw = cols.next().ok_or(Errno::Einval)?;
    let priority_raw = cols.next().ok_or(Errno::Einval)?;
    let tolerance_raw = cols.next().ok_or(Errno::Einval)?;
    let window_raw = cols.next().ok_or(Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    let mtu = parse_u32_strict(mtu_raw)?;
    let priority = parse_u32_strict(priority_raw)?;
    let tolerance = parse_u32_strict(tolerance_raw)?;
    let window = parse_u32_strict(window_raw)?;

    Ok(LinkEntry {
        link,
        state,
        mtu,
        priority,
        tolerance,
        window,
    })
}

/// Zero-allocation validated view over a Linux TIPC link status table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct LinkTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> LinkTable<'a> {
    /// Validates the full link table text (skipping blank/CRLF lines and an optional
    /// leading `Link  State  MTU  Priority  Tolerance  Window` header line).
    ///
    /// Returns `Errno::Einval` on any malformed row, column-count mismatch, empty link/state,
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

    /// Returns the number of link entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no link entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated link entries in original order.
    #[must_use]
    pub fn iter(&self) -> LinkIter<'a> {
        LinkIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first link entry matching `link`.
    #[must_use]
    pub fn find_by_link(&self, link: &str) -> Option<LinkEntry<'a>> {
        self.iter().find(|entry| entry.link == link)
    }

    /// Looks up the first link entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<LinkEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Iterates over all link entries matching `state`.
    pub fn iter_by_state<'s>(&self, state: &'s str) -> impl Iterator<Item = LinkEntry<'a>> + 's
    where
        'a: 's,
    {
        self.iter().filter(move |entry| entry.state == state)
    }
}

/// Deterministic zero-allocation iterator over [`LinkEntry`] rows in a [`LinkTable`].
#[derive(Debug, Clone)]
pub struct LinkIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for LinkIter<'a> {
    type Item = LinkEntry<'a>;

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
