#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed Linux NVMe-oF host-to-subsystem allowed-list entry
/// (`hostnqn subnqn allowed_any dhchap_key ctrl_loss_tmo reconnect_delay`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NvmeHostSubsysEntry<'a> {
    /// Host NVMe Qualified Name (`hostnqn`).
    pub hostnqn: &'a str,
    /// Subsystem NVMe Qualified Name (`subnqn`).
    pub subnqn: &'a str,
    /// Whether any host is allowed to connect (`1`/`0`, `true`/`false`, `yes`/`no`).
    pub allowed_any: bool,
    /// DH-HMAC-CHAP key identifier/reference (or `none`).
    pub dhchap_key: &'a str,
    /// Controller loss timeout in seconds (`-1` for unlimited).
    pub ctrl_loss_tmo: i32,
    /// Reconnect delay in seconds.
    pub reconnect_delay: u32,
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn parse_bool_token(s: &str) -> Result<bool, Errno> {
    if s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes") {
        Ok(true)
    } else if s == "0" || s.eq_ignore_ascii_case("false") || s.eq_ignore_ascii_case("no") {
        Ok(false)
    } else {
        Err(Errno::Einval)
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
    c0.eq_ignore_ascii_case("HostNQN")
        && c1.eq_ignore_ascii_case("SubNQN")
        && c2.eq_ignore_ascii_case("AllowAny")
        && c3.eq_ignore_ascii_case("DHCHAPKey")
        && c4.eq_ignore_ascii_case("CtrlLossTmo")
        && c5.eq_ignore_ascii_case("ReconnectDelay")
}

/// Parses a single NVMe-oF host-to-subsystem allowed-list table row
/// (`hostnqn subnqn allowed_any dhchap_key ctrl_loss_tmo reconnect_delay`).
///
/// Rejects blank lines, empty fields, invalid booleans/integers, and column-count mismatches
/// with `Errno::Einval`.
pub fn parse_line(line: &str) -> Result<NvmeHostSubsysEntry<'_>, Errno> {
    let cleaned = strip_cr(line).trim();
    if cleaned.is_empty() {
        return Err(Errno::Einval);
    }

    let mut cols = cleaned.split_ascii_whitespace();
    let hostnqn = cols.next().ok_or(Errno::Einval)?;
    if hostnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let subnqn = cols.next().ok_or(Errno::Einval)?;
    if subnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let allowed_any = parse_bool_token(cols.next().ok_or(Errno::Einval)?)?;
    let dhchap_key = cols.next().ok_or(Errno::Einval)?;
    if dhchap_key.is_empty() {
        return Err(Errno::Einval);
    }
    let ctrl_loss_tmo = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<i32>()
        .map_err(|_| Errno::Einval)?;
    let reconnect_delay = cols
        .next()
        .ok_or(Errno::Einval)?
        .parse::<u32>()
        .map_err(|_| Errno::Einval)?;
    if cols.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(NvmeHostSubsysEntry {
        hostnqn,
        subnqn,
        allowed_any,
        dhchap_key,
        ctrl_loss_tmo,
        reconnect_delay,
    })
}

/// Zero-allocation validated view over a Linux NVMe-oF host-to-subsystem allowed-list table.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NvmeHostSubsysTable<'a> {
    input: &'a str,
    count: usize,
}

impl<'a> NvmeHostSubsysTable<'a> {
    /// Validates the full NVMe-oF host-to-subsystem allowed-list text (skipping blank/CRLF lines
    /// and an optional leading `HostNQN  SubNQN  AllowAny  DHCHAPKey  CtrlLossTmo  ReconnectDelay`
    /// header line).
    ///
    /// Returns `Errno::Einval` on any malformed row, column-count mismatch, empty field,
    /// invalid boolean/integer, or duplicate/misplaced header line.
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

    /// Returns the number of host-to-subsystem allowed-list entries in the table.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` if the table contains no host-to-subsystem allowed-list entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates over all validated host-to-subsystem entries in original order.
    #[must_use]
    pub fn iter(&self) -> NvmeHostSubsysIter<'a> {
        NvmeHostSubsysIter {
            lines: self.input.split('\n'),
            saw_any_non_blank: false,
        }
    }

    /// Looks up the first entry matching `hostnqn`.
    #[must_use]
    pub fn find_by_hostnqn(&self, hostnqn: &str) -> Option<NvmeHostSubsysEntry<'a>> {
        self.iter().find(|entry| entry.hostnqn == hostnqn)
    }

    /// Looks up the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<NvmeHostSubsysEntry<'a>> {
        self.iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Looks up the first entry matching `allowed_any`.
    #[must_use]
    pub fn find_by_allowed_any(&self, allowed_any: bool) -> Option<NvmeHostSubsysEntry<'a>> {
        self.iter().find(|entry| entry.allowed_any == allowed_any)
    }
}

/// Deterministic zero-allocation iterator over [`NvmeHostSubsysEntry`] rows in an
/// [`NvmeHostSubsysTable`].
#[derive(Debug, Clone)]
pub struct NvmeHostSubsysIter<'a> {
    lines: core::str::Split<'a, char>,
    saw_any_non_blank: bool,
}

impl<'a> Iterator for NvmeHostSubsysIter<'a> {
    type Item = NvmeHostSubsysEntry<'a>;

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
