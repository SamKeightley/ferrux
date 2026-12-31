//! Deterministic, zero-allocation Linux NVMe-oF subsystem-level caching policy table parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of subsystem cache entries stored in a [`SubsysCacheTable`].
pub const MAX_ENTRIES: usize = 64;

/// Parsed subsystem-level caching policy entry with borrowed string fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysCacheEntry<'a> {
    /// NVMe-oF subsystem NQN.
    pub subnqn: &'a str,
    /// Caching mode (e.g. `writeback`, `writethrough`, `none`).
    pub mode: &'a str,
    /// Cache size in megabytes.
    pub size_mb: u64,
    /// Cache hit percentage (`0..=255`).
    pub hit_pct: u8,
    /// Policy state (e.g. `active`, `warming`, `disabled`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`SubsysCacheEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysCacheTable<'a> {
    entries: [Option<SubsysCacheEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for SubsysCacheTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SubsysCacheTable<'a> {
    /// Creates an empty [`SubsysCacheTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Returns the number of entries in the table.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the table contains no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the entry at `index`, if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&SubsysCacheEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).and_then(Option::as_ref)
    }

    /// Iterates over all populated entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &SubsysCacheEntry<'a>> {
        self.entries.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Returns the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&SubsysCacheEntry<'a>> {
        self.iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.iter() {
            if entry.subnqn == subnqn {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Returns the first entry matching `mode`.
    #[must_use]
    pub fn find_by_mode(&self, mode: &str) -> Option<&SubsysCacheEntry<'a>> {
        self.iter().find(|entry| entry.mode == mode)
    }

    /// Counts entries matching `mode`.
    #[must_use]
    pub fn count_by_mode(&self, mode: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.iter() {
            if entry.mode == mode {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Returns the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&SubsysCacheEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.iter() {
            if entry.state == state {
                count = count.saturating_add(1);
            }
        }
        count
    }

    fn push(&mut self, entry: SubsysCacheEntry<'a>) -> Result<(), Errno> {
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Eoverflow)?;
        *slot = Some(entry);
        self.len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }
}

fn is_header(tokens: [&str; 5]) -> bool {
    matches!(tokens, ["SubNQN", "Mode", "SizeMB", "HitPct", "State"])
}

fn parse_ascii_u8(token: &str) -> Result<u8, Errno> {
    if token.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc: u8 = 0;
    for byte in token.bytes() {
        if !byte.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let digit = byte.checked_sub(b'0').ok_or(Errno::Einval)?;
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(Errno::Einval)?;
    }
    Ok(acc)
}

fn parse_ascii_u64(token: &str) -> Result<u64, Errno> {
    if token.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc: u64 = 0;
    for byte in token.bytes() {
        if !byte.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let digit = u64::from(byte.checked_sub(b'0').ok_or(Errno::Einval)?);
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(Errno::Einval)?;
    }
    Ok(acc)
}

fn split_five_tokens(line: &str) -> Result<[&str; 5], Errno> {
    let mut it = line.split_ascii_whitespace();
    let t0 = it.next().ok_or(Errno::Einval)?;
    let t1 = it.next().ok_or(Errno::Einval)?;
    let t2 = it.next().ok_or(Errno::Einval)?;
    let t3 = it.next().ok_or(Errno::Einval)?;
    let t4 = it.next().ok_or(Errno::Einval)?;
    if it.next().is_some() {
        return Err(Errno::Einval);
    }
    Ok([t0, t1, t2, t3, t4])
}

/// Parses a Linux NVMe-oF subsystem-level caching policy table from `input`.
///
/// Accepts an optional first-line header:
/// `SubNQN  Mode  SizeMB  HitPct  State`
///
/// Duplicate or misplaced headers return `Err(Errno::Einval)`.
/// Numeric fields require strict ASCII digits without signs or separators.
/// Exceeding [`MAX_ENTRIES`] returns `Err(Errno::Eoverflow)`.
pub fn parse_subsys_cache_table<'a>(input: &'a str) -> Result<SubsysCacheTable<'a>, Errno> {
    let mut table = SubsysCacheTable::new();
    let mut saw_header = false;

    for raw_line in input.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        let tokens = split_five_tokens(line)?;
        if is_header(tokens) {
            if saw_header || !table.is_empty() {
                return Err(Errno::Einval);
            }
            saw_header = true;
            continue;
        }

        let [subnqn, mode, size_s, hit_s, state] = tokens;
        let entry = SubsysCacheEntry {
            subnqn,
            mode,
            size_mb: parse_ascii_u64(size_s)?,
            hit_pct: parse_ascii_u8(hit_s)?,
            state,
        };
        table.push(entry)?;
    }

    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_and_rows() -> Result<(), Errno> {
        let sample = "\
SubNQN  Mode  SizeMB  HitPct  State\r\n\
\r\n\
nqn.2026-01.io.ferrux:subsys-a writeback 4096 92 active\n\
nqn.2026-01.io.ferrux:subsys-b writethrough 2048 75 warming\r\n";

        let table = parse_subsys_cache_table(sample)?;
        assert_eq!(table.len(), 2);
        assert_eq!(table.count_by_state("active"), 1);
        assert_eq!(
            table.find_by_mode("writethrough").map(|e| e.subnqn),
            Some("nqn.2026-01.io.ferrux:subsys-b")
        );
        assert_eq!(
            table
                .find_by_subnqn("nqn.2026-01.io.ferrux:subsys-a")
                .map(|e| e.hit_pct),
            Some(92)
        );
        Ok(())
    }

    #[test]
    fn rejects_bad_numeric_tokens() {
        let bad_sign = "nqn.2026-01.io.ferrux:subsys-a writeback +4096 90 active\n";
        assert_eq!(parse_subsys_cache_table(bad_sign), Err(Errno::Einval));

        let bad_alpha = "nqn.2026-01.io.ferrux:subsys-a writeback 4096 x90 active\n";
        assert_eq!(parse_subsys_cache_table(bad_alpha), Err(Errno::Einval));
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
SubNQN  Mode  SizeMB  HitPct  State
SubNQN  Mode  SizeMB  HitPct  State
";
        assert_eq!(parse_subsys_cache_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2026-01.io.ferrux:subsys-a writeback 4096 90 active
SubNQN  Mode  SizeMB  HitPct  State
";
        assert_eq!(parse_subsys_cache_table(misplaced), Err(Errno::Einval));
    }
}
