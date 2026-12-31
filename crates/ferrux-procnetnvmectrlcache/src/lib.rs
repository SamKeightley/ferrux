//! Deterministic, zero-allocation Linux NVMe-oF controller-level caching policy table parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of controller cache entries stored in a [`CtrlCacheTable`].
pub const MAX_ENTRIES: usize = 64;

/// Parsed controller-level caching policy entry with borrowed string fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlCacheEntry<'a> {
    /// Controller identifier.
    pub ctrl_id: u16,
    /// Caching mode (e.g. `writeback`, `writethrough`, `none`).
    pub mode: &'a str,
    /// Cache size in megabytes.
    pub size_mb: u64,
    /// Cache hit percentage (`0..=255`).
    pub hit_pct: u8,
    /// Policy state (e.g. `active`, `warming`, `disabled`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`CtrlCacheEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlCacheTable<'a> {
    entries: [Option<CtrlCacheEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for CtrlCacheTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> CtrlCacheTable<'a> {
    /// Creates an empty [`CtrlCacheTable`].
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
    pub fn get(&self, index: usize) -> Option<&CtrlCacheEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).and_then(Option::as_ref)
    }

    /// Iterates over all populated entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &CtrlCacheEntry<'a>> {
        self.entries.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Returns the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&CtrlCacheEntry<'a>> {
        self.iter().find(|entry| entry.ctrl_id == ctrl_id)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        let mut count: usize = 0;
        for entry in self.iter() {
            if entry.ctrl_id == ctrl_id {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Returns the first entry matching `mode`.
    #[must_use]
    pub fn find_by_mode(&self, mode: &str) -> Option<&CtrlCacheEntry<'a>> {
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
    pub fn find_by_state(&self, state: &str) -> Option<&CtrlCacheEntry<'a>> {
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

    fn push(&mut self, entry: CtrlCacheEntry<'a>) -> Result<(), Errno> {
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Eoverflow)?;
        *slot = Some(entry);
        self.len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }
}

fn is_header(tokens: [&str; 5]) -> bool {
    matches!(tokens, ["Ctrl", "Mode", "SizeMB", "HitPct", "State"])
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

fn parse_ascii_u16(token: &str) -> Result<u16, Errno> {
    if token.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc: u16 = 0;
    for byte in token.bytes() {
        if !byte.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let digit = u16::from(byte.checked_sub(b'0').ok_or(Errno::Einval)?);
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

/// Parses a Linux NVMe-oF controller-level caching policy table from `input`.
///
/// Accepts an optional first-line header:
/// `Ctrl  Mode  SizeMB  HitPct  State`
///
/// Duplicate or misplaced headers return `Err(Errno::Einval)`.
/// Numeric fields require strict ASCII digits without signs or separators.
/// Exceeding [`MAX_ENTRIES`] returns `Err(Errno::Eoverflow)`.
pub fn parse_ctrl_cache_table<'a>(input: &'a str) -> Result<CtrlCacheTable<'a>, Errno> {
    let mut table = CtrlCacheTable::new();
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

        let [ctrl_s, mode, size_s, hit_s, state] = tokens;
        let entry = CtrlCacheEntry {
            ctrl_id: parse_ascii_u16(ctrl_s)?,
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
Ctrl  Mode  SizeMB  HitPct  State\r\n\
\r\n\
0 writeback 4096 92 active\n\
1 writethrough 2048 75 warming\r\n";

        let table = parse_ctrl_cache_table(sample)?;
        assert_eq!(table.len(), 2);
        assert_eq!(table.count_by_state("active"), 1);
        assert_eq!(table.find_by_mode("writethrough").map(|e| e.ctrl_id), Some(1));
        assert_eq!(table.find_by_ctrl_id(0).map(|e| e.hit_pct), Some(92));
        Ok(())
    }

    #[test]
    fn rejects_bad_numeric_tokens() {
        let bad_sign = "+0 writeback 4096 90 active\n";
        assert_eq!(parse_ctrl_cache_table(bad_sign), Err(Errno::Einval));

        let bad_alpha = "0 writeback x4096 90 active\n";
        assert_eq!(parse_ctrl_cache_table(bad_alpha), Err(Errno::Einval));
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
Ctrl  Mode  SizeMB  HitPct  State
Ctrl  Mode  SizeMB  HitPct  State
";
        assert_eq!(parse_ctrl_cache_table(dup), Err(Errno::Einval));

        let misplaced = "\
0 writeback 4096 90 active
Ctrl  Mode  SizeMB  HitPct  State
";
        assert_eq!(parse_ctrl_cache_table(misplaced), Err(Errno::Einval));
    }
}
