//! Deterministic, zero-allocation Linux NVMe-oF subsystem-level compression policy table parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of subsystem compression entries stored in a [`SubsysCompressTable`].
pub const MAX_ENTRIES: usize = 64;

/// Parsed subsystem-level compression policy entry with borrowed string fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysCompressEntry<'a> {
    /// NVMe-oF subsystem NQN.
    pub subnqn: &'a str,
    /// Compression algorithm name (e.g. `lz4`, `zstd`, `none`).
    pub algo: &'a str,
    /// Compression level.
    pub level: u32,
    /// Compression ratio scaled by 100 (e.g. `250` means `2.50x`).
    pub ratio_x100: u32,
    /// Space saved in megabytes.
    pub saved_mb: u64,
    /// Policy state (e.g. `active`, `paused`, `disabled`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`SubsysCompressEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysCompressTable<'a> {
    entries: [Option<SubsysCompressEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for SubsysCompressTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SubsysCompressTable<'a> {
    /// Creates an empty [`SubsysCompressTable`].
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
    pub fn get(&self, index: usize) -> Option<&SubsysCompressEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).and_then(Option::as_ref)
    }

    /// Iterates over all populated entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &SubsysCompressEntry<'a>> {
        self.entries.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Returns the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&SubsysCompressEntry<'a>> {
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

    /// Returns the first entry matching `algo`.
    #[must_use]
    pub fn find_by_algo(&self, algo: &str) -> Option<&SubsysCompressEntry<'a>> {
        self.iter().find(|entry| entry.algo == algo)
    }

    /// Counts entries matching `algo`.
    #[must_use]
    pub fn count_by_algo(&self, algo: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.iter() {
            if entry.algo == algo {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Returns the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&SubsysCompressEntry<'a>> {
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

    fn push(&mut self, entry: SubsysCompressEntry<'a>) -> Result<(), Errno> {
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Eoverflow)?;
        *slot = Some(entry);
        self.len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }
}

fn is_header(tokens: [&str; 6]) -> bool {
    matches!(
        tokens,
        ["SubNQN", "Algo", "Level", "RatioX100", "SavedMB", "State"]
    )
}

fn parse_ascii_u32(token: &str) -> Result<u32, Errno> {
    if token.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc: u32 = 0;
    for byte in token.bytes() {
        if !byte.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let digit = u32::from(byte.checked_sub(b'0').ok_or(Errno::Einval)?);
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

fn split_six_tokens(line: &str) -> Result<[&str; 6], Errno> {
    let mut it = line.split_ascii_whitespace();
    let t0 = it.next().ok_or(Errno::Einval)?;
    let t1 = it.next().ok_or(Errno::Einval)?;
    let t2 = it.next().ok_or(Errno::Einval)?;
    let t3 = it.next().ok_or(Errno::Einval)?;
    let t4 = it.next().ok_or(Errno::Einval)?;
    let t5 = it.next().ok_or(Errno::Einval)?;
    if it.next().is_some() {
        return Err(Errno::Einval);
    }
    Ok([t0, t1, t2, t3, t4, t5])
}

/// Parses a Linux NVMe-oF subsystem-level compression policy table from `input`.
///
/// Accepts an optional first-line header:
/// `SubNQN  Algo  Level  RatioX100  SavedMB  State`
///
/// Duplicate or misplaced headers return `Err(Errno::Einval)`.
/// Numeric fields require strict ASCII digits without signs or separators.
/// Exceeding [`MAX_ENTRIES`] returns `Err(Errno::Eoverflow)`.
pub fn parse_subsys_compress_table<'a>(input: &'a str) -> Result<SubsysCompressTable<'a>, Errno> {
    let mut table = SubsysCompressTable::new();
    let mut saw_header = false;

    for raw_line in input.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        let tokens = split_six_tokens(line)?;
        if is_header(tokens) {
            if saw_header || !table.is_empty() {
                return Err(Errno::Einval);
            }
            saw_header = true;
            continue;
        }

        let [subnqn, algo, level_s, ratio_s, saved_s, state] = tokens;
        let entry = SubsysCompressEntry {
            subnqn,
            algo,
            level: parse_ascii_u32(level_s)?,
            ratio_x100: parse_ascii_u32(ratio_s)?,
            saved_mb: parse_ascii_u64(saved_s)?,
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
SubNQN  Algo  Level  RatioX100  SavedMB  State\r\n\
\r\n\
nqn.2014-08.org.nvmexpress:subsys:s1 lz4 1 215 1024 active\n\
nqn.2014-08.org.nvmexpress:subsys:s2 zstd 3 340 4096 paused\r\n";

        let table = parse_subsys_compress_table(sample)?;
        assert_eq!(table.len(), 2);
        assert_eq!(table.count_by_state("active"), 1);
        assert_eq!(
            table
                .find_by_subnqn("nqn.2014-08.org.nvmexpress:subsys:s2")
                .map(|e| e.algo),
            Some("zstd")
        );
        assert_eq!(table.find_by_algo("lz4").map(|e| e.saved_mb), Some(1024));
        Ok(())
    }

    #[test]
    fn rejects_bad_numeric_tokens() {
        let bad_sign = "nqn.s1 lz4 +1 200 10 active\n";
        assert_eq!(parse_subsys_compress_table(bad_sign), Err(Errno::Einval));

        let bad_alpha = "nqn.s1 lz4 x1 200 10 active\n";
        assert_eq!(parse_subsys_compress_table(bad_alpha), Err(Errno::Einval));
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
SubNQN  Algo  Level  RatioX100  SavedMB  State
SubNQN  Algo  Level  RatioX100  SavedMB  State
";
        assert_eq!(parse_subsys_compress_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.s1 lz4 1 200 10 active
SubNQN  Algo  Level  RatioX100  SavedMB  State
";
        assert_eq!(parse_subsys_compress_table(misplaced), Err(Errno::Einval));
    }
}
