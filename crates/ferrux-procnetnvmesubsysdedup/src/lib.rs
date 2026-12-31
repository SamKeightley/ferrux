//! Zero-allocation parser for Linux NVMe-oF subsystem-level deduplication policy tables.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of subsystem deduplication policy entries stored in a [`SubsysDedupTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_TOKENS: [&str; 6] = [
    "SubNQN",
    "HashAlgo",
    "BlockKB",
    "RatioX100",
    "SavedMB",
    "State",
];

/// A single NVMe-oF subsystem-level deduplication policy row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysDedupEntry<'a> {
    /// Subsystem NVMe Qualified Name borrowed from input.
    pub subnqn: &'a str,
    /// Digest algorithm token borrowed from input.
    pub hash_algo: &'a str,
    /// Deduplication block size in kilobytes.
    pub block_kb: u32,
    /// Deduplication ratio scaled by 100.
    pub ratio_x100: u32,
    /// Saved capacity in megabytes.
    pub saved_mb: u64,
    /// Current deduplication policy state token borrowed from input.
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`SubsysDedupEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysDedupTable<'a> {
    entries: [Option<SubsysDedupEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for SubsysDedupTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SubsysDedupTable<'a> {
    /// Creates an empty [`SubsysDedupTable`].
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
    pub fn get(&self, index: usize) -> Option<SubsysDedupEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates over all parsed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = SubsysDedupEntry<'a>> + '_ {
        self.entries.iter().take(self.len).filter_map(|e| *e)
    }

    /// Finds the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<SubsysDedupEntry<'a>> {
        self.iter().find(|entry| entry.subnqn == subnqn)
    }

    /// Finds the first entry matching `hash_algo`.
    #[must_use]
    pub fn find_by_hash_algo(&self, hash_algo: &str) -> Option<SubsysDedupEntry<'a>> {
        self.iter().find(|entry| entry.hash_algo == hash_algo)
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<SubsysDedupEntry<'a>> {
        self.iter().find(|entry| entry.state == state)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        self.iter().filter(|entry| entry.subnqn == subnqn).count()
    }

    /// Counts entries matching `hash_algo`.
    #[must_use]
    pub fn count_by_hash_algo(&self, hash_algo: &str) -> usize {
        self.iter()
            .filter(|entry| entry.hash_algo == hash_algo)
            .count()
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.iter().filter(|entry| entry.state == state).count()
    }

    fn push(&mut self, entry: SubsysDedupEntry<'a>) -> Result<(), Errno> {
        if self.len >= MAX_ENTRIES {
            return Err(Errno::Eoverflow);
        }
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Eoverflow)?;
        *slot = Some(entry);
        self.len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }
}

fn parse_u32_strict(token: &str) -> Result<u32, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u32>().map_err(|_| Errno::Einval)
}

fn parse_u64_strict(token: &str) -> Result<u64, Errno> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    token.parse::<u64>().map_err(|_| Errno::Einval)
}

fn is_header(tokens: [&str; 6]) -> bool {
    tokens == HEADER_TOKENS
}

fn split_six(line: &str) -> Result<[&str; 6], Errno> {
    let mut iter = line.split_whitespace();
    let t0 = iter.next().ok_or(Errno::Einval)?;
    let t1 = iter.next().ok_or(Errno::Einval)?;
    let t2 = iter.next().ok_or(Errno::Einval)?;
    let t3 = iter.next().ok_or(Errno::Einval)?;
    let t4 = iter.next().ok_or(Errno::Einval)?;
    let t5 = iter.next().ok_or(Errno::Einval)?;
    if iter.next().is_some() {
        return Err(Errno::Einval);
    }
    Ok([t0, t1, t2, t3, t4, t5])
}

/// Parses a Linux NVMe-oF subsystem-level deduplication policy table.
///
/// Accepts an optional first-line header of:
/// `SubNQN  HashAlgo  BlockKB  RatioX100  SavedMB  State`
///
/// Duplicate or misplaced headers return [`Errno::Einval`].
/// Tables exceeding [`MAX_ENTRIES`] rows return [`Errno::Eoverflow`].
/// Blank lines and CRLF line endings are tolerated.
pub fn parse_subsys_dedup_table<'a>(input: &'a str) -> Result<SubsysDedupTable<'a>, Errno> {
    let mut table = SubsysDedupTable::new();
    let mut saw_header = false;
    let mut saw_data = false;

    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }

        let tokens = split_six(line)?;
        if is_header(tokens) {
            if saw_header || saw_data {
                return Err(Errno::Einval);
            }
            saw_header = true;
            continue;
        }

        let [subnqn, hash_algo, block_tok, ratio_tok, saved_tok, state] = tokens;
        let entry = SubsysDedupEntry {
            subnqn,
            hash_algo,
            block_kb: parse_u32_strict(block_tok)?,
            ratio_x100: parse_u32_strict(ratio_tok)?,
            saved_mb: parse_u64_strict(saved_tok)?,
            state,
        };
        table.push(entry)?;
        saw_data = true;
    }

    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_and_rows() {
        let sample = "\
SubNQN                                   HashAlgo  BlockKB  RatioX100  SavedMB  State
nqn.2024-01.org.example:nvme:subsys-a    sha256    4        245        8192     active
nqn.2024-01.org.example:nvme:subsys-a    blake3    8        180        4096     active
nqn.2024-01.org.example:nvme:subsys-b    xxh3      16       120        1024     paused
";
        let table = match parse_subsys_dedup_table(sample) {
            Ok(t) => t,
            Err(err) => {
                assert_eq!(err, Errno::Einval, "unexpected parse failure");
                return;
            }
        };
        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());
        assert_eq!(
            table.find_by_subnqn("nqn.2024-01.org.example:nvme:subsys-a"),
            Some(SubsysDedupEntry {
                subnqn: "nqn.2024-01.org.example:nvme:subsys-a",
                hash_algo: "sha256",
                block_kb: 4,
                ratio_x100: 245,
                saved_mb: 8192,
                state: "active",
            })
        );
        assert_eq!(
            table.find_by_hash_algo("blake3").map(|e| e.saved_mb),
            Some(4096)
        );
        assert_eq!(
            table.find_by_state("paused").map(|e| e.saved_mb),
            Some(1024)
        );
        assert_eq!(
            table.count_by_subnqn("nqn.2024-01.org.example:nvme:subsys-a"),
            2
        );
        assert_eq!(table.count_by_hash_algo("sha256"), 1);
        assert_eq!(table.count_by_state("active"), 2);
    }

    #[test]
    fn rejects_duplicate_and_misplaced_headers() {
        let dup = "\
SubNQN  HashAlgo  BlockKB  RatioX100  SavedMB  State
SubNQN  HashAlgo  BlockKB  RatioX100  SavedMB  State
nqn.subsys-a  sha256  4  245  8192  active
";
        assert_eq!(parse_subsys_dedup_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.subsys-a  sha256  4  245  8192  active
SubNQN  HashAlgo  BlockKB  RatioX100  SavedMB  State
";
        assert_eq!(parse_subsys_dedup_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_malformed_rows() {
        assert_eq!(
            parse_subsys_dedup_table("nqn.a sha256 4 245 8192"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_dedup_table("nqn.a sha256 4 245 8192 active extra"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_dedup_table("nqn.a sha256 abc 245 8192 active"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_dedup_table("nqn.a sha256 -4 245 8192 active"),
            Err(Errno::Einval)
        );
        assert_eq!(
            parse_subsys_dedup_table("nqn.a sha256 4 +245 8192 active"),
            Err(Errno::Einval)
        );
    }
}
