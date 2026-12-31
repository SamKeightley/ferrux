//! Deterministic, zero-allocation Linux NVMe-oF subsystem-level encryption policy table parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum number of subsystem encryption entries stored in a [`SubsysEncryptTable`].
pub const MAX_ENTRIES: usize = 64;

/// Parsed subsystem-level encryption policy entry with borrowed string fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysEncryptEntry<'a> {
    /// NVMe-oF subsystem NQN.
    pub subnqn: &'a str,
    /// Cipher suite name (e.g. `aes-256-xts`, `aes-128-gcm`).
    pub cipher: &'a str,
    /// Encryption key length in bits.
    pub key_bits: u32,
    /// Encryption key identifier.
    pub key_id: u64,
    /// Policy state (e.g. `active`, `rekeying`, `disabled`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`SubsysEncryptEntry`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysEncryptTable<'a> {
    entries: [Option<SubsysEncryptEntry<'a>>; MAX_ENTRIES],
    len: usize,
}

impl<'a> Default for SubsysEncryptTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SubsysEncryptTable<'a> {
    /// Creates an empty [`SubsysEncryptTable`].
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
    pub fn get(&self, index: usize) -> Option<&SubsysEncryptEntry<'a>> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).and_then(Option::as_ref)
    }

    /// Iterates over all populated entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &SubsysEncryptEntry<'a>> {
        self.entries.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Returns the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&SubsysEncryptEntry<'a>> {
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

    /// Returns the first entry matching `cipher`.
    #[must_use]
    pub fn find_by_cipher(&self, cipher: &str) -> Option<&SubsysEncryptEntry<'a>> {
        self.iter().find(|entry| entry.cipher == cipher)
    }

    /// Counts entries matching `cipher`.
    #[must_use]
    pub fn count_by_cipher(&self, cipher: &str) -> usize {
        let mut count: usize = 0;
        for entry in self.iter() {
            if entry.cipher == cipher {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Returns the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&SubsysEncryptEntry<'a>> {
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

    fn push(&mut self, entry: SubsysEncryptEntry<'a>) -> Result<(), Errno> {
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Eoverflow)?;
        *slot = Some(entry);
        self.len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }
}

fn is_header(tokens: [&str; 5]) -> bool {
    matches!(tokens, ["SubNQN", "Cipher", "KeyBits", "KeyID", "State"])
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

/// Parses a Linux NVMe-oF subsystem-level encryption policy table from `input`.
///
/// Accepts an optional first-line header:
/// `SubNQN  Cipher  KeyBits  KeyID  State`
///
/// Duplicate or misplaced headers return `Err(Errno::Einval)`.
/// Numeric fields require strict ASCII digits without signs or separators.
/// Exceeding [`MAX_ENTRIES`] returns `Err(Errno::Eoverflow)`.
pub fn parse_subsys_encrypt_table<'a>(input: &'a str) -> Result<SubsysEncryptTable<'a>, Errno> {
    let mut table = SubsysEncryptTable::new();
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

        let [subnqn, cipher, key_bits_s, key_id_s, state] = tokens;
        let entry = SubsysEncryptEntry {
            subnqn,
            cipher,
            key_bits: parse_ascii_u32(key_bits_s)?,
            key_id: parse_ascii_u64(key_id_s)?,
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
SubNQN  Cipher  KeyBits  KeyID  State\r\n\
\r\n\
nqn.2014-08.org.nvmexpress:subsys:s1 aes-256-xts 256 1001 active\n\
nqn.2014-08.org.nvmexpress:subsys:s2 aes-128-gcm 128 1002 rekeying\r\n";

        let table = parse_subsys_encrypt_table(sample)?;
        assert_eq!(table.len(), 2);
        assert_eq!(table.count_by_state("active"), 1);
        assert_eq!(
            table
                .find_by_subnqn("nqn.2014-08.org.nvmexpress:subsys:s2")
                .map(|e| e.cipher),
            Some("aes-128-gcm")
        );
        assert_eq!(
            table.find_by_cipher("aes-256-xts").map(|e| e.key_id),
            Some(1001)
        );
        Ok(())
    }

    #[test]
    fn rejects_bad_numeric_tokens() {
        let bad_sign = "nqn.s1 aes-256-xts +256 1001 active\n";
        assert_eq!(parse_subsys_encrypt_table(bad_sign), Err(Errno::Einval));

        let bad_alpha = "nqn.s1 aes-256-xts x256 1001 active\n";
        assert_eq!(parse_subsys_encrypt_table(bad_alpha), Err(Errno::Einval));
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
SubNQN  Cipher  KeyBits  KeyID  State
SubNQN  Cipher  KeyBits  KeyID  State
";
        assert_eq!(parse_subsys_encrypt_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.s1 aes-256-xts 256 1001 active
SubNQN  Cipher  KeyBits  KeyID  State
";
        assert_eq!(parse_subsys_encrypt_table(misplaced), Err(Errno::Einval));
    }
}
