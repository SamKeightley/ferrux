#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser for Linux NVMe-oF subsystem-level encryption and
//! crypto policy tables.

use ferrux_types::Errno;

/// Maximum number of subsystem crypto entries retained by [`SubsysCryptoTable`].
pub const MAX_ENTRIES: usize = 64;

const HEADER_FIELDS: [&str; 6] = ["SubNQN", "Ctrl", "Cipher", "KeyBits", "KeySlot", "State"];

/// A single NVMe-oF subsystem-level crypto policy record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubsysCryptoEntry<'a> {
    /// Borrowed subsystem NQN identifier.
    pub subnqn: &'a str,
    /// NVMe-oF controller identifier.
    pub ctrl_id: u16,
    /// Borrowed cipher suite identifier (e.g. `aes-256-xts`, `chacha20-poly1305`).
    pub cipher: &'a str,
    /// Symmetric key length in bits.
    pub key_bits: u16,
    /// Key slot identifier.
    pub key_slot: u16,
    /// Borrowed state token (e.g. `active`, `rekeying`, `disabled`).
    pub state: &'a str,
}

/// Fixed-capacity table of parsed [`SubsysCryptoEntry`] rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsysCryptoTable<'a> {
    entries: [SubsysCryptoEntry<'a>; MAX_ENTRIES],
    len: usize,
    has_header: bool,
}

impl Default for SubsysCryptoTable<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SubsysCryptoTable<'a> {
    /// Creates an empty [`SubsysCryptoTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [SubsysCryptoEntry {
                subnqn: "",
                ctrl_id: 0,
                cipher: "",
                key_bits: 0,
                key_slot: 0,
                state: "",
            }; MAX_ENTRIES],
            len: 0,
            has_header: false,
        }
    }

    /// Returns the number of parsed entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no entries have been parsed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the optional first-line header was present.
    #[must_use]
    pub const fn has_header(&self) -> bool {
        self.has_header
    }

    /// Returns a slice of all parsed entries in input order.
    #[must_use]
    pub fn as_slice(&self) -> &[SubsysCryptoEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns an iterator over all parsed entries in input order.
    pub fn iter(&self) -> core::slice::Iter<'_, SubsysCryptoEntry<'a>> {
        self.as_slice().iter()
    }

    /// Finds the first entry matching `subnqn`.
    #[must_use]
    pub fn find_by_subnqn(&self, subnqn: &str) -> Option<&SubsysCryptoEntry<'a>> {
        self.as_slice().iter().find(|e| e.subnqn == subnqn)
    }

    /// Counts entries matching `subnqn`.
    #[must_use]
    pub fn count_by_subnqn(&self, subnqn: &str) -> usize {
        self.as_slice().iter().filter(|e| e.subnqn == subnqn).count()
    }

    /// Finds the first entry matching `ctrl_id`.
    #[must_use]
    pub fn find_by_ctrl_id(&self, ctrl_id: u16) -> Option<&SubsysCryptoEntry<'a>> {
        self.as_slice().iter().find(|e| e.ctrl_id == ctrl_id)
    }

    /// Counts entries matching `ctrl_id`.
    #[must_use]
    pub fn count_by_ctrl_id(&self, ctrl_id: u16) -> usize {
        self.as_slice()
            .iter()
            .filter(|e| e.ctrl_id == ctrl_id)
            .count()
    }

    /// Finds the first entry matching `state`.
    #[must_use]
    pub fn find_by_state(&self, state: &str) -> Option<&SubsysCryptoEntry<'a>> {
        self.as_slice().iter().find(|e| e.state == state)
    }

    /// Counts entries matching `state`.
    #[must_use]
    pub fn count_by_state(&self, state: &str) -> usize {
        self.as_slice().iter().filter(|e| e.state == state).count()
    }
}

fn split_six(line: &str) -> Result<[&str; 6], Errno> {
    let mut parts = line.split_ascii_whitespace();
    let f0 = parts.next().ok_or(Errno::Einval)?;
    let f1 = parts.next().ok_or(Errno::Einval)?;
    let f2 = parts.next().ok_or(Errno::Einval)?;
    let f3 = parts.next().ok_or(Errno::Einval)?;
    let f4 = parts.next().ok_or(Errno::Einval)?;
    let f5 = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }
    Ok([f0, f1, f2, f3, f4, f5])
}

fn is_header(fields: &[&str; 6]) -> bool {
    *fields == HEADER_FIELDS
}

fn parse_u16_dec(s: &str) -> Result<u16, Errno> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::Einval);
    }
    s.parse::<u16>().map_err(|_| Errno::Einval)
}

fn parse_row(fields: [&str; 6]) -> Result<SubsysCryptoEntry<'_>, Errno> {
    let subnqn = fields[0];
    if subnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let ctrl_id = parse_u16_dec(fields[1])?;
    let cipher = fields[2];
    if cipher.is_empty() {
        return Err(Errno::Einval);
    }
    let key_bits = parse_u16_dec(fields[3])?;
    let key_slot = parse_u16_dec(fields[4])?;
    let state = fields[5];
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    Ok(SubsysCryptoEntry {
        subnqn,
        ctrl_id,
        cipher,
        key_bits,
        key_slot,
        state,
    })
}

/// Parses a Linux NVMe-oF subsystem-level encryption / crypto policy table.
///
/// # Errors
///
/// Returns [`Errno::Einval`] for malformed rows, duplicate headers, or headers
/// appearing after data rows, and [`Errno::Eoverflow`] when more than
/// [`MAX_ENTRIES`] rows are present.
pub fn parse_subsys_crypto_table(input: &str) -> Result<SubsysCryptoTable<'_>, Errno> {
    let mut table = SubsysCryptoTable::new();
    let mut seen_non_empty = false;

    for raw_line in input.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        let fields = split_six(line)?;
        if is_header(&fields) {
            if seen_non_empty || table.has_header {
                return Err(Errno::Einval);
            }
            table.has_header = true;
            seen_non_empty = true;
            continue;
        }

        seen_non_empty = true;
        let entry = parse_row(fields)?;
        let slot = table.entries.get_mut(table.len).ok_or(Errno::Eoverflow)?;
        *slot = entry;
        table.len = table.len.checked_add(1).ok_or(Errno::Eoverflow)?;
    }

    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_and_rows() -> Result<(), Errno> {
        let input = "\
SubNQN  Ctrl  Cipher       KeyBits  KeySlot  State
nqn.2014-08.org.nvmexpress:subsys-a  10  aes-256-xts  256  0  active
nqn.2014-08.org.nvmexpress:subsys-a  11  aes-128-gcm  128  1  rekeying
";
        let table = parse_subsys_crypto_table(input)?;
        assert!(table.has_header());
        assert_eq!(table.len(), 2);
        let first = table.as_slice().first().ok_or(Errno::Einval)?;
        assert_eq!(first.subnqn, "nqn.2014-08.org.nvmexpress:subsys-a");
        assert_eq!(first.ctrl_id, 10);
        assert_eq!(first.cipher, "aes-256-xts");
        assert_eq!(first.key_bits, 256);
        assert_eq!(first.key_slot, 0);
        assert_eq!(first.state, "active");
        assert_eq!(
            table.count_by_subnqn("nqn.2014-08.org.nvmexpress:subsys-a"),
            2
        );
        assert_eq!(table.count_by_state("rekeying"), 1);
        Ok(())
    }

    #[test]
    fn rejects_duplicate_and_misplaced_header() {
        let dup = "\
SubNQN  Ctrl  Cipher  KeyBits  KeySlot  State
SubNQN  Ctrl  Cipher  KeyBits  KeySlot  State
";
        assert_eq!(parse_subsys_crypto_table(dup), Err(Errno::Einval));

        let misplaced = "\
nqn.2014-08.org.nvmexpress:subsys-a  10  aes-256-xts  256  0  active
SubNQN  Ctrl  Cipher  KeyBits  KeySlot  State
";
        assert_eq!(parse_subsys_crypto_table(misplaced), Err(Errno::Einval));
    }

    #[test]
    fn rejects_overflow() {
        let mut buf = String::new();
        for i in 0..=MAX_ENTRIES {
            use core::fmt::Write;
            let _ = writeln!(buf, "nqn.subsys.{i} 1 aes-256-xts 256 0 active");
        }
        assert_eq!(parse_subsys_crypto_table(&buf), Err(Errno::Eoverflow));
    }
}
