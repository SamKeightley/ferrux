//! Deterministic, zero-allocation INI / systemd-unit-style configuration parser and validator.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

use ferrux_types::Errno;

// FNV-1a 64-bit parameters for deterministic state hashing.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Parsed item from an INI or systemd-unit-style configuration document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IniItem<'a> {
    /// Section header (`[name]`) with outer brackets removed and whitespace trimmed.
    Section(&'a str),
    /// Key-value pair (`key = value`) with key and value trimmed.
    KeyValue {
        /// Non-empty trimmed key name.
        key: &'a str,
        /// Trimmed value (may be empty).
        value: &'a str,
    },
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

impl IniItem<'_> {
    /// Compute a deterministic 64-bit FNV-1a hash of this parsed item.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        match *self {
            Self::Section(name) => {
                h = fnv1a_update(h, &[0x01]);
                h = fnv1a_update(h, name.as_bytes());
            }
            Self::KeyValue { key, value } => {
                h = fnv1a_update(h, &[0x02]);
                h = fnv1a_update(h, key.as_bytes());
                h = fnv1a_update(h, &[0x00]);
                h = fnv1a_update(h, value.as_bytes());
            }
        }
        h
    }
}

/// Zero-copy streaming parser over an INI / systemd-unit-style configuration string.
#[derive(Clone)]
pub struct IniIter<'a> {
    lines: Lines<'a>,
}

impl fmt::Debug for IniIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IniIter").finish_non_exhaustive()
    }
}

impl<'a> IniIter<'a> {
    /// Create a new parser iterating over `input` line by line.
    pub fn new(input: &'a str) -> Self {
        Self {
            lines: input.lines(),
        }
    }
}

/// Parse a single already-trimmed non-empty, non-comment line.
pub fn parse_line(line: &str) -> Result<IniItem<'_>, Errno> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let inner = rest.strip_suffix(']').ok_or(Errno::Einval)?;
        let name = inner.trim();
        if name.is_empty() || name.contains('[') || name.contains(']') {
            return Err(Errno::Einval);
        }
        return Ok(IniItem::Section(name));
    }

    let (raw_key, raw_value) = trimmed.split_once('=').ok_or(Errno::Einval)?;
    let key = raw_key.trim();
    if key.is_empty() {
        return Err(Errno::Einval);
    }
    let value = raw_value.trim();
    Ok(IniItem::KeyValue { key, value })
}

impl<'a> Iterator for IniIter<'a> {
    type Item = Result<IniItem<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        for raw in self.lines.by_ref() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            return Some(parse_line(trimmed));
        }
        None
    }
}

/// Compute a deterministic 64-bit FNV-1a hash over all parsed items in `input`.
///
/// Blank lines and comments are ignored, so formatting-only edits preserve the hash.
/// Returns `Err(Errno::Einval)` if any line is malformed.
pub fn hash_state(input: &str) -> Result<u64, Errno> {
    let mut h = FNV_OFFSET_BASIS;
    for item in IniIter::new(input) {
        let item = item?;
        h = fnv1a_update(h, &item.hash_state().to_le_bytes());
    }
    Ok(h)
}
