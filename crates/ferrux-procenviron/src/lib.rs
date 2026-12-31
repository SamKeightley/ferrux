//! Zero-allocation parser and lookup for Linux `/proc/<pid>/environ`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/<pid>/environ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcEnvironError {
    /// A non-empty record did not contain an `=` separator.
    MissingEquals,
    /// A record had an empty key before `=`.
    EmptyKey,
}

impl fmt::Display for ProcEnvironError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingEquals => f.write_str("missing '=' in /proc/<pid>/environ entry"),
            Self::EmptyKey => f.write_str("empty key in /proc/<pid>/environ entry"),
        }
    }
}

/// A parsed `KEY=VALUE` record borrowing raw byte slices from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvEntry<'a> {
    /// Raw key bytes (guaranteed non-empty).
    pub key: &'a [u8],
    /// Raw value bytes (may be empty or contain arbitrary non-UTF-8 bytes).
    pub value: &'a [u8],
}

impl<'a> EnvEntry<'a> {
    /// Returns the key as UTF-8 if valid.
    pub fn key_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.key).ok()
    }

    /// Returns the value as UTF-8 if valid.
    pub fn value_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.value).ok()
    }
}

/// A parsed `/proc/<pid>/environ` buffer borrowing the input byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcEnviron<'a> {
    input: &'a [u8],
}

impl<'a> ProcEnviron<'a> {
    /// Creates a lazy parser over raw NUL-delimited `/proc/<pid>/environ` bytes.
    pub fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// Returns a zero-allocation iterator over all non-empty `KEY=VALUE` records.
    pub fn iter(&self) -> EnvironIter<'a> {
        EnvironIter {
            iter: self.input.split(|&b| b == 0),
        }
    }

    /// Looks up the raw value bytes for the first entry whose key matches `key`.
    pub fn get(&self, key: &[u8]) -> Result<Option<&'a [u8]>, ProcEnvironError> {
        for item in self.iter() {
            let entry = item?;
            if entry.key == key {
                return Ok(Some(entry.value));
            }
        }
        Ok(None)
    }

    /// Looks up the first entry matching UTF-8 `key` and returns its value if valid UTF-8.
    pub fn get_str(&self, key: &str) -> Result<Option<&'a str>, ProcEnvironError> {
        match self.get(key.as_bytes())? {
            Some(val) => Ok(core::str::from_utf8(val).ok()),
            None => Ok(None),
        }
    }
}

/// Lazy iterator over [`EnvEntry`] records in a [`ProcEnviron`] buffer.
#[derive(Debug, Clone)]
pub struct EnvironIter<'a> {
    iter: core::slice::Split<'a, u8, fn(&u8) -> bool>,
}

impl<'a> Iterator for EnvironIter<'a> {
    type Item = Result<EnvEntry<'a>, ProcEnvironError>;

    fn next(&mut self) -> Option<Self::Item> {
        for record in self.iter.by_ref() {
            if record.is_empty() {
                continue;
            }
            return Some(parse_record(record));
        }
        None
    }
}

fn parse_record(record: &[u8]) -> Result<EnvEntry<'_>, ProcEnvironError> {
    let eq_idx = record
        .iter()
        .position(|&b| b == b'=')
        .ok_or(ProcEnvironError::MissingEquals)?;
    let (key, rest) = record
        .split_at_checked(eq_idx)
        .ok_or(ProcEnvironError::MissingEquals)?;
    if key.is_empty() {
        return Err(ProcEnvironError::EmptyKey);
    }
    let (_, value) = rest
        .split_at_checked(1)
        .ok_or(ProcEnvironError::MissingEquals)?;
    Ok(EnvEntry { key, value })
}
