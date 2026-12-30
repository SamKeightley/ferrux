//! Zero-allocation systemd unit file (`.service`/`.socket`/`.timer`) parser and lookup crate.
//!
//! Parses `[Section]` headers and `Key=Value` entries with whitespace trimming,
//! `#`/`;` full-line comments, blank lines, CRLF line endings, and empty-value
//! reset semantics.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Errors returned when parsing a systemd unit file line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// `[Section` header is missing its closing `]`.
    UnclosedSection,
    /// `[]` section header name is empty.
    EmptySection,
    /// Unexpected characters follow the closing `]` of a section header.
    TrailingAfterSection,
    /// `Key=Value` entry appeared before any `[Section]` header.
    EntryOutsideSection,
    /// Non-comment line is neither a `[Section]` header nor a `Key=Value` entry.
    MissingEquals,
    /// Key before `=` is empty.
    EmptyKey,
    /// Key contains disallowed characters (must be ASCII alphanumeric, `_`, or `-`).
    InvalidKey,
}

/// A parsed `Key=Value` entry belonging to a `[Section]` in a systemd unit file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// Enclosing section name without brackets (e.g., `Unit`, `Service`, `Install`).
    pub section: &'a [u8],
    /// Trimmed key name.
    pub key: &'a [u8],
    /// Trimmed value (empty when resetting prior values for the same key).
    pub value: &'a [u8],
}

impl<'a> Entry<'a> {
    /// Returns `true` if this entry is an empty-value reset (`Key=`).
    #[must_use]
    pub const fn is_reset(&self) -> bool {
        self.value.is_empty()
    }
}

#[inline]
const fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

#[inline]
const fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn trim_ws(mut input: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = input.split_first() {
        if is_ws(first) {
            input = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = input.split_last() {
        if is_ws(last) {
            input = rest;
        } else {
            break;
        }
    }
    input
}

fn parse_section_header(line: &[u8]) -> Result<&[u8], ParseError> {
    let inner = line.strip_prefix(b"[").ok_or(ParseError::MissingEquals)?;
    let Some(close_idx) = inner.iter().position(|&b| b == b']') else {
        return Err(ParseError::UnclosedSection);
    };
    let name = trim_ws(inner.get(..close_idx).unwrap_or(b""));
    if name.is_empty() {
        return Err(ParseError::EmptySection);
    }
    let after = trim_ws(inner.get(close_idx.saturating_add(1)..).unwrap_or(b""));
    if !after.is_empty() {
        return Err(ParseError::TrailingAfterSection);
    }
    Ok(name)
}

/// Zero-allocation iterator over `Entry` items in a systemd unit buffer.
#[derive(Debug, Clone, Copy)]
pub struct UnitIter<'a> {
    remaining: &'a [u8],
    current_section: Option<&'a [u8]>,
}

impl<'a> UnitIter<'a> {
    /// Creates a new iterator over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            remaining: input,
            current_section: None,
        }
    }
}

impl<'a> Iterator for UnitIter<'a> {
    type Item = Result<Entry<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.remaining.is_empty() {
                return None;
            }
            let (raw_line, rest) = match self.remaining.iter().position(|&b| b == b'\n') {
                Some(idx) => {
                    let l = self.remaining.get(..idx).unwrap_or(b"");
                    let r = self
                        .remaining
                        .get(idx.saturating_add(1)..)
                        .unwrap_or(b"");
                    (l, r)
                }
                None => (self.remaining, b"".as_slice()),
            };
            self.remaining = rest;

            let without_cr = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            let line = trim_ws(without_cr);
            if line.is_empty() || line.starts_with(b"#") || line.starts_with(b";") {
                continue;
            }

            if line.starts_with(b"[") {
                match parse_section_header(line) {
                    Ok(section) => {
                        self.current_section = Some(section);
                        continue;
                    }
                    Err(err) => return Some(Err(err)),
                }
            }

            let Some(section) = self.current_section else {
                return Some(Err(ParseError::EntryOutsideSection));
            };

            let Some(eq_idx) = line.iter().position(|&b| b == b'=') else {
                return Some(Err(ParseError::MissingEquals));
            };
            let key = trim_ws(line.get(..eq_idx).unwrap_or(b""));
            if key.is_empty() {
                return Some(Err(ParseError::EmptyKey));
            }
            if !key.iter().all(|&b| is_key_byte(b)) {
                return Some(Err(ParseError::InvalidKey));
            }
            let value = trim_ws(line.get(eq_idx.saturating_add(1)..).unwrap_or(b""));

            return Some(Ok(Entry {
                section,
                key,
                value,
            }));
        }
    }
}

/// Zero-allocation view over a systemd unit file buffer.
#[derive(Debug, Clone, Copy)]
pub struct SystemdUnit<'a> {
    input: &'a [u8],
}

impl<'a> SystemdUnit<'a> {
    /// Creates a new unit view over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// Returns an iterator over all parsed `Entry` items.
    #[must_use]
    pub const fn iter(&self) -> UnitIter<'a> {
        UnitIter::new(self.input)
    }

    /// Looks up the last effective value for `(section, key)`.
    ///
    /// Empty-value assignments (`Key=`) reset any preceding value for that key,
    /// returning `None` if no subsequent non-empty assignment follows.
    #[must_use]
    pub fn get(&self, section: &[u8], key: &[u8]) -> Option<&'a [u8]> {
        let mut result = None;
        for item in self.iter() {
            if let Ok(entry) = item
                && entry.section == section
                && entry.key == key
            {
                if entry.is_reset() {
                    result = None;
                } else {
                    result = Some(entry.value);
                }
            }
        }
        result
    }

    /// Returns `true` if `section` contains at least one valid entry.
    #[must_use]
    pub fn has_section(&self, section: &[u8]) -> bool {
        self.iter()
            .any(|item| matches!(item, Ok(entry) if entry.section == section))
    }
}
