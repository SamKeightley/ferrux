//! Deterministic, zero-allocation RFC 4180 CSV field and record scanner and validator.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

// FNV-1a 64-bit parameters for deterministic state hashing.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Parsed RFC 4180 CSV field borrowing directly from the input slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsvField<'a> {
    /// Unquoted field bytes.
    Unquoted(&'a [u8]),
    /// Raw inner bytes of a quoted field (with `""` escaped quotes validated).
    Quoted(&'a [u8]),
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

impl<'a> CsvField<'a> {
    /// Return the underlying borrowed byte slice (raw inner bytes for [`Self::Quoted`]).
    pub const fn as_bytes(&self) -> &'a [u8] {
        match *self {
            Self::Unquoted(b) | Self::Quoted(b) => b,
        }
    }

    /// Compute a deterministic 64-bit FNV-1a hash of this field.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        let tag = match *self {
            Self::Unquoted(_) => 0x01u8,
            Self::Quoted(_) => 0x02u8,
        };
        h = fnv1a_update(h, &[tag]);
        h = fnv1a_update(h, self.as_bytes());
        h
    }
}

/// Zero-copy iterator yielding fields for a single RFC 4180 CSV record.
///
/// Once the record ends (at `\r\n`, `\n`, or EOF), iteration yields `None` and
/// [`Self::remaining`] returns the tail slice beginning at the next record.
#[derive(Clone, Copy, Debug)]
pub struct CsvFieldIter<'a> {
    buf: &'a [u8],
    pos: usize,
    done: bool,
    after_comma: bool,
}

impl<'a> CsvFieldIter<'a> {
    /// Create a new single-record field scanner starting at `input[0]`.
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            buf: input,
            pos: 0,
            done: false,
            after_comma: false,
        }
    }

    /// Return the remaining unconsumed slice (the tail after this record once finished).
    pub fn remaining(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    fn scan_quoted(&mut self) -> Result<CsvField<'a>, Errno> {
        let inner_start = self.pos.checked_add(1).ok_or(Errno::Einval)?;
        let mut idx = inner_start;
        loop {
            let Some(&b) = self.buf.get(idx) else {
                // Unclosed quoted field.
                return Err(Errno::Einval);
            };
            if b == b'"' {
                let next_idx = idx.checked_add(1).ok_or(Errno::Einval)?;
                if self.buf.get(next_idx).copied() == Some(b'"') {
                    // Escaped double-quote (`""`).
                    idx = next_idx.checked_add(1).ok_or(Errno::Einval)?;
                    continue;
                }
                let inner = self.buf.get(inner_start..idx).ok_or(Errno::Einval)?;
                // Advance past the closing quote and consume delimiter or record terminator.
                match self.buf.get(next_idx).copied() {
                    Some(b',') => {
                        self.pos = next_idx.checked_add(1).ok_or(Errno::Einval)?;
                        self.after_comma = true;
                    }
                    Some(b'\n') => {
                        self.pos = next_idx.checked_add(1).ok_or(Errno::Einval)?;
                        self.done = true;
                        self.after_comma = false;
                    }
                    Some(b'\r') => {
                        let after_cr = next_idx.checked_add(1).ok_or(Errno::Einval)?;
                        if self.buf.get(after_cr).copied() != Some(b'\n') {
                            return Err(Errno::Einval);
                        }
                        self.pos = after_cr.checked_add(1).ok_or(Errno::Einval)?;
                        self.done = true;
                        self.after_comma = false;
                    }
                    None => {
                        self.pos = next_idx;
                        self.done = true;
                        self.after_comma = false;
                    }
                    Some(_) => {
                        // Stray character after closing quote.
                        return Err(Errno::Einval);
                    }
                }
                return Ok(CsvField::Quoted(inner));
            }
            idx = idx.checked_add(1).ok_or(Errno::Einval)?;
        }
    }

    fn scan_unquoted(&mut self) -> Result<CsvField<'a>, Errno> {
        let start = self.pos;
        let mut idx = start;
        loop {
            match self.buf.get(idx).copied() {
                Some(b',') => {
                    let field = self.buf.get(start..idx).ok_or(Errno::Einval)?;
                    self.pos = idx.checked_add(1).ok_or(Errno::Einval)?;
                    self.after_comma = true;
                    return Ok(CsvField::Unquoted(field));
                }
                Some(b'\n') => {
                    let field = self.buf.get(start..idx).ok_or(Errno::Einval)?;
                    self.pos = idx.checked_add(1).ok_or(Errno::Einval)?;
                    self.done = true;
                    self.after_comma = false;
                    return Ok(CsvField::Unquoted(field));
                }
                Some(b'\r') => {
                    let after_cr = idx.checked_add(1).ok_or(Errno::Einval)?;
                    if self.buf.get(after_cr).copied() != Some(b'\n') {
                        return Err(Errno::Einval);
                    }
                    let field = self.buf.get(start..idx).ok_or(Errno::Einval)?;
                    self.pos = after_cr.checked_add(1).ok_or(Errno::Einval)?;
                    self.done = true;
                    self.after_comma = false;
                    return Ok(CsvField::Unquoted(field));
                }
                Some(b'"') => {
                    // Bare quote inside an unquoted field.
                    return Err(Errno::Einval);
                }
                Some(_) => {
                    idx = idx.checked_add(1).ok_or(Errno::Einval)?;
                }
                None => {
                    let field = self.buf.get(start..idx).ok_or(Errno::Einval)?;
                    self.pos = idx;
                    self.done = true;
                    self.after_comma = false;
                    return Ok(CsvField::Unquoted(field));
                }
            }
        }
    }
}

impl<'a> Iterator for CsvFieldIter<'a> {
    type Item = Result<CsvField<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let next_byte = self.buf.get(self.pos).copied();
        if next_byte.is_none() {
            self.done = true;
            if self.after_comma {
                self.after_comma = false;
                return Some(Ok(CsvField::Unquoted(&[])));
            }
            return None;
        }
        if next_byte == Some(b'"') {
            let res = self.scan_quoted();
            if res.is_err() {
                self.done = true;
            }
            return Some(res);
        }
        let res = self.scan_unquoted();
        if res.is_err() {
            self.done = true;
        }
        Some(res)
    }
}

/// Validate an entire RFC 4180 CSV document, returning `(rows, cols)`.
///
/// Enforces uniform column count across all records. Empty input returns `Ok((0, 0))`.
pub fn validate_csv(input: &[u8]) -> Result<(usize, usize), Errno> {
    if input.is_empty() {
        return Ok((0, 0));
    }
    let mut tail = input;
    let mut rows: usize = 0;
    let mut expected_cols: Option<usize> = None;

    while !tail.is_empty() {
        let mut iter = CsvFieldIter::new(tail);
        let mut cols: usize = 0;
        for field in &mut iter {
            let _ = field?;
            cols = cols.checked_add(1).ok_or(Errno::Einval)?;
        }
        match expected_cols {
            Some(exp) if exp != cols => return Err(Errno::Einval),
            None => expected_cols = Some(cols),
            _ => {}
        }
        rows = rows.checked_add(1).ok_or(Errno::Einval)?;
        tail = iter.remaining();
    }

    Ok((rows, expected_cols.unwrap_or(0)))
}

/// Compute a deterministic 64-bit FNV-1a hash over all validated CSV records and fields.
///
/// Line-ending differences (`\r\n` vs `\n`) do not affect the hash. Returns `Err(Errno::Einval)`
/// on malformed fields or ragged rows.
pub fn hash_state(input: &[u8]) -> Result<u64, Errno> {
    let mut h = FNV_OFFSET_BASIS;
    let mut tail = input;
    let mut expected_cols: Option<usize> = None;

    while !tail.is_empty() {
        let mut iter = CsvFieldIter::new(tail);
        let mut cols: usize = 0;
        h = fnv1a_update(h, &[0xFF]); // record separator
        for field in &mut iter {
            let field = field?;
            h = fnv1a_update(h, &field.hash_state().to_le_bytes());
            cols = cols.checked_add(1).ok_or(Errno::Einval)?;
        }
        match expected_cols {
            Some(exp) if exp != cols => return Err(Errno::Einval),
            None => expected_cols = Some(cols),
            _ => {}
        }
        tail = iter.remaining();
    }

    Ok(h)
}