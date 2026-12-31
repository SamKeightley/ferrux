//! Deterministic, zero-allocation Linux NVMe admin command stats table
//! parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const OPTIONAL_HEADER: [&str; 6] = ["Ctrl", "Opcode", "Count", "Errors", "AvgUS", "MaxUS"];

/// A single parsed Linux NVMe admin command stats entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeAdminEntry<'a> {
    pub ctrl_id: &'a str,
    pub opcode: u8,
    pub count: u64,
    pub errors: u64,
    pub avg_us: u64,
    pub max_us: u64,
}

/// Validated zero-allocation view over the body of an NVMe admin stats table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeAdminTable<'a> {
    body: &'a str,
}

/// Streaming row iterator over an [`NvmeAdminTable`].
#[derive(Debug, Clone, Copy)]
pub struct NvmeAdminIter<'a> {
    rest: &'a str,
}

fn split_line(s: &str) -> (&str, &str) {
    match s.find('\n') {
        Some(idx) => {
            let line = s.get(..idx).unwrap_or(s);
            let next = idx.checked_add(1).and_then(|i| s.get(i..)).unwrap_or("");
            (line.strip_suffix('\r').unwrap_or(line), next)
        }
        None => (s.strip_suffix('\r').unwrap_or(s), ""),
    }
}

fn is_header_line(line: &str) -> bool {
    let mut cols = line.split_ascii_whitespace();
    for expected in OPTIONAL_HEADER {
        match cols.next() {
            Some(got) if got == expected => {}
            _ => return false,
        }
    }
    cols.next().is_none()
}

fn parse_u64(tok: &str) -> Result<u64, Errno> {
    if tok.is_empty() {
        return Err(Errno::Einval);
    }
    let mut val = 0u64;
    for b in tok.bytes() {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = u64::from(b.wrapping_sub(b'0'));
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(Errno::Einval)?;
    }
    Ok(val)
}

fn parse_hex_u8(tok: &str) -> Result<u8, Errno> {
    let hex = tok
        .strip_prefix("0x")
        .or_else(|| tok.strip_prefix("0X"))
        .unwrap_or(tok);
    if hex.is_empty() {
        return Err(Errno::Einval);
    }
    let mut val = 0u8;
    for b in hex.bytes() {
        let d: u8 = match b {
            b'0'..=b'9' => b.wrapping_sub(b'0'),
            b'a'..=b'f' => b.wrapping_sub(b'a').wrapping_add(10),
            b'A'..=b'F' => b.wrapping_sub(b'A').wrapping_add(10),
            _ => return Err(Errno::Einval),
        };
        val = val
            .checked_mul(16)
            .and_then(|v| v.checked_add(d))
            .ok_or(Errno::Einval)?;
    }
    Ok(val)
}

fn take_ws_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(trimmed.len());
    let tok = trimmed.get(..end)?;
    let rest = trimmed.get(end..)?;
    Some((tok, rest))
}

/// Skips leading blank lines and an optional `Ctrl Opcode Count Errors AvgUS MaxUS`
/// header line, returning the remaining body slice.
pub fn skip_optional_header(mut input: &str) -> &str {
    loop {
        if input.is_empty() {
            return "";
        }
        let (line, next) = split_line(input);
        if line.trim_ascii().is_empty() {
            input = next;
            continue;
        }
        if is_header_line(line) {
            return next;
        }
        return input;
    }
}

/// Parses a single NVMe admin command stats row
/// (`ctrl_id opcode count errors avg_us max_us`).
pub fn parse_row(line: &str) -> Result<NvmeAdminEntry<'_>, Errno> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);

    let (ctrl_id, r) = take_ws_token(line).ok_or(Errno::Einval)?;
    if ctrl_id.is_empty() {
        return Err(Errno::Einval);
    }
    let (opcode_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (count_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (errors_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (avg_us_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (max_us_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if !r.trim_ascii().is_empty() {
        return Err(Errno::Einval);
    }

    Ok(NvmeAdminEntry {
        ctrl_id,
        opcode: parse_hex_u8(opcode_tok)?,
        count: parse_u64(count_tok)?,
        errors: parse_u64(errors_tok)?,
        avg_us: parse_u64(avg_us_tok)?,
        max_us: parse_u64(max_us_tok)?,
    })
}

/// Parses the next non-blank row from the body slice.
pub fn next_entry(mut rest: &str) -> Result<Option<(NvmeAdminEntry<'_>, &str)>, Errno> {
    loop {
        if rest.is_empty() {
            return Ok(None);
        }
        let (line, next) = split_line(rest);
        if line.trim_ascii().is_empty() {
            rest = next;
            continue;
        }
        let entry = parse_row(line)?;
        return Ok(Some((entry, next)));
    }
}

impl<'a> NvmeAdminTable<'a> {
    /// Creates a table view, skipping leading blank lines and an optional
    /// header line.
    pub fn parse(input: &'a str) -> Self {
        Self {
            body: skip_optional_header(input),
        }
    }

    /// Returns a streaming iterator over the rows in the table.
    pub const fn iter(&self) -> NvmeAdminIter<'a> {
        NvmeAdminIter { rest: self.body }
    }

    /// Looks up the first entry matching `ctrl_id`.
    pub fn find_by_ctrl_id(&self, ctrl_id: &str) -> Result<Option<NvmeAdminEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.ctrl_id == ctrl_id {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry matching `opcode`.
    pub fn find_by_opcode(&self, opcode: u8) -> Result<Option<NvmeAdminEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.opcode == opcode {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry with non-zero `errors`.
    pub fn find_first_with_errors(&self) -> Result<Option<NvmeAdminEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.errors > 0 {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Counts valid admin command stat entries in the table (propagating any parse error).
    pub fn count(&self) -> Result<usize, Errno> {
        let mut rest = self.body;
        let mut total = 0usize;
        while let Some((_, next)) = next_entry(rest)? {
            total = total.checked_add(1).ok_or(Errno::Einval)?;
            rest = next;
        }
        Ok(total)
    }
}

impl<'a> Iterator for NvmeAdminIter<'a> {
    type Item = Result<NvmeAdminEntry<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        match next_entry(self.rest) {
            Ok(Some((entry, next))) => {
                self.rest = next;
                Some(Ok(entry))
            }
            Ok(None) => None,
            Err(err) => {
                self.rest = "";
                Some(Err(err))
            }
        }
    }
}
