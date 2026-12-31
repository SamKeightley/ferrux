//! Deterministic, zero-allocation Linux Classical IP over ATM (CLIP) table
//! parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const EXPECTED_HEADER: [&str; 5] = ["IP", "Dev", "VPI", "VCI", "State"];

/// A single parsed row from a Classical IP over ATM (CLIP) table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtmClipEntry<'a> {
    pub ip: &'a str,
    pub dev: &'a str,
    pub vpi: u16,
    pub vci: u16,
    pub state: &'a str,
}

/// Validated zero-allocation view over the body of a CLIP table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtmClipTable<'a> {
    body: &'a str,
}

/// Streaming row iterator over an [`AtmClipTable`].
#[derive(Debug, Clone, Copy)]
pub struct AtmClipIter<'a> {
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

fn parse_u16(tok: &str) -> Result<u16, Errno> {
    if tok.is_empty() {
        return Err(Errno::Einval);
    }
    let mut val = 0u16;
    for b in tok.bytes() {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = u16::from(b.wrapping_sub(b'0'));
        val = val
            .checked_mul(10)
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

/// Validates the CLIP header line (`IP Dev VPI VCI State`), skipping leading
/// blank lines, and returns the remaining body slice.
pub fn parse_header(input: &str) -> Result<&str, Errno> {
    let mut rest = input;
    loop {
        if rest.is_empty() {
            return Err(Errno::Einval);
        }
        let (line, next) = split_line(rest);
        if line.trim_ascii().is_empty() {
            rest = next;
            continue;
        }
        let mut cols = line.split_ascii_whitespace();
        for expected in EXPECTED_HEADER {
            match cols.next() {
                Some(got) if got == expected => {}
                _ => return Err(Errno::Einval),
            }
        }
        if cols.next().is_some() {
            return Err(Errno::Einval);
        }
        return Ok(next);
    }
}

/// Parses a single CLIP data row.
pub fn parse_row(line: &str) -> Result<AtmClipEntry<'_>, Errno> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);

    let (ip, r) = take_ws_token(line).ok_or(Errno::Einval)?;
    let (dev, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (vpi_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (vci_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (state, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if !r.trim_ascii().is_empty() {
        return Err(Errno::Einval);
    }

    Ok(AtmClipEntry {
        ip,
        dev,
        vpi: parse_u16(vpi_tok)?,
        vci: parse_u16(vci_tok)?,
        state,
    })
}

/// Parses the next non-blank row from the body slice returned by [`parse_header`].
pub fn next_entry(mut rest: &str) -> Result<Option<(AtmClipEntry<'_>, &str)>, Errno> {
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

impl<'a> AtmClipTable<'a> {
    /// Validates the header and returns a table view over the remaining rows.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let body = parse_header(input)?;
        Ok(Self { body })
    }

    /// Returns a streaming iterator over the rows in the table.
    pub const fn iter(&self) -> AtmClipIter<'a> {
        AtmClipIter { rest: self.body }
    }

    /// Looks up the first entry matching `ip`.
    pub fn find_by_ip(&self, ip: &str) -> Result<Option<AtmClipEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.ip == ip {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry matching `dev`.
    pub fn find_by_dev(&self, dev: &str) -> Result<Option<AtmClipEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.dev == dev {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry matching `(vpi, vci)`.
    pub fn find_by_vpi_vci(&self, vpi: u16, vci: u16) -> Result<Option<AtmClipEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.vpi == vpi && entry.vci == vci {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Counts valid CLIP entries in the table (propagating any parse error).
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

impl<'a> Iterator for AtmClipIter<'a> {
    type Item = Result<AtmClipEntry<'a>, Errno>;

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