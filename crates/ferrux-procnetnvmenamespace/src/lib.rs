//! Deterministic, zero-allocation Linux NVMe namespace/path table
//! parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const OPTIONAL_HEADER: [&str; 6] = ["Ctrl", "NSID", "Dev", "NGUID", "ANAGroup", "State"];

/// A single parsed Linux NVMe namespace/path entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeNamespaceEntry<'a> {
    pub ctrl_id: &'a str,
    pub nsid: u32,
    pub dev: &'a str,
    pub nguid: &'a str,
    pub ana_group: u32,
    pub state: &'a str,
}

/// Validated zero-allocation view over the body of an NVMe namespace table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeNamespaceTable<'a> {
    body: &'a str,
}

/// Streaming row iterator over an [`NvmeNamespaceTable`].
#[derive(Debug, Clone, Copy)]
pub struct NvmeNamespaceIter<'a> {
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

fn parse_u32(tok: &str) -> Result<u32, Errno> {
    if tok.is_empty() {
        return Err(Errno::Einval);
    }
    let mut val = 0u32;
    for b in tok.bytes() {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = u32::from(b.wrapping_sub(b'0'));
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

/// Skips leading blank lines and an optional `Ctrl NSID Dev NGUID ANAGroup State`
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

/// Parses a single NVMe namespace row
/// (`ctrl_id nsid dev nguid ana_group state`).
pub fn parse_row(line: &str) -> Result<NvmeNamespaceEntry<'_>, Errno> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);

    let (ctrl_id, r) = take_ws_token(line).ok_or(Errno::Einval)?;
    if ctrl_id.is_empty() {
        return Err(Errno::Einval);
    }
    let (nsid_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (dev, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if dev.is_empty() {
        return Err(Errno::Einval);
    }
    let (nguid, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if nguid.is_empty() {
        return Err(Errno::Einval);
    }
    let (ana_group_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (state, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if state.is_empty() || !r.trim_ascii().is_empty() {
        return Err(Errno::Einval);
    }

    Ok(NvmeNamespaceEntry {
        ctrl_id,
        nsid: parse_u32(nsid_tok)?,
        dev,
        nguid,
        ana_group: parse_u32(ana_group_tok)?,
        state,
    })
}

/// Parses the next non-blank row from the body slice.
pub fn next_entry(mut rest: &str) -> Result<Option<(NvmeNamespaceEntry<'_>, &str)>, Errno> {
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

impl<'a> NvmeNamespaceTable<'a> {
    /// Creates a table view, skipping leading blank lines and an optional
    /// header line.
    pub fn parse(input: &'a str) -> Self {
        Self {
            body: skip_optional_header(input),
        }
    }

    /// Returns a streaming iterator over the rows in the table.
    pub const fn iter(&self) -> NvmeNamespaceIter<'a> {
        NvmeNamespaceIter { rest: self.body }
    }

    /// Looks up the first entry matching `ctrl_id`.
    pub fn find_by_ctrl_id(&self, ctrl_id: &str) -> Result<Option<NvmeNamespaceEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.ctrl_id == ctrl_id {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry matching `nsid`.
    pub fn find_by_nsid(&self, nsid: u32) -> Result<Option<NvmeNamespaceEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.nsid == nsid {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry matching `nguid`.
    pub fn find_by_nguid(&self, nguid: &str) -> Result<Option<NvmeNamespaceEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.nguid == nguid {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Counts valid namespace entries in the table (propagating any parse error).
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

impl<'a> Iterator for NvmeNamespaceIter<'a> {
    type Item = Result<NvmeNamespaceEntry<'a>, Errno>;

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
