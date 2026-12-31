//! Deterministic, zero-allocation Linux InfiniBand verbs/device table
//! parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const OPTIONAL_HEADER: [&str; 6] = ["Dev", "NodeGUID", "FWVer", "HCAType", "MaxQP", "MaxCQ"];

/// A single parsed Linux InfiniBand verbs/device entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IbVerbsEntry<'a> {
    pub dev: &'a str,
    pub node_guid: &'a str,
    pub fw_ver: &'a str,
    pub hca_type: &'a str,
    pub max_qp: u32,
    pub max_cq: u32,
}

/// Validated zero-allocation view over the body of an InfiniBand verbs table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IbVerbsTable<'a> {
    body: &'a str,
}

/// Streaming row iterator over an [`IbVerbsTable`].
#[derive(Debug, Clone, Copy)]
pub struct IbVerbsIter<'a> {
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

/// Skips leading blank lines and an optional `Dev NodeGUID FWVer HCAType MaxQP MaxCQ`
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

/// Parses a single InfiniBand verbs row
/// (`dev node_guid fw_ver hca_type max_qp max_cq`).
pub fn parse_row(line: &str) -> Result<IbVerbsEntry<'_>, Errno> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);

    let (dev, r) = take_ws_token(line).ok_or(Errno::Einval)?;
    if dev.is_empty() {
        return Err(Errno::Einval);
    }
    let (node_guid, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if node_guid.is_empty() {
        return Err(Errno::Einval);
    }
    let (fw_ver, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if fw_ver.is_empty() {
        return Err(Errno::Einval);
    }
    let (hca_type, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if hca_type.is_empty() {
        return Err(Errno::Einval);
    }
    let (max_qp_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (max_cq_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if !r.trim_ascii().is_empty() {
        return Err(Errno::Einval);
    }

    Ok(IbVerbsEntry {
        dev,
        node_guid,
        fw_ver,
        hca_type,
        max_qp: parse_u32(max_qp_tok)?,
        max_cq: parse_u32(max_cq_tok)?,
    })
}

/// Parses the next non-blank row from the body slice.
pub fn next_entry(mut rest: &str) -> Result<Option<(IbVerbsEntry<'_>, &str)>, Errno> {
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

impl<'a> IbVerbsTable<'a> {
    /// Creates a table view, skipping leading blank lines and an optional
    /// header line.
    pub fn parse(input: &'a str) -> Self {
        Self {
            body: skip_optional_header(input),
        }
    }

    /// Returns a streaming iterator over the rows in the table.
    pub const fn iter(&self) -> IbVerbsIter<'a> {
        IbVerbsIter { rest: self.body }
    }

    /// Looks up the first entry matching `dev`.
    pub fn find_by_dev(&self, dev: &str) -> Result<Option<IbVerbsEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.dev == dev {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry matching `node_guid`.
    pub fn find_by_node_guid(&self, node_guid: &str) -> Result<Option<IbVerbsEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.node_guid == node_guid {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry matching `hca_type`.
    pub fn find_by_hca_type(&self, hca_type: &str) -> Result<Option<IbVerbsEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.hca_type == hca_type {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Counts valid device entries in the table (propagating any parse error).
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

impl<'a> Iterator for IbVerbsIter<'a> {
    type Item = Result<IbVerbsEntry<'a>, Errno>;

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
