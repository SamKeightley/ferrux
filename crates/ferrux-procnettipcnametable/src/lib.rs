//! Deterministic, zero-allocation Linux TIPC name table parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const EXPECTED_HEADER: [&str; 6] = ["Type", "Lower", "Upper", "Scope", "Port", "Node"];

/// A single parsed row from a TIPC name table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipcNameEntry<'a> {
    pub svc_type: u32,
    pub lower: u32,
    pub upper: u32,
    pub scope: &'a str,
    pub port: u32,
    pub node: &'a str,
}

/// Validated zero-allocation view over the body of a TIPC name table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipcNameTable<'a> {
    body: &'a str,
}

/// Streaming row iterator over a [`TipcNameTable`].
#[derive(Debug, Clone, Copy)]
pub struct TipcNameIter<'a> {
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

/// Validates the TIPC name table header line (`Type Lower Upper Scope Port Node`),
/// skipping leading blank lines, and returns the remaining body slice.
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

/// Parses a single TIPC name table data row, rejecting `lower > upper`.
pub fn parse_row(line: &str) -> Result<TipcNameEntry<'_>, Errno> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);

    let (type_tok, r) = take_ws_token(line).ok_or(Errno::Einval)?;
    let (lower_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (upper_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (scope, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (port_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (node, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if !r.trim_ascii().is_empty() {
        return Err(Errno::Einval);
    }

    let svc_type = parse_u32(type_tok)?;
    let lower = parse_u32(lower_tok)?;
    let upper = parse_u32(upper_tok)?;
    if lower > upper {
        return Err(Errno::Einval);
    }
    let port = parse_u32(port_tok)?;

    Ok(TipcNameEntry {
        svc_type,
        lower,
        upper,
        scope,
        port,
        node,
    })
}

/// Parses the next non-blank row from the body slice returned by [`parse_header`].
pub fn next_entry(mut rest: &str) -> Result<Option<(TipcNameEntry<'_>, &str)>, Errno> {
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

impl<'a> TipcNameTable<'a> {
    /// Validates the header and returns a table view over the remaining rows.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let body = parse_header(input)?;
        Ok(Self { body })
    }

    /// Returns a streaming iterator over the rows in the table.
    pub const fn iter(&self) -> TipcNameIter<'a> {
        TipcNameIter { rest: self.body }
    }

    /// Looks up the first entry matching `svc_type`.
    pub fn find_by_type(&self, svc_type: u32) -> Result<Option<TipcNameEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.svc_type == svc_type {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry matching `(svc_type, instance)` where
    /// `entry.lower <= instance <= entry.upper`.
    pub fn find_by_instance(
        &self,
        svc_type: u32,
        instance: u32,
    ) -> Result<Option<TipcNameEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.svc_type == svc_type && entry.lower <= instance && instance <= entry.upper {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Counts valid name table entries (propagating any parse error).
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

impl<'a> Iterator for TipcNameIter<'a> {
    type Item = Result<TipcNameEntry<'a>, Errno>;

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
