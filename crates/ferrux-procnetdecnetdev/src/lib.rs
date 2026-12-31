//! Deterministic, zero-allocation Linux `/proc/net/decnet_dev` DECnet device
//! table parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const EXPECTED_HEADER: [&str; 8] = [
    "Name", "Flags", "T1Timer1", "T1Timer2", "T2Timer1", "T2Timer2", "T3Timer1", "T3Timer2",
];

/// A single parsed row from `/proc/net/decnet_dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecnetDevEntry<'a> {
    pub name: &'a str,
    pub flags: &'a str,
    pub t1_timer1: u32,
    pub t1_timer2: u32,
    pub t2_timer1: u32,
    pub t2_timer2: u32,
    pub t3_timer1: u32,
    pub t3_timer2: u32,
    /// Optional trailing router/priority fields trimmed from the end of the line.
    pub extra: &'a str,
}

/// Validated zero-allocation view over the body of `/proc/net/decnet_dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecnetDevTable<'a> {
    body: &'a str,
}

/// Streaming row iterator over a [`DecnetDevTable`].
#[derive(Debug, Clone, Copy)]
pub struct DecnetDevIter<'a> {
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

/// Validates the `/proc/net/decnet_dev` header line (skipping leading blank
/// lines) and returns the remaining body slice.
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

/// Parses a single `/proc/net/decnet_dev` data row.
pub fn parse_row(line: &str) -> Result<DecnetDevEntry<'_>, Errno> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);

    let (name, r) = take_ws_token(line).ok_or(Errno::Einval)?;
    let (flags, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (t1_1_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (t1_2_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (t2_1_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (t2_2_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (t3_1_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (t3_2_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;

    Ok(DecnetDevEntry {
        name,
        flags,
        t1_timer1: parse_u32(t1_1_tok)?,
        t1_timer2: parse_u32(t1_2_tok)?,
        t2_timer1: parse_u32(t2_1_tok)?,
        t2_timer2: parse_u32(t2_2_tok)?,
        t3_timer1: parse_u32(t3_1_tok)?,
        t3_timer2: parse_u32(t3_2_tok)?,
        extra: r.trim_ascii(),
    })
}

/// Parses the next non-blank row from the body slice returned by [`parse_header`].
pub fn next_entry(mut rest: &str) -> Result<Option<(DecnetDevEntry<'_>, &str)>, Errno> {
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

impl<'a> DecnetDevTable<'a> {
    /// Validates the header and returns a table view over the remaining rows.
    pub fn parse(input: &'a str) -> Result<Self, Errno> {
        let body = parse_header(input)?;
        Ok(Self { body })
    }

    /// Returns a streaming iterator over the rows in the table.
    pub const fn iter(&self) -> DecnetDevIter<'a> {
        DecnetDevIter { rest: self.body }
    }

    /// Looks up a DECnet device entry by exact interface `name`.
    pub fn find_by_name(&self, name: &str) -> Result<Option<DecnetDevEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.name == name {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Counts valid device rows in the table (propagating any parse error).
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

impl<'a> Iterator for DecnetDevIter<'a> {
    type Item = Result<DecnetDevEntry<'a>, Errno>;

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