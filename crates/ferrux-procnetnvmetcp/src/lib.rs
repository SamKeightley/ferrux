//! Deterministic, zero-allocation Linux NVMe-oF TCP controller/connection
//! table parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const OPTIONAL_HEADER: [&str; 6] = ["Ctrl", "TrAddr", "TrSvcID", "SubNQN", "State", "Queues"];

/// A single parsed Linux NVMe-oF TCP controller entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeTcpEntry<'a> {
    pub ctrl_id: &'a str,
    pub traddr: &'a str,
    pub trsvcid: u16,
    pub subnqn: &'a str,
    pub state: &'a str,
    pub queue_count: u32,
}

/// Validated zero-allocation view over the body of an NVMe-oF TCP table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeTcpTable<'a> {
    body: &'a str,
}

/// Streaming row iterator over an [`NvmeTcpTable`].
#[derive(Debug, Clone, Copy)]
pub struct NvmeTcpIter<'a> {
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

fn parse_u16(tok: &str) -> Result<u16, Errno> {
    let val = parse_u32(tok)?;
    u16::try_from(val).map_err(|_| Errno::Einval)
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

/// Skips leading blank lines and an optional `Ctrl TrAddr TrSvcID SubNQN State Queues`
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

/// Parses a single NVMe-oF TCP row
/// (`ctrl_id traddr trsvcid subnqn state queue_count`).
pub fn parse_row(line: &str) -> Result<NvmeTcpEntry<'_>, Errno> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);

    let (ctrl_id, r) = take_ws_token(line).ok_or(Errno::Einval)?;
    if ctrl_id.is_empty() {
        return Err(Errno::Einval);
    }
    let (traddr, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if traddr.is_empty() {
        return Err(Errno::Einval);
    }
    let (trsvcid_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (subnqn, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if subnqn.is_empty() {
        return Err(Errno::Einval);
    }
    let (state, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if state.is_empty() {
        return Err(Errno::Einval);
    }
    let (queue_count_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if !r.trim_ascii().is_empty() {
        return Err(Errno::Einval);
    }

    Ok(NvmeTcpEntry {
        ctrl_id,
        traddr,
        trsvcid: parse_u16(trsvcid_tok)?,
        subnqn,
        state,
        queue_count: parse_u32(queue_count_tok)?,
    })
}

/// Parses the next non-blank row from the body slice.
pub fn next_entry(mut rest: &str) -> Result<Option<(NvmeTcpEntry<'_>, &str)>, Errno> {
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

impl<'a> NvmeTcpTable<'a> {
    /// Creates a table view, skipping leading blank lines and an optional
    /// header line.
    pub fn parse(input: &'a str) -> Self {
        Self {
            body: skip_optional_header(input),
        }
    }

    /// Returns a streaming iterator over the rows in the table.
    pub const fn iter(&self) -> NvmeTcpIter<'a> {
        NvmeTcpIter { rest: self.body }
    }

    /// Looks up the first entry matching `ctrl_id`.
    pub fn find_by_ctrl_id(&self, ctrl_id: &str) -> Result<Option<NvmeTcpEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.ctrl_id == ctrl_id {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry matching `traddr`.
    pub fn find_by_traddr(&self, traddr: &str) -> Result<Option<NvmeTcpEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.traddr == traddr {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first entry matching `subnqn`.
    pub fn find_by_subnqn(&self, subnqn: &str) -> Result<Option<NvmeTcpEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.subnqn == subnqn {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Counts valid controller entries in the table (propagating any parse error).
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

impl<'a> Iterator for NvmeTcpIter<'a> {
    type Item = Result<NvmeTcpEntry<'a>, Errno>;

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
