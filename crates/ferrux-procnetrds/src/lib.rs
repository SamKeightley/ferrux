//! Deterministic, zero-allocation Linux RDS socket table parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const OPTIONAL_HEADER: [&str; 5] = ["Local", "Remote", "Snd-Q", "Rcv-Q", "Inode"];

/// A single parsed Linux RDS socket entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdsSocketEntry<'a> {
    pub local_addr: &'a str,
    pub local_port: u16,
    pub remote_addr: &'a str,
    pub remote_port: u16,
    pub snd_q: u32,
    pub rcv_q: u32,
    pub inode: u64,
}

/// Validated zero-allocation view over the body of an RDS socket table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdsSocketTable<'a> {
    body: &'a str,
}

/// Streaming row iterator over an [`RdsSocketTable`].
#[derive(Debug, Clone, Copy)]
pub struct RdsSocketIter<'a> {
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

fn parse_u32(tok: &str) -> Result<u32, Errno> {
    let val = parse_u64(tok)?;
    u32::try_from(val).map_err(|_| Errno::Einval)
}

fn parse_u16(tok: &str) -> Result<u16, Errno> {
    let val = parse_u64(tok)?;
    u16::try_from(val).map_err(|_| Errno::Einval)
}

fn parse_addr_port(tok: &str) -> Result<(&str, u16), Errno> {
    let (addr, port_tok) = tok.rsplit_once(':').ok_or(Errno::Einval)?;
    if addr.is_empty() {
        return Err(Errno::Einval);
    }
    let port = parse_u16(port_tok)?;
    Ok((addr, port))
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

/// Skips leading blank lines and an optional `Local Remote Snd-Q Rcv-Q Inode`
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

/// Parses a single RDS socket row
/// (`local_addr:local_port remote_addr:remote_port snd_q rcv_q inode`).
pub fn parse_row(line: &str) -> Result<RdsSocketEntry<'_>, Errno> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);

    let (local_tok, r) = take_ws_token(line).ok_or(Errno::Einval)?;
    let (remote_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (snd_q_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (rcv_q_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    let (inode_tok, r) = take_ws_token(r).ok_or(Errno::Einval)?;
    if !r.trim_ascii().is_empty() {
        return Err(Errno::Einval);
    }

    let (local_addr, local_port) = parse_addr_port(local_tok)?;
    let (remote_addr, remote_port) = parse_addr_port(remote_tok)?;

    Ok(RdsSocketEntry {
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        snd_q: parse_u32(snd_q_tok)?,
        rcv_q: parse_u32(rcv_q_tok)?,
        inode: parse_u64(inode_tok)?,
    })
}

/// Parses the next non-blank row from the body slice.
pub fn next_entry(mut rest: &str) -> Result<Option<(RdsSocketEntry<'_>, &str)>, Errno> {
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

impl<'a> RdsSocketTable<'a> {
    /// Creates a table view, skipping leading blank lines and an optional
    /// header line.
    pub fn parse(input: &'a str) -> Self {
        Self {
            body: skip_optional_header(input),
        }
    }

    /// Returns a streaming iterator over the rows in the table.
    pub const fn iter(&self) -> RdsSocketIter<'a> {
        RdsSocketIter { rest: self.body }
    }

    /// Looks up the first socket entry matching `local_port`.
    pub fn find_by_local_port(&self, local_port: u16) -> Result<Option<RdsSocketEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.local_port == local_port {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first socket entry matching `inode`.
    pub fn find_by_inode(&self, inode: u64) -> Result<Option<RdsSocketEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.inode == inode {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Looks up the first socket entry matching `local_addr`.
    pub fn find_by_local_addr(&self, local_addr: &str) -> Result<Option<RdsSocketEntry<'a>>, Errno> {
        let mut rest = self.body;
        while let Some((entry, next)) = next_entry(rest)? {
            if entry.local_addr == local_addr {
                return Ok(Some(entry));
            }
            rest = next;
        }
        Ok(None)
    }

    /// Counts valid socket entries in the table (propagating any parse error).
    pub fn count(&self) -> Result<usize, Errno> {
        let mut rest = self.body;
        let mut total = 0usize;
        while let Some((_, next)) = next_entry(rest)? {
            total = total.checked_add(1).ok_or(Errno::Einval)?;
            rest = next;
        }
        Ok(total)
    }

    /// Returns the saturating sum of `snd_q` across all rows.
    pub fn total_snd_q(&self) -> Result<u64, Errno> {
        let mut rest = self.body;
        let mut total = 0u64;
        while let Some((entry, next)) = next_entry(rest)? {
            total = total.saturating_add(u64::from(entry.snd_q));
            rest = next;
        }
        Ok(total)
    }

    /// Returns the saturating sum of `rcv_q` across all rows.
    pub fn total_rcv_q(&self) -> Result<u64, Errno> {
        let mut rest = self.body;
        let mut total = 0u64;
        while let Some((entry, next)) = next_entry(rest)? {
            total = total.saturating_add(u64::from(entry.rcv_q));
            rest = next;
        }
        Ok(total)
    }
}

impl<'a> Iterator for RdsSocketIter<'a> {
    type Item = Result<RdsSocketEntry<'a>, Errno>;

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
