//! Deterministic, zero-allocation POSIX `/etc/services` network service table parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single parsed `/etc/services` entry borrowing slices directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceEntry<'a> {
    /// Canonical service name.
    pub name: &'a [u8],
    /// Port number (`0..=65535`).
    pub port: u16,
    /// Transport protocol name (e.g. `tcp`, `udp`).
    pub proto: &'a [u8],
    /// Remaining whitespace-separated alias tokens slice (empty if none).
    pub aliases: &'a [u8],
}

fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if is_ws(first) {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if is_ws(last) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn split_line(buf: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 0usize;
    while let Some(&b) = buf.get(i) {
        if b == b'\n' {
            let line = buf.get(..i).unwrap_or(buf);
            let next = i.checked_add(1).and_then(|n| buf.get(n..)).unwrap_or(&[]);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            return (line, next);
        }
        i = match i.checked_add(1) {
            Some(n) => n,
            None => break,
        };
    }
    let line = buf.strip_suffix(b"\r").unwrap_or(buf);
    (line, &[])
}

fn strip_comment(line: &[u8]) -> &[u8] {
    match line.iter().position(|&b| b == b'#') {
        Some(idx) => line.get(..idx).unwrap_or(line),
        None => line,
    }
}

fn split_token(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let trimmed = trim_ws(s);
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed
        .iter()
        .position(|&b| is_ws(b))
        .unwrap_or(trimmed.len());
    let tok = trimmed.get(..end)?;
    let rest = trim_ws(trimmed.get(end..).unwrap_or(&[]));
    Some((tok, rest))
}

fn parse_u16_digits(s: &[u8]) -> Result<u16, Errno> {
    if s.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc = 0u16;
    for &b in s {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = u16::from(b.checked_sub(b'0').ok_or(Errno::Einval)?);
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(Errno::Einval)?;
    }
    Ok(acc)
}

/// Scans the next `/etc/services` entry from `buf`.
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comments, strips inline `#` comments,
/// and parses `<name> <port>/<proto> [aliases...]`. Returns `Ok(None)` at EOF and
/// [`Errno::Einval`] on missing fields, missing `/`, empty `name`/`proto`, or invalid/overflowing
/// `port`.
pub fn next_service(buf: &[u8]) -> Result<Option<(ServiceEntry<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (raw_line, next) = split_line(rest);
        rest = next;

        let line = trim_ws(strip_comment(raw_line));
        if line.is_empty() {
            continue;
        }

        let (name, after_name) = split_token(line).ok_or(Errno::Einval)?;
        let (port_proto, aliases) = split_token(after_name).ok_or(Errno::Einval)?;
        let slash = port_proto
            .iter()
            .position(|&b| b == b'/')
            .ok_or(Errno::Einval)?;
        let port_raw = port_proto.get(..slash).ok_or(Errno::Einval)?;
        let after_slash = slash.checked_add(1).ok_or(Errno::Einval)?;
        let proto = port_proto.get(after_slash..).ok_or(Errno::Einval)?;
        if name.is_empty() || proto.is_empty() {
            return Err(Errno::Einval);
        }
        let port = parse_u16_digits(port_raw)?;

        return Ok(Some((
            ServiceEntry {
                name,
                port,
                proto,
                aliases,
            },
            rest,
        )));
    }
    Ok(None)
}

/// Looks up a port number by service `name` (or alias) and `proto`, matching case-insensitively.
pub fn lookup_by_name(buf: &[u8], name: &[u8], proto: &[u8]) -> Result<Option<u16>, Errno> {
    let mut rest = buf;
    while let Some((entry, next)) = next_service(rest)? {
        rest = next;
        if !entry.proto.eq_ignore_ascii_case(proto) {
            continue;
        }
        if entry.name.eq_ignore_ascii_case(name) {
            return Ok(Some(entry.port));
        }
        let mut alias_rest = entry.aliases;
        while let Some((alias, after_alias)) = split_token(alias_rest) {
            if alias.eq_ignore_ascii_case(name) {
                return Ok(Some(entry.port));
            }
            alias_rest = after_alias;
        }
    }
    Ok(None)
}

/// Looks up the canonical service name for a given `(port, proto)` pair (case-insensitive `proto`).
pub fn lookup_by_port<'a>(buf: &'a [u8], port: u16, proto: &[u8]) -> Result<Option<&'a [u8]>, Errno> {
    let mut rest = buf;
    while let Some((entry, next)) = next_service(rest)? {
        rest = next;
        if entry.port == port && entry.proto.eq_ignore_ascii_case(proto) {
            return Ok(Some(entry.name));
        }
    }
    Ok(None)
}
