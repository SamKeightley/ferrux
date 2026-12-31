//! Deterministic, zero-allocation POSIX/glibc `/etc/nsswitch.conf` parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single parsed `/etc/nsswitch.conf` database entry borrowing slices from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NssEntry<'a> {
    /// Database name (e.g. `passwd`, `hosts`, `group`).
    pub database: &'a [u8],
    /// Raw trimmed sources specification following `:`.
    pub sources: &'a [u8],
}

/// A single service source entry with an optional bracketed action override expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NssSource<'a> {
    /// Service module name (e.g. `files`, `dns`, `sss`).
    pub name: &'a [u8],
    /// Optional contents of a trailing `[...]` action override block (excluding brackets).
    pub action: Option<&'a [u8]>,
}

/// A single `STATUS=ACTION` (or `!STATUS=ACTION`) rule inside a bracketed action override.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NssAction<'a> {
    /// Whether the status was negated with a leading `!`.
    pub negated: bool,
    /// Status keyword (e.g. `SUCCESS`, `NOTFOUND`, `UNAVAIL`, `TRYAGAIN`).
    pub status: &'a [u8],
    /// Action keyword (e.g. `return`, `continue`, `merge`).
    pub action: &'a [u8],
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

/// Scans the next `/etc/nsswitch.conf` database entry from `buf`.
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comments, strips inline `#` comments,
/// and requires `database: [sources...]`. Returns `Ok(None)` at EOF and [`Errno::Einval`] on
/// missing `:`, empty database name, or whitespace inside the database name.
pub fn next_entry(buf: &[u8]) -> Result<Option<(NssEntry<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (raw_line, next) = split_line(rest);
        rest = next;

        let line = trim_ws(strip_comment(raw_line));
        if line.is_empty() {
            continue;
        }

        let colon = line.iter().position(|&b| b == b':').ok_or(Errno::Einval)?;
        let database = trim_ws(line.get(..colon).ok_or(Errno::Einval)?);
        if database.is_empty() || database.iter().any(|&b| is_ws(b)) {
            return Err(Errno::Einval);
        }
        let after_colon = colon.checked_add(1).ok_or(Errno::Einval)?;
        let sources = trim_ws(line.get(after_colon..).ok_or(Errno::Einval)?);

        return Ok(Some((NssEntry { database, sources }, rest)));
    }
    Ok(None)
}

/// Looks up the raw `sources` specification for `database` (case-insensitive match).
pub fn lookup_database<'a>(buf: &'a [u8], database: &[u8]) -> Result<Option<&'a [u8]>, Errno> {
    let mut rest = buf;
    while let Some((entry, next)) = next_entry(rest)? {
        rest = next;
        if entry.database.eq_ignore_ascii_case(database) {
            return Ok(Some(entry.sources));
        }
    }
    Ok(None)
}

/// Parses the next service source and optional bracketed `[...]` action override from `sources`.
///
/// Rejects leading `[` with no service name, unclosed `[`, empty `[]`, or stray `]` with
/// [`Errno::Einval`].
pub fn next_source(sources: &[u8]) -> Result<Option<(NssSource<'_>, &[u8])>, Errno> {
    let trimmed = trim_ws(sources);
    if trimmed.is_empty() {
        return Ok(None);
    }

    if trimmed.starts_with(b"[") || trimmed.starts_with(b"]") {
        return Err(Errno::Einval);
    }

    let name_end = trimmed
        .iter()
        .position(|&b| is_ws(b) || b == b'[' || b == b']')
        .unwrap_or(trimmed.len());
    let name = trimmed.get(..name_end).ok_or(Errno::Einval)?;
    if name.is_empty() {
        return Err(Errno::Einval);
    }
    let after_name = trim_ws(trimmed.get(name_end..).unwrap_or(&[]));

    if let Some(after_open) = after_name.strip_prefix(b"[") {
        let close = after_open
            .iter()
            .position(|&b| b == b']')
            .ok_or(Errno::Einval)?;
        let inner = trim_ws(after_open.get(..close).ok_or(Errno::Einval)?);
        if inner.is_empty() {
            return Err(Errno::Einval);
        }
        let after_close = close.checked_add(1).ok_or(Errno::Einval)?;
        let rest = trim_ws(after_open.get(after_close..).ok_or(Errno::Einval)?);
        Ok(Some((
            NssSource {
                name,
                action: Some(inner),
            },
            rest,
        )))
    } else if after_name.starts_with(b"]") {
        Err(Errno::Einval)
    } else {
        Ok(Some((NssSource { name, action: None }, after_name)))
    }
}

/// Parses the next `STATUS=ACTION` (or `!STATUS=ACTION`) item from a bracketed action expression.
pub fn next_action(action_expr: &[u8]) -> Result<Option<(NssAction<'_>, &[u8])>, Errno> {
    let Some((tok, rest)) = split_token(action_expr) else {
        return Ok(None);
    };
    let (negated, pair) = match tok.strip_prefix(b"!") {
        Some(stripped) => (true, stripped),
        None => (false, tok),
    };
    let eq = pair.iter().position(|&b| b == b'=').ok_or(Errno::Einval)?;
    let status = pair.get(..eq).ok_or(Errno::Einval)?;
    let after_eq = eq.checked_add(1).ok_or(Errno::Einval)?;
    let action = pair.get(after_eq..).ok_or(Errno::Einval)?;
    if status.is_empty() || action.is_empty() {
        return Err(Errno::Einval);
    }
    Ok(Some((
        NssAction {
            negated,
            status,
            action,
        },
        rest,
    )))
}
