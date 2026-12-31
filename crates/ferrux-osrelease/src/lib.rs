//! Deterministic, zero-allocation freedesktop `/etc/os-release` parser and lookup crate.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Quoting style used for an `/etc/os-release` entry value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuoteKind {
    /// Unquoted value.
    None,
    /// Single-quoted literal value (`'...'`).
    Single,
    /// Double-quoted value (`"..."`) which may contain `\"`, `\\`, `\$`, or `` \` `` escapes.
    Double,
}

/// A single parsed `KEY=VALUE` entry borrowing slices from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsReleaseEntry<'a> {
    /// Variable name (`[A-Za-z_][A-Za-z0-9_]*`).
    pub key: &'a [u8],
    /// Value slice with outer matching quotes stripped (raw escapes preserved).
    pub value: &'a [u8],
    /// Quoting style observed on the value.
    pub quote: QuoteKind,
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

fn is_valid_key(key: &[u8]) -> bool {
    let Some((&first, rest)) = key.split_first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    rest.iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_value(raw: &[u8]) -> Result<(&[u8], QuoteKind), Errno> {
    if let Some(after_open) = raw.strip_prefix(b"'") {
        let close = after_open
            .iter()
            .position(|&b| b == b'\'')
            .ok_or(Errno::Einval)?;
        let val = after_open.get(..close).ok_or(Errno::Einval)?;
        let after_close = close.checked_add(1).ok_or(Errno::Einval)?;
        let trailing = trim_ws(after_open.get(after_close..).unwrap_or(&[]));
        if !trailing.is_empty() {
            return Err(Errno::Einval);
        }
        Ok((val, QuoteKind::Single))
    } else if let Some(after_open) = raw.strip_prefix(b"\"") {
        let mut i = 0usize;
        while let Some(&b) = after_open.get(i) {
            if b == b'\\' {
                i = i.checked_add(2).ok_or(Errno::Einval)?;
            } else if b == b'"' {
                let val = after_open.get(..i).ok_or(Errno::Einval)?;
                let after_close = i.checked_add(1).ok_or(Errno::Einval)?;
                let trailing = trim_ws(after_open.get(after_close..).unwrap_or(&[]));
                if !trailing.is_empty() {
                    return Err(Errno::Einval);
                }
                return Ok((val, QuoteKind::Double));
            } else {
                i = i.checked_add(1).ok_or(Errno::Einval)?;
            }
        }
        Err(Errno::Einval)
    } else {
        Ok((raw, QuoteKind::None))
    }
}

/// Scans the next `/etc/os-release` entry from `buf`.
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comments, returns `Ok(None)` at EOF, and
/// rejects missing `=`, invalid keys, unclosed quotes, or trailing characters after a closing
/// quote with [`Errno::Einval`].
pub fn next_entry(buf: &[u8]) -> Result<Option<(OsReleaseEntry<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (raw_line, next) = split_line(rest);
        rest = next;

        let line = trim_ws(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }

        let eq = line.iter().position(|&b| b == b'=').ok_or(Errno::Einval)?;
        let key = line.get(..eq).ok_or(Errno::Einval)?;
        if !is_valid_key(key) {
            return Err(Errno::Einval);
        }
        let after_eq = eq.checked_add(1).ok_or(Errno::Einval)?;
        let raw_val = line.get(after_eq..).ok_or(Errno::Einval)?;
        let (value, quote) = parse_value(raw_val)?;

        return Ok(Some((OsReleaseEntry { key, value, quote }, rest)));
    }
    Ok(None)
}

/// Decodes double-quoted `/etc/os-release` escapes (`\"`, `\\`, `\$`, `` \` ``) into `out`.
///
/// Returns the number of bytes written, or [`Errno::Einval`] on invalid/trailing escapes or
/// insufficient buffer space.
pub fn unescape_double_quoted(input: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let mut i = 0usize;
    let mut o = 0usize;

    while let Some(&b) = input.get(i) {
        let ch = if b == b'\\' {
            let next_i = i.checked_add(1).ok_or(Errno::Einval)?;
            let esc = *input.get(next_i).ok_or(Errno::Einval)?;
            if esc == b'"' || esc == b'\\' || esc == b'$' || esc == b'`' {
                i = i.checked_add(2).ok_or(Errno::Einval)?;
                esc
            } else {
                return Err(Errno::Einval);
            }
        } else {
            i = i.checked_add(1).ok_or(Errno::Einval)?;
            b
        };

        let slot = out.get_mut(o).ok_or(Errno::Einval)?;
        *slot = ch;
        o = o.checked_add(1).ok_or(Errno::Einval)?;
    }

    Ok(o)
}

/// Looks up the first entry matching `key` (exact ASCII match).
pub fn lookup<'a>(buf: &'a [u8], key: &[u8]) -> Result<Option<OsReleaseEntry<'a>>, Errno> {
    let mut rest = buf;
    while let Some((entry, next)) = next_entry(rest)? {
        rest = next;
        if entry.key == key {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

/// Looks up the unquoted value slice for `key`.
pub fn lookup_value<'a>(buf: &'a [u8], key: &[u8]) -> Result<Option<&'a [u8]>, Errno> {
    Ok(lookup(buf, key)?.map(|e| e.value))
}

/// Looks up `ID`.
pub fn id(buf: &[u8]) -> Result<Option<&[u8]>, Errno> {
    lookup_value(buf, b"ID")
}

/// Looks up `NAME`.
pub fn name(buf: &[u8]) -> Result<Option<&[u8]>, Errno> {
    lookup_value(buf, b"NAME")
}

/// Looks up `VERSION_ID`.
pub fn version_id(buf: &[u8]) -> Result<Option<&[u8]>, Errno> {
    lookup_value(buf, b"VERSION_ID")
}

/// Looks up `PRETTY_NAME`.
pub fn pretty_name(buf: &[u8]) -> Result<Option<&[u8]>, Errno> {
    lookup_value(buf, b"PRETTY_NAME")
}

/// Looks up `ID_LIKE`.
pub fn id_like(buf: &[u8]) -> Result<Option<&[u8]>, Errno> {
    lookup_value(buf, b"ID_LIKE")
}
