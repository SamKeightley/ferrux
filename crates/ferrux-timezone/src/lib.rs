//! Deterministic, zero-allocation Linux `/etc/timezone` and IANA timezone identifier validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum allowed length for a timezone identifier.
pub const MAX_TIMEZONE_LEN: usize = 128;

/// A validated IANA timezone identifier borrowing directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timezone<'a> {
    raw: &'a [u8],
}

impl<'a> Timezone<'a> {
    /// Returns the full validated timezone bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns the area segment (before the first `/`), or the full identifier if single-segment.
    pub fn area(&self) -> &'a [u8] {
        match self.raw.iter().position(|&b| b == b'/') {
            Some(idx) => self.raw.get(..idx).unwrap_or(self.raw),
            None => self.raw,
        }
    }

    /// Returns the location/sublocation portion after the first `/`, or `None` if single-segment.
    pub fn location(&self) -> Option<&'a [u8]> {
        let idx = self.raw.iter().position(|&b| b == b'/')?;
        let next = idx.checked_add(1)?;
        self.raw.get(next..)
    }

    /// Returns `true` if the identifier represents UTC/GMT (`UTC`, `Etc/UTC`, `Etc/GMT`, `GMT`,
    /// `Etc/GMT+0`, `Etc/GMT-0`, `Etc/Universal`, `Universal`, `Etc/Zulu`, `Zulu`, `Z`).
    pub fn is_utc(&self) -> bool {
        let r = self.raw;
        r.eq_ignore_ascii_case(b"UTC")
            || r.eq_ignore_ascii_case(b"Etc/UTC")
            || r.eq_ignore_ascii_case(b"GMT")
            || r.eq_ignore_ascii_case(b"Etc/GMT")
            || r.eq_ignore_ascii_case(b"Etc/GMT+0")
            || r.eq_ignore_ascii_case(b"Etc/GMT-0")
            || r.eq_ignore_ascii_case(b"Etc/Universal")
            || r.eq_ignore_ascii_case(b"Universal")
            || r.eq_ignore_ascii_case(b"Etc/Zulu")
            || r.eq_ignore_ascii_case(b"Zulu")
            || r.eq_ignore_ascii_case(b"Z")
    }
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

fn is_allowed_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'+' || b == b'-'
}

fn validate_segment(seg: &[u8]) -> Result<(), Errno> {
    if seg.is_empty() || seg == b"." || seg == b".." {
        return Err(Errno::Einval);
    }
    if !seg.iter().all(|&b| is_allowed_byte(b)) {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// Validates a raw IANA timezone identifier.
///
/// Rejects empty input, length > [`MAX_TIMEZONE_LEN`], leading/trailing `/`, empty segments (`//`),
/// `.`/`..`, or bytes outside `[A-Za-z0-9_+-]` within each segment with [`Errno::Einval`].
pub fn validate_timezone(raw: &[u8]) -> Result<Timezone<'_>, Errno> {
    if raw.is_empty() || raw.len() > MAX_TIMEZONE_LEN {
        return Err(Errno::Einval);
    }
    for seg in raw.split(|&b| b == b'/') {
        validate_segment(seg)?;
    }
    Ok(Timezone { raw })
}

/// Parses a Linux `/etc/timezone` buffer into a validated [`Timezone`].
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comment lines, trims ASCII whitespace,
/// and rejects empty files, invalid identifiers, or multiple non-comment lines with
/// [`Errno::Einval`].
pub fn parse_timezone(buf: &[u8]) -> Result<Timezone<'_>, Errno> {
    let mut rest = buf;
    let mut found: Option<Timezone<'_>> = None;

    while !rest.is_empty() {
        let (raw_line, next) = split_line(rest);
        rest = next;

        let line = trim_ws(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        if found.is_some() {
            return Err(Errno::Einval);
        }
        found = Some(validate_timezone(line)?);
    }

    found.ok_or(Errno::Einval)
}
