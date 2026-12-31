//! Deterministic, zero-allocation Linux `/etc/hostname` and RFC 952/1123 hostname validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Maximum total length of a hostname/FQDN (excluding root dot) per RFC 1035/1123.
pub const MAX_HOSTNAME_LEN: usize = 253;

/// Maximum length of a single hostname label per RFC 1035/1123.
pub const MAX_LABEL_LEN: usize = 63;

/// A validated hostname or FQDN borrowing directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hostname<'a> {
    raw: &'a [u8],
}

impl<'a> Hostname<'a> {
    /// Returns the full validated hostname bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns `true` if the hostname contains multiple dot-separated labels.
    pub fn is_fqdn(&self) -> bool {
        self.raw.contains(&b'.')
    }

    /// Returns the first label (short hostname) before any `.`.
    pub fn short_name(&self) -> &'a [u8] {
        match self.raw.iter().position(|&b| b == b'.') {
            Some(idx) => self.raw.get(..idx).unwrap_or(self.raw),
            None => self.raw,
        }
    }

    /// Returns the domain portion after the first `.`, or `None` for single-label hostnames.
    pub fn domain(&self) -> Option<&'a [u8]> {
        let idx = self.raw.iter().position(|&b| b == b'.')?;
        let next = idx.checked_add(1)?;
        self.raw.get(next..)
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

fn validate_label(label: &[u8]) -> Result<(), Errno> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return Err(Errno::Einval);
    }
    let first = *label.first().ok_or(Errno::Einval)?;
    let last = *label.last().ok_or(Errno::Einval)?;
    if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
        return Err(Errno::Einval);
    }
    if !label.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// Validates a raw hostname or FQDN byte slice according to RFC 952/1123 rules.
///
/// Rejects empty input, total length > [`MAX_HOSTNAME_LEN`], label length > [`MAX_LABEL_LEN`],
/// leading/trailing dots, empty labels (`..`), leading/trailing hyphens in any label, and
/// non-ASCII/disallowed characters with [`Errno::Einval`].
pub fn validate_hostname(raw: &[u8]) -> Result<Hostname<'_>, Errno> {
    if raw.is_empty() || raw.len() > MAX_HOSTNAME_LEN {
        return Err(Errno::Einval);
    }
    for label in raw.split(|&b| b == b'.') {
        validate_label(label)?;
    }
    Ok(Hostname { raw })
}

/// Parses a Linux `/etc/hostname` buffer into a validated [`Hostname`].
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comment lines, trims ASCII whitespace,
/// and rejects empty files, invalid hostnames, or multiple non-comment lines with
/// [`Errno::Einval`].
pub fn parse_hostname(buf: &[u8]) -> Result<Hostname<'_>, Errno> {
    let mut rest = buf;
    let mut found: Option<Hostname<'_>> = None;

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
        found = Some(validate_hostname(line)?);
    }

    found.ok_or(Errno::Einval)
}
