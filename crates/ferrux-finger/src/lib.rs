//! Deterministic, zero-allocation Finger (RFC 1288) query codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard Finger TCP port (`79`).
pub const FINGER_PORT: u16 = 79;

/// Parsed Finger query line (`[/W[ ]][user][@host[@host...]]\r\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FingerQuery<'a> {
    /// Whether the verbose `/W` switch was specified.
    pub verbose: bool,
    /// Borrowed username bytes (empty for bare or host-only queries).
    pub user: &'a [u8],
    /// Optional borrowed host chain following the first `'@'`.
    pub host: Option<&'a [u8]>,
}

/// Parses a Finger query line, stripping an optional trailing `\r\n`.
///
/// Handles an optional leading `/W` switch (with optional whitespace before the
/// target), splits an optional `@host` chain from `user`, and rejects embedded
/// control or non-printable ASCII bytes with [`Errno::Einval`].
pub fn parse_query(line: &[u8]) -> Result<FingerQuery<'_>, Errno> {
    let trimmed = line.strip_suffix(b"\r\n").unwrap_or(line);
    if !is_printable_ascii(trimmed) {
        return Err(Errno::Einval);
    }

    let (verbose, rest) = if trimmed == b"/W" {
        (true, [].as_slice())
    } else if let Some(after) = trimmed.strip_prefix(b"/W ") {
        let skipped = trim_leading_ws(after);
        (true, skipped)
    } else if let Some(after) = trimmed.strip_prefix(b"/W\t") {
        let skipped = trim_leading_ws(after);
        (true, skipped)
    } else {
        (false, trimmed)
    };

    let (user, host) = match rest.iter().position(|&b| b == b'@') {
        Some(pos) => {
            let u = rest.get(..pos).ok_or(Errno::Einval)?;
            let h = rest.get(pos.saturating_add(1)..).ok_or(Errno::Einval)?;
            (u, Some(h))
        }
        None => (rest, None),
    };

    Ok(FingerQuery {
        verbose,
        user,
        host,
    })
}

/// Encodes `query` into `out` terminated by `\r\n`, returning bytes written.
///
/// Writes optional `/W` (plus a space if `user` or `host` is present), `user`,
/// optional `@host`, and `\r\n`. Rejects forbidden control bytes with
/// [`Errno::Einval`] and returns [`Errno::Enomem`] if `out` is too short.
pub fn encode_query(query: &FingerQuery<'_>, out: &mut [u8]) -> Result<usize, Errno> {
    if !is_printable_ascii(query.user) {
        return Err(Errno::Einval);
    }
    if let Some(h) = query.host
        && !is_printable_ascii(h)
    {
        return Err(Errno::Einval);
    }

    let has_target = !query.user.is_empty() || query.host.is_some();
    let prefix_len = if query.verbose {
        if has_target { 3usize } else { 2usize }
    } else {
        0usize
    };
    let host_len = match query.host {
        Some(h) => 1usize.checked_add(h.len()).ok_or(Errno::Einval)?,
        None => 0usize,
    };
    let total = prefix_len
        .checked_add(query.user.len())
        .and_then(|v| v.checked_add(host_len))
        .and_then(|v| v.checked_add(2))
        .ok_or(Errno::Einval)?;

    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;
    let mut off = 0usize;
    if query.verbose {
        if has_target {
            if let Some(s) = dst.get_mut(off..off.saturating_add(3)) {
                s.copy_from_slice(b"/W ");
            }
            off = off.saturating_add(3);
        } else {
            if let Some(s) = dst.get_mut(off..off.saturating_add(2)) {
                s.copy_from_slice(b"/W");
            }
            off = off.saturating_add(2);
        }
    }
    if !query.user.is_empty() {
        let end = off.checked_add(query.user.len()).ok_or(Errno::Einval)?;
        if let Some(s) = dst.get_mut(off..end) {
            s.copy_from_slice(query.user);
        }
        off = end;
    }
    if let Some(h) = query.host {
        if let Some(b) = dst.get_mut(off) {
            *b = b'@';
        }
        off = off.saturating_add(1);
        let end = off.checked_add(h.len()).ok_or(Errno::Einval)?;
        if let Some(s) = dst.get_mut(off..end) {
            s.copy_from_slice(h);
        }
        off = end;
    }
    if let Some(crlf) = dst.get_mut(off..total) {
        crlf.copy_from_slice(b"\r\n");
    }
    Ok(total)
}

fn trim_leading_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' {
            s = s.get(1..).unwrap_or(&[]);
        } else {
            break;
        }
    }
    s
}

fn is_printable_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| (0x20..=0x7E).contains(&b) || b == b'\t')
}
