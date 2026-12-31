//! Deterministic, zero-allocation NNTP (RFC 3977) command, response, and
//! dot-stuffing framing codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard NNTP TCP port (`119`).
pub const NNTP_PORT: u16 = 119;
/// Standard implicit-TLS NNTPS TCP port (`563`).
pub const NNTPS_PORT: u16 = 563;
/// Maximum NNTP command line length per RFC 3977 (`512`).
pub const NNTP_MAX_CMD_LEN: usize = 512;

/// Parsed NNTP command line (`<keyword>[ <args>]\r\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NntpCommand<'a> {
    /// Borrowed ASCII-alpha/hyphen command keyword (length `>= 2`).
    pub keyword: &'a [u8],
    /// Borrowed argument bytes after the first space (empty if omitted).
    pub args: &'a [u8],
}

/// Parses an NNTP command line, stripping an optional trailing `\r\n`.
///
/// Validates ASCII-alpha/hyphen keyword length `>= 2` and rejects embedded
/// `\r`, `\n`, or `\0` bytes with [`Errno::Einval`].
pub fn parse_command(line: &[u8]) -> Result<NntpCommand<'_>, Errno> {
    let trimmed = line.strip_suffix(b"\r\n").unwrap_or(line);
    if has_forbidden_ctl(trimmed) {
        return Err(Errno::Einval);
    }
    let (keyword, args) = match trimmed.iter().position(|&b| b == b' ') {
        Some(pos) => {
            let k = trimmed.get(..pos).ok_or(Errno::Einval)?;
            let a = trimmed.get(pos.saturating_add(1)..).ok_or(Errno::Einval)?;
            (k, a)
        }
        None => (trimmed, [].as_slice()),
    };
    if keyword.len() < 2
        || !keyword
            .iter()
            .all(|&b| b.is_ascii_alphabetic() || b == b'-')
    {
        return Err(Errno::Einval);
    }
    Ok(NntpCommand { keyword, args })
}

/// Parsed NNTP status response line (`<code>[ <text>]\r\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NntpResponse<'a> {
    /// Three-digit status code (`100..=599`).
    pub code: u16,
    /// Borrowed response text slice (empty if omitted).
    pub text: &'a [u8],
}

/// Parses an NNTP response line, stripping an optional trailing `\r\n`.
///
/// Validates 3 ASCII digits in `100..=599` and an optional single space before
/// `text`.
pub fn parse_response(line: &[u8]) -> Result<NntpResponse<'_>, Errno> {
    let trimmed = line.strip_suffix(b"\r\n").unwrap_or(line);
    if trimmed.len() < 3 || has_forbidden_ctl(trimmed) {
        return Err(Errno::Einval);
    }
    let d0 = trimmed.first().copied().ok_or(Errno::Einval)?;
    let d1 = trimmed.get(1).copied().ok_or(Errno::Einval)?;
    let d2 = trimmed.get(2).copied().ok_or(Errno::Einval)?;
    if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
        return Err(Errno::Einval);
    }
    let code = u16::from(d0.saturating_sub(b'0'))
        .saturating_mul(100)
        .saturating_add(u16::from(d1.saturating_sub(b'0')).saturating_mul(10))
        .saturating_add(u16::from(d2.saturating_sub(b'0')));
    if !(100..=599).contains(&code) {
        return Err(Errno::Einval);
    }

    let text = if trimmed.len() == 3 {
        [].as_slice()
    } else if trimmed.get(3) == Some(&b' ') {
        trimmed.get(4..).ok_or(Errno::Einval)?
    } else {
        return Err(Errno::Einval);
    };
    Ok(NntpResponse { code, text })
}

/// Encodes an NNTP response as `<code> <text>\r\n` (or `<code>\r\n` when
/// `text` is empty), returning the number of bytes written.
///
/// Validates `100..=599` (`Errno::Einval`) and returns [`Errno::Enomem`] if
/// `out` is too short.
pub fn encode_response(code: u16, text: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if !(100..=599).contains(&code) || has_forbidden_ctl(text) {
        return Err(Errno::Einval);
    }
    let sep_len = usize::from(!text.is_empty());
    let total = 3usize
        .checked_add(sep_len)
        .and_then(|v| v.checked_add(text.len()))
        .and_then(|v| v.checked_add(2))
        .ok_or(Errno::Einval)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    let hundreds = u8::try_from(code / 100).map_err(|_| Errno::Einval)?;
    let tens = u8::try_from((code / 10) % 10).map_err(|_| Errno::Einval)?;
    let ones = u8::try_from(code % 10).map_err(|_| Errno::Einval)?;
    if let Some(b) = dst.get_mut(0) {
        *b = b'0'.saturating_add(hundreds);
    }
    if let Some(b) = dst.get_mut(1) {
        *b = b'0'.saturating_add(tens);
    }
    if let Some(b) = dst.get_mut(2) {
        *b = b'0'.saturating_add(ones);
    }
    let mut off = 3usize;
    if !text.is_empty() {
        if let Some(b) = dst.get_mut(off) {
            *b = b' ';
        }
        off = off.saturating_add(1);
        let end = off.checked_add(text.len()).ok_or(Errno::Einval)?;
        if let Some(t) = dst.get_mut(off..end) {
            t.copy_from_slice(text);
        } else {
            return Err(Errno::Enomem);
        }
        off = end;
    }
    if let Some(crlf) = dst.get_mut(off..total) {
        crlf.copy_from_slice(b"\r\n");
    } else {
        return Err(Errno::Enomem);
    }
    Ok(total)
}

/// Removes leading dot-stuffing per RFC 3977 §3.1.1.
///
/// If `line` starts with `b".."`, returns `&line[1..]`; otherwise returns `line`.
pub fn dot_unstuff_line(line: &[u8]) -> &[u8] {
    if line.starts_with(b"..") {
        line.get(1..).unwrap_or(line)
    } else {
        line
    }
}

fn has_forbidden_ctl(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0)
}
