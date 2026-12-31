//! Deterministic, zero-allocation SMTP (RFC 5321) command line, reply line,
//! and dot-stuffing transparency codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard SMTP TCP port (`25`).
pub const SMTP_PORT: u16 = 25;
/// Standard SMTP message submission TCP port (`587`).
pub const SMTP_SUBMISSION_PORT: u16 = 587;
/// Standard implicit-TLS SMTPS TCP port (`465`).
pub const SMTPS_PORT: u16 = 465;

/// Parsed SMTP command line (`<verb>[ <arg>]\r\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmtpCommand<'a> {
    /// Borrowed ASCII-alphabetic verb slice (length `>= 4`).
    pub verb: &'a [u8],
    /// Borrowed argument slice after the first space (empty if no argument).
    pub arg: &'a [u8],
}

/// Parses an SMTP command line, stripping an optional trailing `\r\n`.
///
/// Splits verb and argument on the first space and validates that the verb
/// consists solely of ASCII letters with length `>= 4`.
pub fn parse_command(line: &[u8]) -> Result<SmtpCommand<'_>, Errno> {
    let trimmed = line.strip_suffix(b"\r\n").unwrap_or(line);
    let (verb, arg) = match trimmed.iter().position(|&b| b == b' ') {
        Some(pos) => {
            let v = trimmed.get(..pos).ok_or(Errno::Einval)?;
            let a = trimmed.get(pos.saturating_add(1)..).ok_or(Errno::Einval)?;
            (v, a)
        }
        None => (trimmed, [].as_slice()),
    };
    if verb.len() < 4 || !verb.iter().all(u8::is_ascii_alphabetic) {
        return Err(Errno::Einval);
    }
    Ok(SmtpCommand { verb, arg })
}

/// Parsed SMTP reply line (`<code><-| ><text>\r\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmtpReply<'a> {
    /// Three-digit reply code (`200..=599`).
    pub code: u16,
    /// `true` when separated by `'-'` (multi-line continuation).
    pub more: bool,
    /// Borrowed reply text slice (excluding trailing `\r\n`).
    pub text: &'a [u8],
}

/// Parses an SMTP reply line, stripping an optional trailing `\r\n`.
///
/// Validates a 3-digit ASCII reply code in `200..=599`, and requires separator
/// `b'-'` (`more = true`) or `b' '` / end-of-line (`more = false`).
pub fn parse_reply(line: &[u8]) -> Result<SmtpReply<'_>, Errno> {
    let trimmed = line.strip_suffix(b"\r\n").unwrap_or(line);
    if trimmed.len() < 3 {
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
    if !(200..=599).contains(&code) {
        return Err(Errno::Einval);
    }

    let (more, text) = if trimmed.len() == 3 {
        (false, [].as_slice())
    } else {
        let sep = trimmed.get(3).copied().ok_or(Errno::Einval)?;
        let text = trimmed.get(4..).ok_or(Errno::Einval)?;
        match sep {
            b'-' => (true, text),
            b' ' => (false, text),
            _ => return Err(Errno::Einval),
        }
    };

    Ok(SmtpReply { code, more, text })
}

/// Encodes an SMTP reply line as `<code><-| ><text>\r\n` into `out`.
///
/// Validates `200..=599` (`Errno::Einval`) and returns [`Errno::Enomem`] if
/// `out` is too short.
pub fn encode_reply(code: u16, more: bool, text: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if !(200..=599).contains(&code) {
        return Err(Errno::Einval);
    }
    let total = 4usize
        .checked_add(text.len())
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
    if let Some(b) = dst.get_mut(3) {
        *b = if more { b'-' } else { b' ' };
    }
    let text_end = 4usize.checked_add(text.len()).ok_or(Errno::Einval)?;
    if let Some(t) = dst.get_mut(4..text_end) {
        t.copy_from_slice(text);
    } else {
        return Err(Errno::Enomem);
    }
    if let Some(crlf) = dst.get_mut(text_end..total) {
        crlf.copy_from_slice(b"\r\n");
    } else {
        return Err(Errno::Enomem);
    }
    Ok(total)
}

/// Removes leading dot-stuffing per RFC 5321 §4.5.2.
///
/// If `line` starts with `b".."`, returns `&line[1..]`; otherwise returns `line`.
pub fn dot_unstuff_line(line: &[u8]) -> &[u8] {
    if line.starts_with(b"..") {
        line.get(1..).unwrap_or(line)
    } else {
        line
    }
}
