//! Deterministic, zero-allocation STOMP 1.2 frame codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Default TCP port for STOMP (`61613`).
pub const STOMP_DEFAULT_PORT: u16 = 61613;

/// Parsed STOMP 1.2 frame borrowing slices directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StompFrame<'a> {
    /// Non-empty ASCII uppercase command verb (e.g. `b"SEND"`).
    pub command: &'a [u8],
    /// Raw headers block excluding the command line and trailing blank line.
    pub headers: &'a [u8],
    /// Raw body bytes (excluding the terminating NUL byte).
    pub body: &'a [u8],
}

/// Parses a single STOMP 1.2 frame `<COMMAND>\n<headers>\n\n<body>\0` from `buf`.
///
/// Accepts `\r\n` or `\n` line endings, honors an optional `content-length`
/// header for binary bodies containing `\0`, validates a non-empty ASCII
/// uppercase command, and returns `(frame, remainder)`.
pub fn parse_frame(buf: &[u8]) -> Result<(StompFrame<'_>, &[u8]), Errno> {
    let (cmd_line, mut rest) = split_line(buf)?;
    if !is_valid_command(cmd_line) {
        return Err(Errno::Einval);
    }

    let headers_start = rest;
    let mut content_length: Option<usize> = None;

    let headers_len = loop {
        let line_start_len = headers_start.len().checked_sub(rest.len()).ok_or(Errno::Einval)?;
        let (line, next) = split_line(rest)?;
        if line.is_empty() {
            rest = next;
            break line_start_len;
        }
        let colon = find_byte(line, b':').ok_or(Errno::Einval)?;
        let key = line.get(..colon).ok_or(Errno::Einval)?;
        let val_start = colon.checked_add(1).ok_or(Errno::Einval)?;
        let val = line.get(val_start..).ok_or(Errno::Einval)?;
        if key.is_empty() {
            return Err(Errno::Einval);
        }
        if key == b"content-length" {
            content_length = Some(parse_decimal_usize(val)?);
        }
        rest = next;
    };

    let headers = headers_start.get(..headers_len).ok_or(Errno::Einval)?;
    let (body, remainder) = match content_length {
        Some(len) => {
            if rest.get(len) != Some(&0u8) {
                return Err(Errno::Einval);
            }
            let body = rest.get(..len).ok_or(Errno::Einval)?;
            let after = len.checked_add(1).ok_or(Errno::Einval)?;
            let rem = rest.get(after..).ok_or(Errno::Einval)?;
            (body, rem)
        }
        None => {
            let nul = find_byte(rest, 0u8).ok_or(Errno::Einval)?;
            let body = rest.get(..nul).ok_or(Errno::Einval)?;
            let after = nul.checked_add(1).ok_or(Errno::Einval)?;
            let rem = rest.get(after..).ok_or(Errno::Einval)?;
            (body, rem)
        }
    };

    Ok((
        StompFrame {
            command: cmd_line,
            headers,
            body,
        },
        remainder,
    ))
}

/// Encodes a STOMP 1.2 frame as `<command>\n<k>:<v>\n...\n<body>\0` into `out`.
///
/// Validates non-empty ASCII uppercase `command` and valid header keys/values
/// (`Errno::Einval`), and returns [`Errno::Enomem`] if `out` is too short.
pub fn encode_frame(
    command: &[u8],
    headers: &[(&[u8], &[u8])],
    body: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    if !is_valid_command(command) {
        return Err(Errno::Einval);
    }

    let mut needed = command.len().checked_add(1).ok_or(Errno::Enomem)?;
    for &(k, v) in headers {
        if !is_valid_header_key(k) || !is_valid_header_val(v) {
            return Err(Errno::Einval);
        }
        needed = needed
            .checked_add(k.len())
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_add(v.len()))
            .and_then(|n| n.checked_add(1))
            .ok_or(Errno::Enomem)?;
    }
    needed = needed
        .checked_add(1)
        .and_then(|n| n.checked_add(body.len()))
        .and_then(|n| n.checked_add(1))
        .ok_or(Errno::Enomem)?;

    if out.len() < needed {
        return Err(Errno::Enomem);
    }

    let mut pos: usize = 0;
    write_bytes(out, &mut pos, command)?;
    write_byte(out, &mut pos, b'\n')?;
    for &(k, v) in headers {
        write_bytes(out, &mut pos, k)?;
        write_byte(out, &mut pos, b':')?;
        write_bytes(out, &mut pos, v)?;
        write_byte(out, &mut pos, b'\n')?;
    }
    write_byte(out, &mut pos, b'\n')?;
    write_bytes(out, &mut pos, body)?;
    write_byte(out, &mut pos, 0u8)?;

    Ok(pos)
}

fn is_valid_command(cmd: &[u8]) -> bool {
    !cmd.is_empty() && cmd.iter().all(u8::is_ascii_uppercase)
}

fn is_valid_header_key(k: &[u8]) -> bool {
    !k.is_empty()
        && k.iter()
            .all(|&b| b != b':' && b != b'\r' && b != b'\n' && b != 0)
}

fn is_valid_header_val(v: &[u8]) -> bool {
    v.iter().all(|&b| b != b'\r' && b != b'\n' && b != 0)
}

fn split_line(buf: &[u8]) -> Result<(&[u8], &[u8]), Errno> {
    let lf = find_byte(buf, b'\n').ok_or(Errno::Einval)?;
    let raw_line = buf.get(..lf).ok_or(Errno::Einval)?;
    let line = match raw_line.strip_suffix(b"\r") {
        Some(stripped) => stripped,
        None => raw_line,
    };
    let next = lf.checked_add(1).ok_or(Errno::Einval)?;
    let rest = buf.get(next..).ok_or(Errno::Einval)?;
    Ok((line, rest))
}

fn find_byte(buf: &[u8], needle: u8) -> Option<usize> {
    buf.iter().position(|&b| b == needle)
}

fn parse_decimal_usize(bytes: &[u8]) -> Result<usize, Errno> {
    if bytes.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc: usize = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let digit = usize::from(b.saturating_sub(b'0'));
        acc = acc
            .checked_mul(10)
            .and_then(|n| n.checked_add(digit))
            .ok_or(Errno::Einval)?;
    }
    Ok(acc)
}

fn write_byte(out: &mut [u8], pos: &mut usize, b: u8) -> Result<(), Errno> {
    let slot = out.get_mut(*pos).ok_or(Errno::Enomem)?;
    *slot = b;
    *pos = pos.checked_add(1).ok_or(Errno::Enomem)?;
    Ok(())
}

fn write_bytes(out: &mut [u8], pos: &mut usize, data: &[u8]) -> Result<(), Errno> {
    let end = pos.checked_add(data.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(*pos..end).ok_or(Errno::Enomem)?;
    dst.copy_from_slice(data);
    *pos = end;
    Ok(())
}
