//! Deterministic, zero-allocation SIP (RFC 3261) start-line, header,
//! and body framing parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Default SIP UDP/TCP port.
pub const SIP_PORT: u16 = 5060;
/// Default SIPS (TLS) TCP port.
pub const SIPS_PORT: u16 = 5061;
/// SIP protocol version token.
pub const SIP_VERSION_2_0: &[u8] = b"SIP/2.0";

/// Parsed SIP start-line (either request-line or status-line).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SipStartLine<'a> {
    /// `<method> <request-uri> SIP/2.0`.
    Request {
        /// Request method (e.g. `b"INVITE"`).
        method: &'a [u8],
        /// Request-URI token.
        uri: &'a [u8],
    },
    /// `SIP/2.0 <code> <reason>`.
    Response {
        /// Three-digit status code (`100..=699`).
        status_code: u16,
        /// Reason phrase slice.
        reason: &'a [u8],
    },
}

/// Borrowed SIP header (`name: value`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SipHeader<'a> {
    /// Header field name (unmodified slice before first `:`).
    pub name: &'a [u8],
    /// Header field value (leading/trailing ASCII space and tab trimmed).
    pub value: &'a [u8],
}

/// Zero-allocation iterator over CRLF-delimited SIP header lines.
#[derive(Debug, Clone)]
pub struct HeaderIter<'a> {
    remaining: &'a [u8],
}

impl<'a> HeaderIter<'a> {
    /// Create a new header iterator over `headers_raw`.
    pub fn new(headers_raw: &'a [u8]) -> Self {
        Self {
            remaining: headers_raw,
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn trim_ows(mut slice: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = slice.split_first() {
        if first == b' ' || first == b'\t' {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = slice.split_last() {
        if last == b' ' || last == b'\t' {
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

fn parse_header_line(line: &[u8]) -> Result<SipHeader<'_>, Errno> {
    let colon = line.iter().position(|&b| b == b':').ok_or(Errno::Einval)?;
    let name = trim_ows(line.get(..colon).ok_or(Errno::Einval)?);
    if name.is_empty() {
        return Err(Errno::Einval);
    }
    let val_start = colon.checked_add(1).ok_or(Errno::Einval)?;
    let value = trim_ows(line.get(val_start..).ok_or(Errno::Einval)?);
    Ok(SipHeader { name, value })
}

impl<'a> Iterator for HeaderIter<'a> {
    type Item = Result<SipHeader<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }

        let (line, rest) = if let Some(pos) = find_subslice(self.remaining, b"\r\n") {
            let Some(l) = self.remaining.get(..pos) else {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            };
            let Some(next_start) = pos.checked_add(2) else {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            };
            let Some(r) = self.remaining.get(next_start..) else {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            };
            (l, r)
        } else {
            (self.remaining, &[][..])
        };

        self.remaining = rest;
        match parse_header_line(line) {
            Ok(hdr) => Some(Ok(hdr)),
            Err(e) => {
                self.remaining = &[];
                Some(Err(e))
            }
        }
    }
}

fn parse_status_code(bytes: &[u8]) -> Result<u16, Errno> {
    let &[d0, d1, d2] = bytes else {
        return Err(Errno::Einval);
    };
    if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
        return Err(Errno::Einval);
    }
    let code = u16::from(d0.checked_sub(b'0').ok_or(Errno::Einval)?)
        .checked_mul(100)
        .and_then(|v| {
            v.checked_add(u16::from(d1.checked_sub(b'0')?).checked_mul(10)?)
        })
        .and_then(|v| v.checked_add(u16::from(d2.checked_sub(b'0')?)))
        .ok_or(Errno::Einval)?;
    if !(100..=699).contains(&code) {
        return Err(Errno::Einval);
    }
    Ok(code)
}

fn parse_start_line(line: &[u8]) -> Result<SipStartLine<'_>, Errno> {
    // Response status-line: "SIP/2.0 <code> <reason>"
    if let Some(after_ver) = line.strip_prefix(SIP_VERSION_2_0) {
        let after_sp = after_ver.strip_prefix(b" ").ok_or(Errno::Einval)?;
        let sp = after_sp.iter().position(|&b| b == b' ').ok_or(Errno::Einval)?;
        let code_bytes = after_sp.get(..sp).ok_or(Errno::Einval)?;
        let status_code = parse_status_code(code_bytes)?;
        let reason_start = sp.checked_add(1).ok_or(Errno::Einval)?;
        let reason = after_sp.get(reason_start..).ok_or(Errno::Einval)?;
        return Ok(SipStartLine::Response {
            status_code,
            reason,
        });
    }

    // Request-line: "<method> <request-uri> SIP/2.0"
    let sp1 = line.iter().position(|&b| b == b' ').ok_or(Errno::Einval)?;
    let method = line.get(..sp1).ok_or(Errno::Einval)?;
    if method.is_empty() {
        return Err(Errno::Einval);
    }
    let rest_start = sp1.checked_add(1).ok_or(Errno::Einval)?;
    let rest = line.get(rest_start..).ok_or(Errno::Einval)?;
    let sp2 = rest.iter().position(|&b| b == b' ').ok_or(Errno::Einval)?;
    let uri = rest.get(..sp2).ok_or(Errno::Einval)?;
    if uri.is_empty() {
        return Err(Errno::Einval);
    }
    let ver_start = sp2.checked_add(1).ok_or(Errno::Einval)?;
    let version = rest.get(ver_start..).ok_or(Errno::Einval)?;
    if version != SIP_VERSION_2_0 {
        return Err(Errno::Einval);
    }

    Ok(SipStartLine::Request { method, uri })
}

/// Parsed SIP message borrowing start-line, headers, and body from input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SipMessage<'a> {
    /// Parsed request-line or status-line.
    pub start_line: SipStartLine<'a>,
    /// Raw CRLF-delimited header lines (excluding the start-line and `\r\n\r\n` terminator).
    pub headers_raw: &'a [u8],
    /// Message body following `\r\n\r\n`.
    pub body: &'a [u8],
}

impl<'a> SipMessage<'a> {
    /// Parse a SIP message from `buf`, splitting headers and body on `\r\n\r\n`.
    pub fn parse_message(buf: &'a [u8]) -> Result<Self, Errno> {
        let sep = find_subslice(buf, b"\r\n\r\n").ok_or(Errno::Einval)?;
        let head = buf.get(..sep).ok_or(Errno::Einval)?;
        let body_start = sep.checked_add(4).ok_or(Errno::Einval)?;
        let body = buf.get(body_start..).ok_or(Errno::Einval)?;

        let (start_bytes, headers_raw) = if let Some(crlf) = find_subslice(head, b"\r\n") {
            let start = head.get(..crlf).ok_or(Errno::Einval)?;
            let hdr_start = crlf.checked_add(2).ok_or(Errno::Einval)?;
            let hdrs = head.get(hdr_start..).ok_or(Errno::Einval)?;
            (start, hdrs)
        } else {
            (head, &[][..])
        };

        let start_line = parse_start_line(start_bytes)?;
        Ok(Self {
            start_line,
            headers_raw,
            body,
        })
    }
}

/// Case-insensitive ASCII lookup for the first header matching `name` in `headers_raw`.
pub fn find_header<'a>(headers_raw: &'a [u8], name: &[u8]) -> Result<Option<&'a [u8]>, Errno> {
    for item in HeaderIter::new(headers_raw) {
        let hdr = item?;
        if hdr.name.eq_ignore_ascii_case(name) {
            return Ok(Some(hdr.value));
        }
    }
    Ok(None)
}
