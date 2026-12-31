//! Deterministic, zero-allocation NATS client/server text protocol command
//! and payload codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard NATS client TCP port (`4222`).
pub const NATS_PORT: u16 = 4222;

/// Parsed NATS protocol operation borrowing slices directly from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatsOp<'a> {
    /// `PING`
    Ping,
    /// `PONG`
    Pong,
    /// `+OK`
    Ok,
    /// `-ERR <message>`
    Err(&'a [u8]),
    /// `PUB <subject> [reply-to] <#bytes>\r\n<payload>\r\n`
    Pub {
        /// Destination subject.
        subject: &'a [u8],
        /// Optional reply-to inbox subject.
        reply_to: Option<&'a [u8]>,
        /// Raw message payload.
        payload: &'a [u8],
    },
    /// `SUB <subject> [queue] <sid>\r\n`
    Sub {
        /// Subscription subject pattern.
        subject: &'a [u8],
        /// Optional queue group name.
        queue: Option<&'a [u8]>,
        /// Subscription identifier.
        sid: &'a [u8],
    },
    /// `UNSUB <sid> [max_msgs]\r\n`
    Unsub {
        /// Subscription identifier.
        sid: &'a [u8],
        /// Optional auto-unsubscribe message count.
        max_msgs: Option<u32>,
    },
    /// `MSG <subject> <sid> [reply-to] <#bytes>\r\n<payload>\r\n`
    Msg {
        /// Delivered subject.
        subject: &'a [u8],
        /// Subscription identifier.
        sid: &'a [u8],
        /// Optional reply-to inbox subject.
        reply_to: Option<&'a [u8]>,
        /// Raw message payload.
        payload: &'a [u8],
    },
}

/// Parses a single CRLF-terminated NATS operation from `buf`.
///
/// For `PUB` and `MSG`, parses the exact byte payload followed by `\r\n`.
/// Rejects missing CRLF, bad lengths, wrong arity, or unknown operations with
/// [`Errno::Einval`], and returns `(op, remainder)`.
pub fn parse_op(buf: &[u8]) -> Result<(NatsOp<'_>, &[u8]), Errno> {
    let (line, rest) = split_crlf(buf)?;
    if line.is_empty() {
        return Err(Errno::Einval);
    }

    if line.eq_ignore_ascii_case(b"PING") {
        return Ok((NatsOp::Ping, rest));
    }
    if line.eq_ignore_ascii_case(b"PONG") {
        return Ok((NatsOp::Pong, rest));
    }
    if line.eq_ignore_ascii_case(b"+OK") {
        return Ok((NatsOp::Ok, rest));
    }
    if let Some(err_rest) = strip_prefix_ignore_case(line, b"-ERR") {
        let msg = trim_ascii_ws(err_rest);
        return Ok((NatsOp::Err(msg), rest));
    }

    let (verb, args) = split_first_token(line)?;
    if verb.eq_ignore_ascii_case(b"PUB") {
        let (t1, after1) = split_first_token(args)?;
        let (t2, after2) = split_first_token(after1)?;
        let (reply_to, len_tok) = if after2.is_empty() {
            (None, t2)
        } else {
            let (t3, after3) = split_first_token(after2)?;
            if !after3.is_empty() {
                return Err(Errno::Einval);
            }
            (Some(t2), t3)
        };
        let len = parse_decimal_usize(len_tok)?;
        let (payload, rem) = take_payload_crlf(rest, len)?;
        return Ok((
            NatsOp::Pub {
                subject: t1,
                reply_to,
                payload,
            },
            rem,
        ));
    }

    if verb.eq_ignore_ascii_case(b"SUB") {
        let (t1, after1) = split_first_token(args)?;
        let (t2, after2) = split_first_token(after1)?;
        let (queue, sid) = if after2.is_empty() {
            (None, t2)
        } else {
            let (t3, after3) = split_first_token(after2)?;
            if !after3.is_empty() {
                return Err(Errno::Einval);
            }
            (Some(t2), t3)
        };
        return Ok((
            NatsOp::Sub {
                subject: t1,
                queue,
                sid,
            },
            rest,
        ));
    }

    if verb.eq_ignore_ascii_case(b"UNSUB") {
        let (sid, after1) = split_first_token(args)?;
        let max_msgs = if after1.is_empty() {
            None
        } else {
            let (m_tok, after2) = split_first_token(after1)?;
            if !after2.is_empty() {
                return Err(Errno::Einval);
            }
            Some(parse_decimal_u32(m_tok)?)
        };
        return Ok((NatsOp::Unsub { sid, max_msgs }, rest));
    }

    if verb.eq_ignore_ascii_case(b"MSG") {
        let (subject, after1) = split_first_token(args)?;
        let (sid, after2) = split_first_token(after1)?;
        let (t3, after3) = split_first_token(after2)?;
        let (reply_to, len_tok) = if after3.is_empty() {
            (None, t3)
        } else {
            let (t4, after4) = split_first_token(after3)?;
            if !after4.is_empty() {
                return Err(Errno::Einval);
            }
            (Some(t3), t4)
        };
        let len = parse_decimal_usize(len_tok)?;
        let (payload, rem) = take_payload_crlf(rest, len)?;
        return Ok((
            NatsOp::Msg {
                subject,
                sid,
                reply_to,
                payload,
            },
            rem,
        ));
    }

    Err(Errno::Einval)
}

fn split_crlf(buf: &[u8]) -> Result<(&[u8], &[u8]), Errno> {
    let mut i: usize = 0;
    while let Some(&b) = buf.get(i) {
        if b == b'\r' {
            if buf.get(i.saturating_add(1)) == Some(&b'\n') {
                let line = buf.get(..i).ok_or(Errno::Einval)?;
                let next = i.checked_add(2).ok_or(Errno::Einval)?;
                let rest = buf.get(next..).ok_or(Errno::Einval)?;
                return Ok((line, rest));
            }
            return Err(Errno::Einval);
        }
        i = i.checked_add(1).ok_or(Errno::Einval)?;
    }
    Err(Errno::Einval)
}

fn take_payload_crlf(rest: &[u8], len: usize) -> Result<(&[u8], &[u8]), Errno> {
    let payload = rest.get(..len).ok_or(Errno::Einval)?;
    let crlf_end = len.checked_add(2).ok_or(Errno::Einval)?;
    if rest.get(len..crlf_end) != Some(b"\r\n".as_slice()) {
        return Err(Errno::Einval);
    }
    let rem = rest.get(crlf_end..).ok_or(Errno::Einval)?;
    Ok((payload, rem))
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = s.get(1..).unwrap_or(&[]);
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            let end = s.len().saturating_sub(1);
            s = s.get(..end).unwrap_or(&[]);
        } else {
            break;
        }
    }
    s
}

fn split_first_token(s: &[u8]) -> Result<(&[u8], &[u8]), Errno> {
    let s = trim_ascii_ws(s);
    if s.is_empty() {
        return Err(Errno::Einval);
    }
    match s.iter().position(|&b| b == b' ' || b == b'\t') {
        Some(idx) => {
            let tok = s.get(..idx).ok_or(Errno::Einval)?;
            let rest = trim_ascii_ws(s.get(idx..).ok_or(Errno::Einval)?);
            Ok((tok, rest))
        }
        None => Ok((s, &[])),
    }
}

fn strip_prefix_ignore_case<'a>(s: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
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

fn parse_decimal_u32(bytes: &[u8]) -> Result<u32, Errno> {
    let v = parse_decimal_usize(bytes)?;
    u32::try_from(v).map_err(|_| Errno::Einval)
}
