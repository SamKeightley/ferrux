//! Deterministic, zero-allocation RFC 7252 CoAP (Constrained Application
//! Protocol) header, token, option delta iterator, and payload marker codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed size of the RFC 7252 CoAP header in bytes.
pub const COAP_HEADER_LEN: usize = 4;
/// CoAP protocol version (`1`).
pub const COAP_VERSION: u8 = 1;
/// Maximum CoAP token length in bytes.
pub const MAX_TOKEN_LEN: usize = 8;
/// Payload marker byte separating options from payload.
pub const PAYLOAD_MARKER: u8 = 0xFF;

/// Message type: Confirmable.
pub const TYPE_CON: u8 = 0;
/// Message type: Non-confirmable.
pub const TYPE_NON: u8 = 1;
/// Message type: Acknowledgement.
pub const TYPE_ACK: u8 = 2;
/// Message type: Reset.
pub const TYPE_RST: u8 = 3;

/// Parsed RFC 7252 CoAP message with borrowed token, raw options, and payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoapMessage<'a> {
    /// Protocol version (always `1`).
    pub version: u8,
    /// Message type (`TYPE_CON`, `TYPE_NON`, `TYPE_ACK`, or `TYPE_RST`).
    pub msg_type: u8,
    /// Message code (class.detail byte).
    pub code: u8,
    /// 16-bit big-endian message ID.
    pub message_id: u16,
    /// Borrowed token slice (`0..=8` bytes).
    pub token: &'a [u8],
    /// Borrowed raw encoded options slice (before `0xFF`, if present).
    pub options_raw: &'a [u8],
    /// Borrowed payload slice (after `0xFF`, or empty if no marker).
    pub payload: &'a [u8],
}

/// Decoded RFC 7252 CoAP option with resolved option number and borrowed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoapOption<'a> {
    /// Resolved absolute option number.
    pub number: u16,
    /// Borrowed option value slice.
    pub value: &'a [u8],
}

/// Zero-allocation iterator over encoded RFC 7252 CoAP options.
#[derive(Debug, Clone, Copy)]
pub struct OptionIter<'a> {
    remaining: &'a [u8],
    last_number: u16,
}

impl<'a> OptionIter<'a> {
    /// Creates a new iterator starting at the beginning of `options_raw`.
    pub const fn new(options_raw: &'a [u8]) -> Self {
        Self {
            remaining: options_raw,
            last_number: 0,
        }
    }
}

impl<'a> Iterator for OptionIter<'a> {
    type Item = Result<CoapOption<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        let first = self.remaining.first().copied()?;
        if first == PAYLOAD_MARKER {
            self.remaining = &[];
            return None;
        }

        let delta_nibble = first >> 4;
        let len_nibble = first & 0x0F;
        if delta_nibble == 15 || len_nibble == 15 {
            self.remaining = &[];
            return Some(Err(Errno::Einval));
        }

        let mut off = 1usize;
        let (delta, d_adv) = match decode_ext(self.remaining, off, delta_nibble) {
            Ok(v) => v,
            Err(e) => {
                self.remaining = &[];
                return Some(Err(e));
            }
        };
        off = match off.checked_add(d_adv) {
            Some(n) => n,
            None => {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            }
        };

        let (val_len, l_adv) = match decode_ext(self.remaining, off, len_nibble) {
            Ok(v) => v,
            Err(e) => {
                self.remaining = &[];
                return Some(Err(e));
            }
        };
        off = match off.checked_add(l_adv) {
            Some(n) => n,
            None => {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            }
        };

        let number = match self.last_number.checked_add(delta) {
            Some(n) => n,
            None => {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            }
        };
        let end = match off.checked_add(usize::from(val_len)) {
            Some(n) => n,
            None => {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            }
        };
        let value = match self.remaining.get(off..end) {
            Some(s) => s,
            None => {
                self.remaining = &[];
                return Some(Err(Errno::Einval));
            }
        };

        self.last_number = number;
        self.remaining = self.remaining.get(end..).unwrap_or(&[]);
        Some(Ok(CoapOption { number, value }))
    }
}

/// Parses an RFC 7252 CoAP message from `packet`.
///
/// Validates `packet.len() >= 4`, `version == 1`, `token_len <= 8`, walks
/// option headers to locate the first `0xFF` payload marker outside option
/// values, and rejects an empty payload following `0xFF` per RFC 7252 §3.
pub fn parse(packet: &[u8]) -> Result<CoapMessage<'_>, Errno> {
    if packet.len() < COAP_HEADER_LEN {
        return Err(Errno::Einval);
    }
    let b0 = packet.first().copied().ok_or(Errno::Einval)?;
    let version = b0 >> 6;
    if version != COAP_VERSION {
        return Err(Errno::Einval);
    }
    let msg_type = (b0 >> 4) & 0x03;
    let token_len = usize::from(b0 & 0x0F);
    if token_len > MAX_TOKEN_LEN {
        return Err(Errno::Einval);
    }

    let code = packet.get(1).copied().ok_or(Errno::Einval)?;
    let id_hi = packet.get(2).copied().ok_or(Errno::Einval)?;
    let id_lo = packet.get(3).copied().ok_or(Errno::Einval)?;
    let message_id = u16::from_be_bytes([id_hi, id_lo]);

    let token_end = COAP_HEADER_LEN
        .checked_add(token_len)
        .ok_or(Errno::Einval)?;
    let token = packet.get(COAP_HEADER_LEN..token_end).ok_or(Errno::Einval)?;
    let after_token = packet.get(token_end..).ok_or(Errno::Einval)?;

    // Walk option headers to find the payload marker outside option values.
    let mut off = 0usize;
    let mut marker_pos = None;
    let mut last_num = 0u16;
    while off < after_token.len() {
        let first = after_token.get(off).copied().ok_or(Errno::Einval)?;
        if first == PAYLOAD_MARKER {
            marker_pos = Some(off);
            break;
        }
        let d_nibble = first >> 4;
        let l_nibble = first & 0x0F;
        if d_nibble == 15 || l_nibble == 15 {
            return Err(Errno::Einval);
        }
        let mut opt_off = off.checked_add(1).ok_or(Errno::Einval)?;
        let (delta, d_adv) = decode_ext(after_token, opt_off, d_nibble)?;
        opt_off = opt_off.checked_add(d_adv).ok_or(Errno::Einval)?;
        let (val_len, l_adv) = decode_ext(after_token, opt_off, l_nibble)?;
        opt_off = opt_off.checked_add(l_adv).ok_or(Errno::Einval)?;
        last_num = last_num.checked_add(delta).ok_or(Errno::Einval)?;
        let next_off = opt_off
            .checked_add(usize::from(val_len))
            .ok_or(Errno::Einval)?;
        if next_off > after_token.len() {
            return Err(Errno::Einval);
        }
        off = next_off;
    }

    let (options_raw, payload) = match marker_pos {
        Some(pos) => {
            let opts = after_token.get(..pos).ok_or(Errno::Einval)?;
            let pay = after_token
                .get(pos.saturating_add(1)..)
                .ok_or(Errno::Einval)?;
            if pay.is_empty() {
                return Err(Errno::Einval);
            }
            (opts, pay)
        }
        None => (after_token, &[][..]),
    };

    Ok(CoapMessage {
        version,
        msg_type,
        code,
        message_id,
        token,
        options_raw,
        payload,
    })
}

/// Encodes an RFC 7252 CoAP message into `out`, returning total bytes written.
///
/// Validates `msg_type <= 3` and `token.len() <= 8` (returning
/// [`Errno::Einval`] on violation). Writes the `0xFF` payload marker only when
/// `payload` is non-empty. Returns [`Errno::Enomem`] if `out` is too small.
pub fn encode(
    msg_type: u8,
    code: u8,
    message_id: u16,
    token: &[u8],
    options_raw: &[u8],
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    if msg_type > TYPE_RST || token.len() > MAX_TOKEN_LEN {
        return Err(Errno::Einval);
    }
    let marker_len = usize::from(!payload.is_empty());
    let total = COAP_HEADER_LEN
        .checked_add(token.len())
        .and_then(|v| v.checked_add(options_raw.len()))
        .and_then(|v| v.checked_add(marker_len))
        .and_then(|v| v.checked_add(payload.len()))
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    let tkl = u8::try_from(token.len()).map_err(|_| Errno::Einval)?;
    if let Some(b0) = dst.first_mut() {
        *b0 = (COAP_VERSION << 6) | (msg_type << 4) | tkl;
    }
    if let Some(b1) = dst.get_mut(1) {
        *b1 = code;
    }
    if let Some(id_dst) = dst.get_mut(2..4) {
        id_dst.copy_from_slice(&message_id.to_be_bytes());
    }
    let mut off = COAP_HEADER_LEN;
    let tok_end = off.checked_add(token.len()).ok_or(Errno::Enomem)?;
    if let Some(s) = dst.get_mut(off..tok_end) {
        s.copy_from_slice(token);
    }
    off = tok_end;

    let opt_end = off.checked_add(options_raw.len()).ok_or(Errno::Enomem)?;
    if let Some(s) = dst.get_mut(off..opt_end) {
        s.copy_from_slice(options_raw);
    }
    off = opt_end;

    if !payload.is_empty() {
        if let Some(m) = dst.get_mut(off) {
            *m = PAYLOAD_MARKER;
        }
        off = off.checked_add(1).ok_or(Errno::Enomem)?;
        let pay_end = off.checked_add(payload.len()).ok_or(Errno::Enomem)?;
        if let Some(s) = dst.get_mut(off..pay_end) {
            s.copy_from_slice(payload);
        }
    }
    Ok(total)
}

fn decode_ext(buf: &[u8], off: usize, nibble: u8) -> Result<(u16, usize), Errno> {
    match nibble {
        0..=12 => Ok((u16::from(nibble), 0)),
        13 => {
            let b = buf.get(off).copied().ok_or(Errno::Einval)?;
            Ok((u16::from(b).saturating_add(13), 1))
        }
        14 => {
            let end = off.checked_add(2).ok_or(Errno::Einval)?;
            let s = buf.get(off..end).ok_or(Errno::Einval)?;
            let hi = s.first().copied().ok_or(Errno::Einval)?;
            let lo = s.get(1).copied().ok_or(Errno::Einval)?;
            let v = u16::from_be_bytes([hi, lo])
                .checked_add(269)
                .ok_or(Errno::Einval)?;
            Ok((v, 2))
        }
        _ => Err(Errno::Einval),
    }
}