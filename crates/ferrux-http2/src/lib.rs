#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation RFC 9113 HTTP/2 binary frame header,
//! connection preface, and SETTINGS parameter codec.

use ferrux_types::Errno;

/// Length of the fixed HTTP/2 frame header in bytes.
pub const FRAME_HEADER_LEN: usize = 9;

/// Default maximum HTTP/2 frame payload size (RFC 9113 Section 4.2).
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;

/// Maximum representable 24-bit HTTP/2 frame payload size (`2^24 - 1`).
pub const MAX_FRAME_SIZE_LIMIT: u32 = 16_777_215;

/// HTTP/2 client connection preface (RFC 9113 Section 3.4).
pub const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Frame type: DATA.
pub const FT_DATA: u8 = 0x0;
/// Frame type: HEADERS.
pub const FT_HEADERS: u8 = 0x1;
/// Frame type: PRIORITY.
pub const FT_PRIORITY: u8 = 0x2;
/// Frame type: RST_STREAM.
pub const FT_RST_STREAM: u8 = 0x3;
/// Frame type: SETTINGS.
pub const FT_SETTINGS: u8 = 0x4;
/// Frame type: PUSH_PROMISE.
pub const FT_PUSH_PROMISE: u8 = 0x5;
/// Frame type: PING.
pub const FT_PING: u8 = 0x6;
/// Frame type: GOAWAY.
pub const FT_GOAWAY: u8 = 0x7;
/// Frame type: WINDOW_UPDATE.
pub const FT_WINDOW_UPDATE: u8 = 0x8;
/// Frame type: CONTINUATION.
pub const FT_CONTINUATION: u8 = 0x9;

/// Flag: END_STREAM (DATA, HEADERS).
pub const FLAG_END_STREAM: u8 = 0x1;
/// Flag: ACK (SETTINGS, PING).
pub const FLAG_ACK: u8 = 0x1;
/// Flag: END_HEADERS (HEADERS, PUSH_PROMISE, CONTINUATION).
pub const FLAG_END_HEADERS: u8 = 0x4;
/// Flag: PADDED (DATA, HEADERS, PUSH_PROMISE).
pub const FLAG_PADDED: u8 = 0x8;

/// Maximum valid 31-bit HTTP/2 stream identifier.
const MAX_STREAM_ID: u32 = 0x7FFF_FFFF;

/// Length of a single HTTP/2 SETTINGS parameter entry in bytes.
const SETTING_PARAM_LEN: usize = 6;

/// Fixed 9-byte RFC 9113 HTTP/2 frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// 24-bit payload length (`0..=MAX_FRAME_SIZE_LIMIT`).
    pub length: u32,
    /// 8-bit frame type identifier.
    pub frame_type: u8,
    /// 8-bit frame-specific flags.
    pub flags: u8,
    /// 31-bit stream identifier (reserved top bit masked off).
    pub stream_id: u32,
}

/// Single 6-byte RFC 9113 HTTP/2 SETTINGS parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingParam {
    /// 16-bit setting identifier.
    pub id: u16,
    /// 32-bit setting value.
    pub value: u32,
}

/// Zero-allocation iterator over 6-byte SETTINGS parameters.
#[derive(Clone, Debug)]
pub struct SettingsIter<'a> {
    rest: &'a [u8],
}

impl<'a> SettingsIter<'a> {
    /// Creates a new iterator over a SETTINGS frame payload.
    ///
    /// Returns `Err(Errno::Einval)` if `payload.len()` is not a multiple of 6.
    pub fn new(payload: &'a [u8]) -> Result<Self, Errno> {
        if !payload.len().is_multiple_of(SETTING_PARAM_LEN) {
            return Err(Errno::Einval);
        }
        Ok(Self { rest: payload })
    }
}

impl Iterator for SettingsIter<'_> {
    type Item = SettingParam;

    fn next(&mut self) -> Option<Self::Item> {
        let entry = self.rest.get(..SETTING_PARAM_LEN)?;
        self.rest = self.rest.get(SETTING_PARAM_LEN..)?;

        let id = u16::from_be_bytes([*entry.first()?, *entry.get(1)?]);
        let value = u32::from_be_bytes([
            *entry.get(2)?,
            *entry.get(3)?,
            *entry.get(4)?,
            *entry.get(5)?,
        ]);

        Some(SettingParam { id, value })
    }
}

/// Parses a single RFC 9113 HTTP/2 frame from the start of `buf`.
///
/// Requires `buf.len() >= 9`, reads the 24-bit big-endian payload length,
/// masks the reserved top bit of `stream_id` (`& 0x7FFF_FFFF`), and validates
/// `9 + length <= buf.len()`. Returns `(header, payload, remaining)`.
pub fn parse_frame(buf: &[u8]) -> Result<(FrameHeader, &[u8], &[u8]), Errno> {
    let hdr_bytes = buf.get(..FRAME_HEADER_LEN).ok_or(Errno::Einval)?;
    let after_hdr = buf.get(FRAME_HEADER_LEN..).ok_or(Errno::Einval)?;

    let length = u32::from_be_bytes([
        0,
        *hdr_bytes.first().ok_or(Errno::Einval)?,
        *hdr_bytes.get(1).ok_or(Errno::Einval)?,
        *hdr_bytes.get(2).ok_or(Errno::Einval)?,
    ]);
    let frame_type = *hdr_bytes.get(3).ok_or(Errno::Einval)?;
    let flags = *hdr_bytes.get(4).ok_or(Errno::Einval)?;
    let stream_id = u32::from_be_bytes([
        *hdr_bytes.get(5).ok_or(Errno::Einval)?,
        *hdr_bytes.get(6).ok_or(Errno::Einval)?,
        *hdr_bytes.get(7).ok_or(Errno::Einval)?,
        *hdr_bytes.get(8).ok_or(Errno::Einval)?,
    ]) & MAX_STREAM_ID;

    let payload_len = usize::try_from(length).map_err(|_| Errno::Einval)?;
    let payload = after_hdr.get(..payload_len).ok_or(Errno::Einval)?;
    let remaining = after_hdr.get(payload_len..).ok_or(Errno::Einval)?;

    Ok((
        FrameHeader {
            length,
            frame_type,
            flags,
            stream_id,
        },
        payload,
        remaining,
    ))
}

/// Encodes an RFC 9113 HTTP/2 frame header and `payload` into `out`.
///
/// Validates `payload.len() <= MAX_FRAME_SIZE_LIMIT` and
/// `hdr.stream_id <= 0x7FFF_FFFF`. Writes the payload length (not `hdr.length`)
/// into the 24-bit length field. Returns total bytes written, or
/// `Err(Errno::Enomem)` if `out` is too small.
pub fn encode_frame(hdr: &FrameHeader, payload: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| Errno::Einval)?;
    if payload_len > MAX_FRAME_SIZE_LIMIT || hdr.stream_id > MAX_STREAM_ID {
        return Err(Errno::Einval);
    }

    let total = FRAME_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(hdr_dst) = dst.get_mut(..FRAME_HEADER_LEN) {
        let len_be = payload_len.to_be_bytes();
        let sid_be = hdr.stream_id.to_be_bytes();
        let (Some(&l1), Some(&l2), Some(&l3)) = (len_be.get(1), len_be.get(2), len_be.get(3)) else {
            return Err(Errno::Einval);
        };
        let (Some(&s0), Some(&s1), Some(&s2), Some(&s3)) =
            (sid_be.first(), sid_be.get(1), sid_be.get(2), sid_be.get(3))
        else {
            return Err(Errno::Einval);
        };
        hdr_dst.copy_from_slice(&[l1, l2, l3, hdr.frame_type, hdr.flags, s0, s1, s2, s3]);
    }

    if let Some(body_dst) = dst.get_mut(FRAME_HEADER_LEN..total) {
        body_dst.copy_from_slice(payload);
    }

    Ok(total)
}
