//! Deterministic, zero-allocation MongoDB Wire Protocol 16-byte `MsgHeader`
//! and `OP_MSG` (2013) framing codec (little-endian order).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard MongoDB TCP port (`27017`).
pub const MONGODB_PORT: u16 = 27017;
/// Fixed length of the MongoDB wire protocol `MsgHeader` (`16` bytes).
pub const MSG_HEADER_LEN: usize = 16;
/// `OP_COMPRESSED` opcode (`2012`).
pub const OP_COMPRESSED: u32 = 2012;
/// `OP_MSG` opcode (`2013`).
pub const OP_MSG: u32 = 2013;

/// Parsed 16-byte MongoDB wire protocol `MsgHeader`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsgHeader {
    /// Total message length in bytes, including this 16-byte header.
    pub message_length: u32,
    /// Client/server request identifier.
    pub request_id: i32,
    /// Request identifier from the original request (for responses).
    pub response_to: i32,
    /// Request/response opcode (e.g. [`OP_MSG`], [`OP_COMPRESSED`]).
    pub op_code: u32,
}

/// Parses a 16-byte MongoDB `MsgHeader` and slices its body and remainder.
///
/// Requires `buf.len() >= 16`, `message_length >= 16`, and
/// `message_length as usize <= buf.len()` (else [`Errno::Einval`]).
pub fn parse_header(buf: &[u8]) -> Result<(MsgHeader, &[u8], &[u8]), Errno> {
    let hdr = buf.get(..MSG_HEADER_LEN).ok_or(Errno::Einval)?;
    let message_length = read_u32_le(hdr, 0)?;
    let request_id = read_i32_le(hdr, 4)?;
    let response_to = read_i32_le(hdr, 8)?;
    let op_code = read_u32_le(hdr, 12)?;

    let total_len = usize::try_from(message_length).map_err(|_| Errno::Einval)?;
    if total_len < MSG_HEADER_LEN || total_len > buf.len() {
        return Err(Errno::Einval);
    }

    let body = buf.get(MSG_HEADER_LEN..total_len).ok_or(Errno::Einval)?;
    let remainder = buf.get(total_len..).ok_or(Errno::Einval)?;
    Ok((
        MsgHeader {
            message_length,
            request_id,
            response_to,
            op_code,
        },
        body,
        remainder,
    ))
}

/// Encodes a 16-byte LE `MsgHeader` followed by `body` into `out`.
///
/// Rejects total lengths exceeding `i32::MAX` with [`Errno::Einval`], and
/// returns [`Errno::Enomem`] if `out` is too short.
pub fn encode_header(
    request_id: i32,
    response_to: i32,
    op_code: u32,
    body: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let total = MSG_HEADER_LEN
        .checked_add(body.len())
        .ok_or(Errno::Einval)?;
    let total_i32 = i32::try_from(total).map_err(|_| Errno::Einval)?;
    let message_length = u32::try_from(total_i32).map_err(|_| Errno::Einval)?;

    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;
    write_u32_le(dst, 0, message_length)?;
    write_i32_le(dst, 4, request_id)?;
    write_i32_le(dst, 8, response_to)?;
    write_u32_le(dst, 12, op_code)?;
    if let Some(body_dst) = dst.get_mut(MSG_HEADER_LEN..total) {
        body_dst.copy_from_slice(body);
    }
    Ok(total)
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let mut b = [0u8; 4];
    b.copy_from_slice(s);
    Ok(u32::from_le_bytes(b))
}

fn read_i32_le(buf: &[u8], offset: usize) -> Result<i32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let mut b = [0u8; 4];
    b.copy_from_slice(s);
    Ok(i32::from_le_bytes(b))
}

fn write_u32_le(out: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    s.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_i32_le(out: &mut [u8], offset: usize, val: i32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    s.copy_from_slice(&val.to_le_bytes());
    Ok(())
}
