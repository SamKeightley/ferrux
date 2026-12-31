//! Deterministic, zero-allocation Memcached binary protocol 24-byte header
//! codec (big-endian network order).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Default TCP/UDP port for Memcached.
pub const MEMCACHED_PORT: u16 = 11211;
/// Fixed length of the Memcached binary protocol header in bytes.
pub const MC_HEADER_LEN: usize = 24;
/// Magic byte for request packets.
pub const MC_MAGIC_REQ: u8 = 0x80;
/// Magic byte for response packets.
pub const MC_MAGIC_RESP: u8 = 0x81;
/// Opcode for GET.
pub const OP_GET: u8 = 0x00;
/// Opcode for SET.
pub const OP_SET: u8 = 0x01;
/// Opcode for ADD.
pub const OP_ADD: u8 = 0x02;
/// Opcode for DELETE.
pub const OP_DELETE: u8 = 0x04;

/// Parsed 24-byte Memcached binary protocol packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemcachedHeader {
    /// Magic byte ([`MC_MAGIC_REQ`] or [`MC_MAGIC_RESP`]).
    pub magic: u8,
    /// Command opcode.
    pub opcode: u8,
    /// Length of the key in bytes.
    pub key_len: u16,
    /// Length of the command extras in bytes.
    pub extras_len: u8,
    /// Data type field.
    pub data_type: u8,
    /// Virtual bucket ID (requests) or status code (responses).
    pub vbucket_or_status: u16,
    /// Total body length (`extras_len + key_len + value_len`).
    pub total_body_len: u32,
    /// Opaque correlation value echoed back in responses.
    pub opaque: u32,
    /// Compare-and-swap (CAS) unique data version identifier.
    pub cas: u64,
}

fn read_be_u16(buf: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *s.first().ok_or(Errno::Einval)?;
    let b1 = *s.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_be_bytes([b0, b1]))
}

fn read_be_u32(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *s.first().ok_or(Errno::Einval)?;
    let b1 = *s.get(1).ok_or(Errno::Einval)?;
    let b2 = *s.get(2).ok_or(Errno::Einval)?;
    let b3 = *s.get(3).ok_or(Errno::Einval)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn read_be_u64(buf: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *s.first().ok_or(Errno::Einval)?;
    let b1 = *s.get(1).ok_or(Errno::Einval)?;
    let b2 = *s.get(2).ok_or(Errno::Einval)?;
    let b3 = *s.get(3).ok_or(Errno::Einval)?;
    let b4 = *s.get(4).ok_or(Errno::Einval)?;
    let b5 = *s.get(5).ok_or(Errno::Einval)?;
    let b6 = *s.get(6).ok_or(Errno::Einval)?;
    let b7 = *s.get(7).ok_or(Errno::Einval)?;
    Ok(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
}

fn write_slice(out: &mut [u8], offset: usize, data: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(data.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    dst.copy_from_slice(data);
    Ok(())
}

/// Parses a Memcached binary protocol packet from the front of `buf`.
///
/// Validates `buf.len() >= 24`, `magic` in `[MC_MAGIC_REQ, MC_MAGIC_RESP]`,
/// `extras_len + key_len <= total_body_len`, and `24 + total_body_len <= buf.len()`
/// using checked arithmetic. Returns `(header, extras, key, value, remainder)`
/// borrowing directly from `buf`.
#[allow(clippy::type_complexity)]
pub fn parse_packet(buf: &[u8]) -> Result<(MemcachedHeader, &[u8], &[u8], &[u8], &[u8]), Errno> {
    let hdr = buf.get(..MC_HEADER_LEN).ok_or(Errno::Einval)?;
    let magic = *hdr.first().ok_or(Errno::Einval)?;
    if magic != MC_MAGIC_REQ && magic != MC_MAGIC_RESP {
        return Err(Errno::Einval);
    }

    let opcode = *hdr.get(1).ok_or(Errno::Einval)?;
    let key_len = read_be_u16(hdr, 2)?;
    let extras_len = *hdr.get(4).ok_or(Errno::Einval)?;
    let data_type = *hdr.get(5).ok_or(Errno::Einval)?;
    let vbucket_or_status = read_be_u16(hdr, 6)?;
    let total_body_len = read_be_u32(hdr, 8)?;
    let opaque = read_be_u32(hdr, 12)?;
    let cas = read_be_u64(hdr, 16)?;

    let extras_usize = usize::from(extras_len);
    let key_usize = usize::from(key_len);
    let body_usize = usize::try_from(total_body_len).map_err(|_| Errno::Einval)?;

    let extras_plus_key = extras_usize.checked_add(key_usize).ok_or(Errno::Einval)?;
    if extras_plus_key > body_usize {
        return Err(Errno::Einval);
    }

    let pkt_end = MC_HEADER_LEN.checked_add(body_usize).ok_or(Errno::Einval)?;
    if pkt_end > buf.len() {
        return Err(Errno::Einval);
    }

    let extras_end = MC_HEADER_LEN
        .checked_add(extras_usize)
        .ok_or(Errno::Einval)?;
    let key_end = extras_end.checked_add(key_usize).ok_or(Errno::Einval)?;

    let extras = buf.get(MC_HEADER_LEN..extras_end).ok_or(Errno::Einval)?;
    let key = buf.get(extras_end..key_end).ok_or(Errno::Einval)?;
    let value = buf.get(key_end..pkt_end).ok_or(Errno::Einval)?;
    let remainder = buf.get(pkt_end..).ok_or(Errno::Einval)?;

    Ok((
        MemcachedHeader {
            magic,
            opcode,
            key_len,
            extras_len,
            data_type,
            vbucket_or_status,
            total_body_len,
            opaque,
            cas,
        },
        extras,
        key,
        value,
        remainder,
    ))
}

/// Encodes a Memcached binary protocol header and payload slices into `out`.
///
/// Computes and writes `extras_len`, `key_len`, and `total_body_len` from the
/// provided slices. Returns `Errno::Einval` for invalid magic or length overflow,
/// and `Errno::Enomem` if `out` is too short.
pub fn encode_packet(
    header: &MemcachedHeader,
    extras: &[u8],
    key: &[u8],
    value: &[u8],
    out: &mut [u8],
) -> Result<usize, Errno> {
    if header.magic != MC_MAGIC_REQ && header.magic != MC_MAGIC_RESP {
        return Err(Errno::Einval);
    }

    let extras_len = u8::try_from(extras.len()).map_err(|_| Errno::Einval)?;
    let key_len = u16::try_from(key.len()).map_err(|_| Errno::Einval)?;
    let body_len = extras
        .len()
        .checked_add(key.len())
        .and_then(|n| n.checked_add(value.len()))
        .ok_or(Errno::Einval)?;
    let total_body_len = u32::try_from(body_len).map_err(|_| Errno::Einval)?;
    let total = MC_HEADER_LEN.checked_add(body_len).ok_or(Errno::Einval)?;

    if out.len() < total {
        return Err(Errno::Enomem);
    }

    *out.first_mut().ok_or(Errno::Enomem)? = header.magic;
    *out.get_mut(1).ok_or(Errno::Enomem)? = header.opcode;
    write_slice(out, 2, &key_len.to_be_bytes())?;
    *out.get_mut(4).ok_or(Errno::Enomem)? = extras_len;
    *out.get_mut(5).ok_or(Errno::Enomem)? = header.data_type;
    write_slice(out, 6, &header.vbucket_or_status.to_be_bytes())?;
    write_slice(out, 8, &total_body_len.to_be_bytes())?;
    write_slice(out, 12, &header.opaque.to_be_bytes())?;
    write_slice(out, 16, &header.cas.to_be_bytes())?;

    let mut pos = MC_HEADER_LEN;
    write_slice(out, pos, extras)?;
    pos = pos.checked_add(extras.len()).ok_or(Errno::Enomem)?;
    write_slice(out, pos, key)?;
    pos = pos.checked_add(key.len()).ok_or(Errno::Enomem)?;
    write_slice(out, pos, value)?;

    Ok(total)
}