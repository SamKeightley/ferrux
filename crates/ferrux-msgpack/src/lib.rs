//! Deterministic, zero-allocation MessagePack Format Marker and Header codec and validator
//! (big-endian wire layout).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
fn fnv1a_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn read_u16_be(buf: &[u8], off: usize) -> Result<u16, Errno> {
    let b0 = buf.get(off).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(off.saturating_add(1)).copied().ok_or(Errno::Einval)?;
    Ok(u16::from_be_bytes([b0, b1]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let b0 = buf.get(off).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(off.saturating_add(1)).copied().ok_or(Errno::Einval)?;
    let b2 = buf.get(off.saturating_add(2)).copied().ok_or(Errno::Einval)?;
    let b3 = buf.get(off.saturating_add(3)).copied().ok_or(Errno::Einval)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn read_u64_be(buf: &[u8], off: usize) -> Result<u64, Errno> {
    let hi = read_u32_be(buf, off)?;
    let lo = read_u32_be(buf, off.saturating_add(4))?;
    Ok(((hi as u64) << 32) | (lo as u64))
}

/// Complete classification of a MessagePack format marker byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MsgPackMarker {
    /// Positive fixint (`0x00..=0x7F`).
    PosFixInt(u8),
    /// Fixmap (`0x80..=0x8F`).
    FixMap(u8),
    /// Fixarray (`0x90..=0x9F`).
    FixArray(u8),
    /// Fixstr (`0xA0..=0xBF`).
    FixStr(u8),
    /// Nil (`0xC0`).
    Nil,
    /// Never-used reserved byte (`0xC1`).
    NeverUsed,
    /// Boolean (`0xC2` false, `0xC3` true).
    Bool(bool),
    /// 8-bit length binary (`0xC4`).
    Bin8,
    /// 16-bit length binary (`0xC5`).
    Bin16,
    /// 32-bit length binary (`0xC6`).
    Bin32,
    /// 8-bit length extension (`0xC7`).
    Ext8,
    /// 16-bit length extension (`0xC8`).
    Ext16,
    /// 32-bit length extension (`0xC9`).
    Ext32,
    /// IEEE 754 binary32 float (`0xCA`).
    Float32,
    /// IEEE 754 binary64 float (`0xCB`).
    Float64,
    /// 8-bit unsigned int (`0xCC`).
    Uint8,
    /// 16-bit unsigned int (`0xCD`).
    Uint16,
    /// 32-bit unsigned int (`0xCE`).
    Uint32,
    /// 64-bit unsigned int (`0xCF`).
    Uint64,
    /// 8-bit signed int (`0xD0`).
    Int8,
    /// 16-bit signed int (`0xD1`).
    Int16,
    /// 32-bit signed int (`0xD2`).
    Int32,
    /// 64-bit signed int (`0xD3`).
    Int64,
    /// 1-byte fixed extension (`0xD4`).
    FixExt1,
    /// 2-byte fixed extension (`0xD5`).
    FixExt2,
    /// 4-byte fixed extension (`0xD6`).
    FixExt4,
    /// 8-byte fixed extension (`0xD7`).
    FixExt8,
    /// 16-byte fixed extension (`0xD8`).
    FixExt16,
    /// 8-bit length string (`0xD9`).
    Str8,
    /// 16-bit length string (`0xDA`).
    Str16,
    /// 32-bit length string (`0xDB`).
    Str32,
    /// 16-bit length array (`0xDC`).
    Array16,
    /// 32-bit length array (`0xDD`).
    Array32,
    /// 16-bit length map (`0xDE`).
    Map16,
    /// 32-bit length map (`0xDF`).
    Map32,
    /// Negative fixint (`0xE0..=0xFF`).
    NegFixInt(i8),
}

impl MsgPackMarker {
    /// Classifies any raw byte into a [`MsgPackMarker`].
    pub const fn classify(byte: u8) -> Self {
        match byte {
            0x00..=0x7F => Self::PosFixInt(byte),
            0x80..=0x8F => Self::FixMap(byte & 0x0F),
            0x90..=0x9F => Self::FixArray(byte & 0x0F),
            0xA0..=0xBF => Self::FixStr(byte & 0x1F),
            0xC0 => Self::Nil,
            0xC1 => Self::NeverUsed,
            0xC2 => Self::Bool(false),
            0xC3 => Self::Bool(true),
            0xC4 => Self::Bin8,
            0xC5 => Self::Bin16,
            0xC6 => Self::Bin32,
            0xC7 => Self::Ext8,
            0xC8 => Self::Ext16,
            0xC9 => Self::Ext32,
            0xCA => Self::Float32,
            0xCB => Self::Float64,
            0xCC => Self::Uint8,
            0xCD => Self::Uint16,
            0xCE => Self::Uint32,
            0xCF => Self::Uint64,
            0xD0 => Self::Int8,
            0xD1 => Self::Int16,
            0xD2 => Self::Int32,
            0xD3 => Self::Int64,
            0xD4 => Self::FixExt1,
            0xD5 => Self::FixExt2,
            0xD6 => Self::FixExt4,
            0xD7 => Self::FixExt8,
            0xD8 => Self::FixExt16,
            0xD9 => Self::Str8,
            0xDA => Self::Str16,
            0xDB => Self::Str32,
            0xDC => Self::Array16,
            0xDD => Self::Array32,
            0xDE => Self::Map16,
            0xDF => Self::Map32,
            0xE0..=0xFF => Self::NegFixInt(byte as i8),
        }
    }

    /// Parses a marker byte while rejecting the reserved `0xC1` byte with [`Errno::Einval`].
    pub const fn from_byte(byte: u8) -> Result<Self, Errno> {
        let marker = Self::classify(byte);
        if matches!(marker, Self::NeverUsed) {
            return Err(Errno::Einval);
        }
        Ok(marker)
    }

    /// Encodes the marker back to its canonical single wire byte.
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::PosFixInt(v) => v & 0x7F,
            Self::FixMap(n) => 0x80 | (n & 0x0F),
            Self::FixArray(n) => 0x90 | (n & 0x0F),
            Self::FixStr(n) => 0xA0 | (n & 0x1F),
            Self::Nil => 0xC0,
            Self::NeverUsed => 0xC1,
            Self::Bool(false) => 0xC2,
            Self::Bool(true) => 0xC3,
            Self::Bin8 => 0xC4,
            Self::Bin16 => 0xC5,
            Self::Bin32 => 0xC6,
            Self::Ext8 => 0xC7,
            Self::Ext16 => 0xC8,
            Self::Ext32 => 0xC9,
            Self::Float32 => 0xCA,
            Self::Float64 => 0xCB,
            Self::Uint8 => 0xCC,
            Self::Uint16 => 0xCD,
            Self::Uint32 => 0xCE,
            Self::Uint64 => 0xCF,
            Self::Int8 => 0xD0,
            Self::Int16 => 0xD1,
            Self::Int32 => 0xD2,
            Self::Int64 => 0xD3,
            Self::FixExt1 => 0xD4,
            Self::FixExt2 => 0xD5,
            Self::FixExt4 => 0xD6,
            Self::FixExt8 => 0xD7,
            Self::FixExt16 => 0xD8,
            Self::Str8 => 0xD9,
            Self::Str16 => 0xDA,
            Self::Str32 => 0xDB,
            Self::Array16 => 0xDC,
            Self::Array32 => 0xDD,
            Self::Map16 => 0xDE,
            Self::Map32 => 0xDF,
            Self::NegFixInt(v) => (v as u8) | 0xE0,
        }
    }

    /// Computes a deterministic 64-bit FNV-1a digest of this marker.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &[self.to_byte()])
    }
}

fn write_slice(out: &mut [u8], src: &[u8]) -> Result<usize, Errno> {
    if out.len() < src.len() {
        return Err(Errno::Einval);
    }
    for (dst, &b) in out.iter_mut().zip(src.iter()) {
        *dst = b;
    }
    Ok(src.len())
}

/// Encodes `val` in its smallest canonical MessagePack unsigned integer representation.
pub fn encode_u64(val: u64, out: &mut [u8]) -> Result<usize, Errno> {
    if val <= 0x7F {
        write_slice(out, &[val as u8])
    } else if val <= u8::MAX as u64 {
        write_slice(out, &[0xCC, val as u8])
    } else if val <= u16::MAX as u64 {
        let b = (val as u16).to_be_bytes();
        write_slice(out, &[0xCD, b[0], b[1]])
    } else if val <= u32::MAX as u64 {
        let b = (val as u32).to_be_bytes();
        write_slice(out, &[0xCE, b[0], b[1], b[2], b[3]])
    } else {
        let b = val.to_be_bytes();
        write_slice(out, &[0xCF, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
}

/// Decodes a MessagePack unsigned integer, returning `(value, bytes_consumed)`.
pub fn decode_u64(bytes: &[u8]) -> Result<(u64, usize), Errno> {
    let first = bytes.first().copied().ok_or(Errno::Einval)?;
    match MsgPackMarker::from_byte(first)? {
        MsgPackMarker::PosFixInt(v) => Ok((v as u64, 1)),
        MsgPackMarker::Uint8 => {
            let v = bytes.get(1).copied().ok_or(Errno::Einval)?;
            Ok((v as u64, 2))
        }
        MsgPackMarker::Uint16 => Ok((read_u16_be(bytes, 1)? as u64, 3)),
        MsgPackMarker::Uint32 => Ok((read_u32_be(bytes, 1)? as u64, 5)),
        MsgPackMarker::Uint64 => Ok((read_u64_be(bytes, 1)?, 9)),
        _ => Err(Errno::Einval),
    }
}

/// Encodes `val` in its smallest canonical MessagePack signed integer representation.
pub fn encode_i64(val: i64, out: &mut [u8]) -> Result<usize, Errno> {
    if val >= 0 {
        return encode_u64(val as u64, out);
    }
    if val >= -32 {
        write_slice(out, &[(val as i8) as u8])
    } else if val >= i8::MIN as i64 {
        write_slice(out, &[0xD0, (val as i8) as u8])
    } else if val >= i16::MIN as i64 {
        let b = (val as i16).to_be_bytes();
        write_slice(out, &[0xD1, b[0], b[1]])
    } else if val >= i32::MIN as i64 {
        let b = (val as i32).to_be_bytes();
        write_slice(out, &[0xD2, b[0], b[1], b[2], b[3]])
    } else {
        let b = val.to_be_bytes();
        write_slice(out, &[0xD3, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
}

/// Decodes a MessagePack signed integer, returning `(value, bytes_consumed)`.
pub fn decode_i64(bytes: &[u8]) -> Result<(i64, usize), Errno> {
    let first = bytes.first().copied().ok_or(Errno::Einval)?;
    match MsgPackMarker::from_byte(first)? {
        MsgPackMarker::PosFixInt(v) => Ok((v as i64, 1)),
        MsgPackMarker::NegFixInt(v) => Ok((v as i64, 1)),
        MsgPackMarker::Int8 => {
            let v = bytes.get(1).copied().ok_or(Errno::Einval)? as i8;
            Ok((v as i64, 2))
        }
        MsgPackMarker::Int16 => Ok(((read_u16_be(bytes, 1)? as i16) as i64, 3)),
        MsgPackMarker::Int32 => Ok(((read_u32_be(bytes, 1)? as i32) as i64, 5)),
        MsgPackMarker::Int64 => Ok((read_u64_be(bytes, 1)? as i64, 9)),
        _ => Err(Errno::Einval),
    }
}

/// Encodes a canonical MessagePack string length header.
pub fn encode_str_len(len: u32, out: &mut [u8]) -> Result<usize, Errno> {
    if len <= 31 {
        write_slice(out, &[0xA0 | (len as u8)])
    } else if len <= u8::MAX as u32 {
        write_slice(out, &[0xD9, len as u8])
    } else if len <= u16::MAX as u32 {
        let b = (len as u16).to_be_bytes();
        write_slice(out, &[0xDA, b[0], b[1]])
    } else {
        let b = len.to_be_bytes();
        write_slice(out, &[0xDB, b[0], b[1], b[2], b[3]])
    }
}

/// Decodes a MessagePack string length header, returning `(len, bytes_consumed)`.
pub fn decode_str_len(bytes: &[u8]) -> Result<(u32, usize), Errno> {
    let first = bytes.first().copied().ok_or(Errno::Einval)?;
    match MsgPackMarker::from_byte(first)? {
        MsgPackMarker::FixStr(n) => Ok((n as u32, 1)),
        MsgPackMarker::Str8 => Ok((bytes.get(1).copied().ok_or(Errno::Einval)? as u32, 2)),
        MsgPackMarker::Str16 => Ok((read_u16_be(bytes, 1)? as u32, 3)),
        MsgPackMarker::Str32 => Ok((read_u32_be(bytes, 1)?, 5)),
        _ => Err(Errno::Einval),
    }
}

/// Encodes a canonical MessagePack binary length header.
pub fn encode_bin_len(len: u32, out: &mut [u8]) -> Result<usize, Errno> {
    if len <= u8::MAX as u32 {
        write_slice(out, &[0xC4, len as u8])
    } else if len <= u16::MAX as u32 {
        let b = (len as u16).to_be_bytes();
        write_slice(out, &[0xC5, b[0], b[1]])
    } else {
        let b = len.to_be_bytes();
        write_slice(out, &[0xC6, b[0], b[1], b[2], b[3]])
    }
}

/// Decodes a MessagePack binary length header, returning `(len, bytes_consumed)`.
pub fn decode_bin_len(bytes: &[u8]) -> Result<(u32, usize), Errno> {
    let first = bytes.first().copied().ok_or(Errno::Einval)?;
    match MsgPackMarker::from_byte(first)? {
        MsgPackMarker::Bin8 => Ok((bytes.get(1).copied().ok_or(Errno::Einval)? as u32, 2)),
        MsgPackMarker::Bin16 => Ok((read_u16_be(bytes, 1)? as u32, 3)),
        MsgPackMarker::Bin32 => Ok((read_u32_be(bytes, 1)?, 5)),
        _ => Err(Errno::Einval),
    }
}

/// Encodes a canonical MessagePack array length header.
pub fn encode_array_len(len: u32, out: &mut [u8]) -> Result<usize, Errno> {
    if len <= 15 {
        write_slice(out, &[0x90 | (len as u8)])
    } else if len <= u16::MAX as u32 {
        let b = (len as u16).to_be_bytes();
        write_slice(out, &[0xDC, b[0], b[1]])
    } else {
        let b = len.to_be_bytes();
        write_slice(out, &[0xDD, b[0], b[1], b[2], b[3]])
    }
}

/// Decodes a MessagePack array length header, returning `(len, bytes_consumed)`.
pub fn decode_array_len(bytes: &[u8]) -> Result<(u32, usize), Errno> {
    let first = bytes.first().copied().ok_or(Errno::Einval)?;
    match MsgPackMarker::from_byte(first)? {
        MsgPackMarker::FixArray(n) => Ok((n as u32, 1)),
        MsgPackMarker::Array16 => Ok((read_u16_be(bytes, 1)? as u32, 3)),
        MsgPackMarker::Array32 => Ok((read_u32_be(bytes, 1)?, 5)),
        _ => Err(Errno::Einval),
    }
}

/// Encodes a canonical MessagePack map length header.
pub fn encode_map_len(len: u32, out: &mut [u8]) -> Result<usize, Errno> {
    if len <= 15 {
        write_slice(out, &[0x80 | (len as u8)])
    } else if len <= u16::MAX as u32 {
        let b = (len as u16).to_be_bytes();
        write_slice(out, &[0xDE, b[0], b[1]])
    } else {
        let b = len.to_be_bytes();
        write_slice(out, &[0xDF, b[0], b[1], b[2], b[3]])
    }
}

/// Decodes a MessagePack map length header, returning `(len, bytes_consumed)`.
pub fn decode_map_len(bytes: &[u8]) -> Result<(u32, usize), Errno> {
    let first = bytes.first().copied().ok_or(Errno::Einval)?;
    match MsgPackMarker::from_byte(first)? {
        MsgPackMarker::FixMap(n) => Ok((n as u32, 1)),
        MsgPackMarker::Map16 => Ok((read_u16_be(bytes, 1)? as u32, 3)),
        MsgPackMarker::Map32 => Ok((read_u32_be(bytes, 1)?, 5)),
        _ => Err(Errno::Einval),
    }
}