//! Deterministic, zero-allocation RAR5 archive signature and base header codec and validator.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Exact 8-byte RAR5 archive signature.
pub const RAR5_SIGNATURE: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

/// Maximum encoded byte length of a 64-bit LEB128-style `vint`.
pub const RAR5_VINT_MAX_LEN: usize = 10;

// FNV-1a 64-bit parameters for deterministic state hashing.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// RAR5 base header types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rar5HeaderType {
    /// Main archive header (`1`).
    Main = 1,
    /// File header (`2`).
    File = 2,
    /// Service header (`3`).
    Service = 3,
    /// Archive encryption header (`4`).
    Crypt = 4,
    /// End of archive header (`5`).
    EndArchive = 5,
}

impl Rar5HeaderType {
    /// Convert a decoded `vint` value into a `Rar5HeaderType`.
    pub const fn from_u64(val: u64) -> Result<Self, Errno> {
        match val {
            1 => Ok(Self::Main),
            2 => Ok(Self::File),
            3 => Ok(Self::Service),
            4 => Ok(Self::Crypt),
            5 => Ok(Self::EndArchive),
            _ => Err(Errno::Einval),
        }
    }

    /// Return the wire numeric value for this header type.
    pub const fn to_u64(self) -> u64 {
        self as u64
    }
}

/// Decoded RAR5 base header prefix (`crc32` + `header_size` + `header_type` + `header_flags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rar5HeaderPrefix {
    /// IEEE CRC-32 checksum (4-byte LE).
    pub crc32: u32,
    /// Header size encoded as `vint`.
    pub header_size: u64,
    /// Header type encoded as `vint`.
    pub header_type: Rar5HeaderType,
    /// Header flags encoded as `vint`.
    pub header_flags: u64,
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Returns `true` if `buf` begins with the exact 8-byte RAR5 signature.
pub fn check_signature(buf: &[u8]) -> bool {
    buf.get(..RAR5_SIGNATURE.len()) == Some(&RAR5_SIGNATURE[..])
}

/// Decode a LEB128-style unsigned 64-bit `vint`, returning `(value, consumed_bytes)`.
///
/// Rejects truncated inputs, encodings longer than 10 bytes, and 64-bit overflow.
pub fn decode_vint(buf: &[u8]) -> Result<(u64, usize), Errno> {
    let mut value: u64 = 0;
    for idx in 0..RAR5_VINT_MAX_LEN {
        let byte = buf.get(idx).copied().ok_or(Errno::Einval)?;
        let low = u64::from(byte & 0x7F);
        let shift = u32::try_from(idx)
            .ok()
            .and_then(|i| i.checked_mul(7))
            .ok_or(Errno::Einval)?;
        if idx == 9 && (low > 1 || (byte & 0x80) != 0) {
            return Err(Errno::Einval);
        }
        let shifted = low.checked_shl(shift).ok_or(Errno::Einval)?;
        value |= shifted;
        if (byte & 0x80) == 0 {
            let consumed = idx.checked_add(1).ok_or(Errno::Einval)?;
            return Ok((value, consumed));
        }
    }
    Err(Errno::Einval)
}

/// Encode an unsigned 64-bit integer as a LEB128-style `vint`, returning bytes written.
pub fn encode_vint(mut value: u64, out: &mut [u8]) -> Result<usize, Errno> {
    for idx in 0..RAR5_VINT_MAX_LEN {
        let mut byte = u8::try_from(value & 0x7F).map_err(|_| Errno::Einval)?;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        let slot = out.get_mut(idx).ok_or(Errno::Einval)?;
        *slot = byte;
        if value == 0 {
            return idx.checked_add(1).ok_or(Errno::Einval);
        }
    }
    Err(Errno::Einval)
}

impl Rar5HeaderPrefix {
    /// Decode a RAR5 base header prefix, returning `(prefix, consumed_bytes)`.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), Errno> {
        let crc_slice = buf.get(0..4).ok_or(Errno::Einval)?;
        let crc_bytes: [u8; 4] = crc_slice.try_into().map_err(|_| Errno::Einval)?;
        let crc32 = u32::from_le_bytes(crc_bytes);
        let mut pos: usize = 4;

        let rest = buf.get(pos..).ok_or(Errno::Einval)?;
        let (header_size, n1) = decode_vint(rest)?;
        pos = pos.checked_add(n1).ok_or(Errno::Einval)?;

        let rest = buf.get(pos..).ok_or(Errno::Einval)?;
        let (raw_type, n2) = decode_vint(rest)?;
        let header_type = Rar5HeaderType::from_u64(raw_type)?;
        pos = pos.checked_add(n2).ok_or(Errno::Einval)?;

        let rest = buf.get(pos..).ok_or(Errno::Einval)?;
        let (header_flags, n3) = decode_vint(rest)?;
        pos = pos.checked_add(n3).ok_or(Errno::Einval)?;

        Ok((
            Self {
                crc32,
                header_size,
                header_type,
                header_flags,
            },
            pos,
        ))
    }

    /// Encode this RAR5 base header prefix into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let crc_dst = out.get_mut(0..4).ok_or(Errno::Einval)?;
        crc_dst.copy_from_slice(&self.crc32.to_le_bytes());
        let mut pos: usize = 4;

        let rest = out.get_mut(pos..).ok_or(Errno::Einval)?;
        let n1 = encode_vint(self.header_size, rest)?;
        pos = pos.checked_add(n1).ok_or(Errno::Einval)?;

        let rest = out.get_mut(pos..).ok_or(Errno::Einval)?;
        let n2 = encode_vint(self.header_type.to_u64(), rest)?;
        pos = pos.checked_add(n2).ok_or(Errno::Einval)?;

        let rest = out.get_mut(pos..).ok_or(Errno::Einval)?;
        let n3 = encode_vint(self.header_flags, rest)?;
        pos = pos.checked_add(n3).ok_or(Errno::Einval)?;

        Ok(pos)
    }

    /// Compute a deterministic 64-bit FNV-1a hash of the header prefix fields.
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &self.crc32.to_le_bytes());
        h = fnv1a_update(h, &self.header_size.to_le_bytes());
        h = fnv1a_update(h, &self.header_type.to_u64().to_le_bytes());
        h = fnv1a_update(h, &self.header_flags.to_le_bytes());
        h
    }
}
