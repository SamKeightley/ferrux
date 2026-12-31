//! Deterministic, zero-allocation XZ (`.xz` 1.1.0) Stream Header and Footer codec and validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Encoded length of an XZ stream header or footer in bytes.
pub const XZ_HEADER_FOOTER_LEN: usize = 12;
/// 6-byte XZ stream header magic (`\xFD7zXZ\x00`).
pub const XZ_HEADER_MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0x00];
/// 2-byte XZ stream footer magic (`YZ`).
pub const XZ_FOOTER_MAGIC: [u8; 2] = *b"YZ";

const IEEE_CRC32_POLY: u32 = 0xEDB8_8320;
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

/// Computes standard IEEE CRC-32 (reflected polynomial `0xEDB8_8320`, init/xor `0xFFFF_FFFF`).
pub fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ IEEE_CRC32_POLY;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let b0 = buf.get(off).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(off.saturating_add(1)).copied().ok_or(Errno::Einval)?;
    let b2 = buf.get(off.saturating_add(2)).copied().ok_or(Errno::Einval)?;
    let b3 = buf.get(off.saturating_add(3)).copied().ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn write_bytes(out: &mut [u8], off: usize, src: &[u8]) {
    for (i, &b) in src.iter().enumerate() {
        if let Some(dst) = out.get_mut(off.saturating_add(i)) {
            *dst = b;
        }
    }
}

/// XZ integrity check type encoded in `flags[1]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum XzCheckType {
    /// No check (`0x00`).
    None = 0,
    /// CRC-32 check (`0x01`).
    Crc32 = 1,
    /// CRC-64 check (`0x04`).
    Crc64 = 4,
    /// SHA-256 check (`0x0A`).
    Sha256 = 10,
}

impl XzCheckType {
    /// Parses a check type from `flags[1]`, rejecting reserved bits and unknown IDs.
    pub const fn from_flag_byte(byte: u8) -> Result<Self, Errno> {
        match byte {
            0 => Ok(Self::None),
            1 => Ok(Self::Crc32),
            4 => Ok(Self::Crc64),
            10 => Ok(Self::Sha256),
            _ => Err(Errno::Einval),
        }
    }
}

fn validate_flags(flags: [u8; 2]) -> Result<XzCheckType, Errno> {
    if flags[0] != 0x00 {
        return Err(Errno::Einval);
    }
    XzCheckType::from_flag_byte(flags[1])
}

/// 12-byte XZ Stream Header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XzStreamHeader {
    /// Stream flags (`flags[0] == 0x00`, `flags[1]` = check type).
    pub flags: [u8; 2],
    /// IEEE CRC-32 of `flags`.
    pub crc32: u32,
}

impl XzStreamHeader {
    /// Creates a new stream header for the given check type with a valid CRC-32.
    pub fn new(check: XzCheckType) -> Self {
        let flags = [0x00, check as u8];
        let crc32 = ieee_crc32(&flags);
        Self { flags, crc32 }
    }

    /// Returns the validated [`XzCheckType`] for this header.
    pub fn check_type(&self) -> Result<XzCheckType, Errno> {
        validate_flags(self.flags)
    }

    /// Encodes the 12-byte stream header with a freshly computed CRC-32.
    pub fn encode(&self) -> [u8; XZ_HEADER_FOOTER_LEN] {
        let mut out = [0u8; XZ_HEADER_FOOTER_LEN];
        write_bytes(&mut out, 0, &XZ_HEADER_MAGIC);
        write_bytes(&mut out, 6, &self.flags);
        let crc = ieee_crc32(&self.flags);
        write_bytes(&mut out, 8, &crc.to_le_bytes());
        out
    }

    /// Decodes and validates a 12-byte XZ Stream Header.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < XZ_HEADER_FOOTER_LEN {
            return Err(Errno::Einval);
        }
        for (i, &expected) in XZ_HEADER_MAGIC.iter().enumerate() {
            if bytes.get(i).copied() != Some(expected) {
                return Err(Errno::Einval);
            }
        }
        let flags = [
            bytes.get(6).copied().ok_or(Errno::Einval)?,
            bytes.get(7).copied().ok_or(Errno::Einval)?,
        ];
        validate_flags(flags)?;
        let stored_crc = read_u32_le(bytes, 8)?;
        if stored_crc != ieee_crc32(&flags) {
            return Err(Errno::Einval);
        }
        Ok(Self {
            flags,
            crc32: stored_crc,
        })
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded header.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}

/// 12-byte XZ Stream Footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XzStreamFooter {
    /// IEEE CRC-32 over bytes `4..10`.
    pub crc32: u32,
    /// Stored backward size word (`actual = (raw + 1) * 4`).
    pub backward_size_raw: u32,
    /// Stream flags matching the corresponding stream header.
    pub flags: [u8; 2],
}

impl XzStreamFooter {
    /// Creates a new stream footer for `backward_size_bytes` (must be non-zero and 4-byte aligned).
    pub fn new(check: XzCheckType, backward_size_bytes: u64) -> Result<Self, Errno> {
        if backward_size_bytes == 0 || (backward_size_bytes & 3) != 0 {
            return Err(Errno::Einval);
        }
        let units = backward_size_bytes >> 2;
        let raw_u64 = units.checked_sub(1).ok_or(Errno::Einval)?;
        let backward_size_raw = u32::try_from(raw_u64).map_err(|_| Errno::Einval)?;
        let flags = [0x00, check as u8];
        let mut body = [0u8; 6];
        write_bytes(&mut body, 0, &backward_size_raw.to_le_bytes());
        write_bytes(&mut body, 4, &flags);
        Ok(Self {
            crc32: ieee_crc32(&body),
            backward_size_raw,
            flags,
        })
    }

    /// Returns the decoded 4-byte-aligned backward size: `(backward_size_raw + 1) * 4`.
    pub const fn backward_size(&self) -> u64 {
        (self.backward_size_raw as u64).saturating_add(1).saturating_mul(4)
    }

    /// Returns the validated [`XzCheckType`] for this footer.
    pub fn check_type(&self) -> Result<XzCheckType, Errno> {
        validate_flags(self.flags)
    }

    /// Encodes the 12-byte stream footer with a freshly computed CRC-32.
    pub fn encode(&self) -> [u8; XZ_HEADER_FOOTER_LEN] {
        let mut out = [0u8; XZ_HEADER_FOOTER_LEN];
        write_bytes(&mut out, 4, &self.backward_size_raw.to_le_bytes());
        write_bytes(&mut out, 8, &self.flags);
        write_bytes(&mut out, 10, &XZ_FOOTER_MAGIC);
        let crc = match out.get(4..10) {
            Some(body) => ieee_crc32(body),
            None => 0,
        };
        write_bytes(&mut out, 0, &crc.to_le_bytes());
        out
    }

    /// Decodes and validates a 12-byte XZ Stream Footer.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < XZ_HEADER_FOOTER_LEN {
            return Err(Errno::Einval);
        }
        if bytes.get(10).copied() != Some(XZ_FOOTER_MAGIC[0])
            || bytes.get(11).copied() != Some(XZ_FOOTER_MAGIC[1])
        {
            return Err(Errno::Einval);
        }
        let body = bytes.get(4..10).ok_or(Errno::Einval)?;
        let stored_crc = read_u32_le(bytes, 0)?;
        if stored_crc != ieee_crc32(body) {
            return Err(Errno::Einval);
        }
        let backward_size_raw = read_u32_le(bytes, 4)?;
        let flags = [
            bytes.get(8).copied().ok_or(Errno::Einval)?,
            bytes.get(9).copied().ok_or(Errno::Einval)?,
        ];
        validate_flags(flags)?;
        Ok(Self {
            crc32: stored_crc,
            backward_size_raw,
            flags,
        })
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded footer.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}
