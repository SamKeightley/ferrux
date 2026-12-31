//! Deterministic, zero-allocation 7z (`.7z`) 32-byte Signature Header and
//! 20-byte Start Header codec and validator (little-endian layout).
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`SEVENZ_MAGIC`] (`[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]`),
//!   [`SEVENZ_SIG_HEADER_LEN`] (`32`), and [`SEVENZ_START_HEADER_LEN`] (`20`).
//! - Pure-Rust IEEE [`crc32_ieee`] over the 20-byte [`StartHeader`].
//! - [`SignatureHeader`] encode/decode enforcing magic, `major_version == 0`,
//!   and `start_header_crc` (`Errno::Einval`).
//! - Overflow-safe `next_header_end()` (`32 + next_header_offset + next_header_size`).
//! - Deterministic FNV-1a `hash_state()` helpers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// 6-byte 7z archive signature magic.
pub const SEVENZ_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
/// Serialized length of the 7z Signature Header.
pub const SEVENZ_SIG_HEADER_LEN: usize = 32;
/// Serialized length of the 7z Start Header.
pub const SEVENZ_START_HEADER_LEN: usize = 20;

const IEEE_CRC32_POLY: u32 = 0xEDB8_8320;

/// Pure-Rust, zero-allocation IEEE 802.3 CRC-32 checksum.
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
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

fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(slice);
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(src: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Ok(u64::from_le_bytes(bytes))
}

fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u64_le(dst: &mut [u8], offset: usize, val: u64) -> Result<(), Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// 20-byte little-endian 7z Start Header.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct StartHeader {
    pub next_header_offset: u64,
    pub next_header_size: u64,
    pub next_header_crc: u32,
}

impl StartHeader {
    /// Encodes the 20-byte little-endian Start Header into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        let target = dst.get_mut(..SEVENZ_START_HEADER_LEN).ok_or(Errno::Enospc)?;
        write_u64_le(target, 0, self.next_header_offset)?;
        write_u64_le(target, 8, self.next_header_size)?;
        write_u32_le(target, 16, self.next_header_crc)?;
        Ok(SEVENZ_START_HEADER_LEN)
    }

    /// Decodes a 20-byte little-endian Start Header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let raw = src.get(..SEVENZ_START_HEADER_LEN).ok_or(Errno::Einval)?;
        Ok(Self {
            next_header_offset: read_u64_le(raw, 0)?,
            next_header_size: read_u64_le(raw, 8)?,
            next_header_crc: read_u32_le(raw, 16)?,
        })
    }

    /// Computes the IEEE CRC-32 over the serialized 20-byte Start Header.
    #[must_use]
    pub fn crc32(&self) -> u32 {
        let mut buf = [0u8; SEVENZ_START_HEADER_LEN];
        let _ = self.encode(&mut buf);
        crc32_ieee(&buf)
    }

    /// Computes `32 + next_header_offset + next_header_size` with overflow checking.
    pub fn next_header_end(&self) -> Result<u64, Errno> {
        (SEVENZ_SIG_HEADER_LEN as u64)
            .checked_add(self.next_header_offset)
            .and_then(|v| v.checked_add(self.next_header_size))
            .ok_or(Errno::Eoverflow)
    }

    /// Computes a deterministic FNV-1a digest of the Start Header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.next_header_offset);
        hasher.write_u64(self.next_header_size);
        hasher.write_u32(self.next_header_crc);
        hasher.finish()
    }
}

/// 32-byte little-endian 7z Signature Header.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SignatureHeader {
    pub magic: [u8; 6],
    pub major_version: u8,
    pub minor_version: u8,
    pub start_header_crc: u32,
    pub start_header: StartHeader,
}

impl SignatureHeader {
    /// Constructs a valid Signature Header computing `start_header_crc`.
    #[must_use]
    pub fn new(major_version: u8, minor_version: u8, start_header: StartHeader) -> Self {
        Self {
            magic: SEVENZ_MAGIC,
            major_version,
            minor_version,
            start_header_crc: start_header.crc32(),
            start_header,
        }
    }

    /// Validates magic, `major_version == 0`, and `start_header_crc`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.magic != SEVENZ_MAGIC || self.major_version != 0 {
            return Err(Errno::Einval);
        }
        if self.start_header_crc != self.start_header.crc32() {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the validated 32-byte Signature Header into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let target = dst.get_mut(..SEVENZ_SIG_HEADER_LEN).ok_or(Errno::Enospc)?;
        let magic_dst = target.get_mut(0..6).ok_or(Errno::Enospc)?;
        magic_dst.copy_from_slice(&self.magic);
        *target.get_mut(6).ok_or(Errno::Enospc)? = self.major_version;
        *target.get_mut(7).ok_or(Errno::Enospc)? = self.minor_version;
        write_u32_le(target, 8, self.start_header_crc)?;
        let start_dst = target
            .get_mut(12..SEVENZ_SIG_HEADER_LEN)
            .ok_or(Errno::Enospc)?;
        let _ = self.start_header.encode(start_dst)?;
        Ok(SEVENZ_SIG_HEADER_LEN)
    }

    /// Decodes and validates a 32-byte Signature Header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        let raw = src.get(..SEVENZ_SIG_HEADER_LEN).ok_or(Errno::Einval)?;
        let mut magic = [0u8; 6];
        magic.copy_from_slice(raw.get(0..6).ok_or(Errno::Einval)?);
        let major_version = *raw.get(6).ok_or(Errno::Einval)?;
        let minor_version = *raw.get(7).ok_or(Errno::Einval)?;
        let start_header_crc = read_u32_le(raw, 8)?;
        let start_raw = raw.get(12..SEVENZ_SIG_HEADER_LEN).ok_or(Errno::Einval)?;
        let start_header = StartHeader::decode(start_raw)?;
        let hdr = Self {
            magic,
            major_version,
            minor_version,
            start_header_crc,
            start_header,
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Returns `32 + next_header_offset + next_header_size` with overflow checking.
    pub fn next_header_end(&self) -> Result<u64, Errno> {
        self.start_header.next_header_end()
    }

    /// Computes a deterministic FNV-1a digest of the Signature Header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&self.magic);
        hasher.write_bytes(&[self.major_version, self.minor_version]);
        hasher.write_u32(self.start_header_crc);
        hasher.write_u64(self.start_header.hash_state());
        hasher.finish()
    }
}
