//! Deterministic, zero-allocation UEFI GPT (GUID Partition Table) header and entry codec.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - 92-byte little-endian [`GptHeader`] (`"EFI PART"` signature, revision, sizes, CRC-32 fields,
//!   LBAs, disk GUID, partition entry layout).
//! - IEEE CRC-32 helper ([`crc32_ieee`], reflected polynomial `0xEDB8_8320`).
//! - Strict `encode`/`decode` validation (`header_size >= 92`, `sizeof_part_entry >= 128`,
//!   `first_usable_lba <= last_usable_lba`, exact header CRC-32 match).
//! - Deterministic [`GptHeader::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Required 8-byte UEFI GPT header signature.
pub const GPT_SIGNATURE: [u8; 8] = *b"EFI PART";
/// Default UEFI GPT revision (`1.0`).
pub const GPT_REVISION_1_0: u32 = 0x0001_0000;
/// Minimum and standard encoded size of a GPT header in bytes.
pub const GPT_HEADER_SIZE: usize = 92;
/// Minimum standard size of a GPT partition entry in bytes.
pub const GPT_MIN_PART_ENTRY_SIZE: u32 = 128;
/// Reflected IEEE 802.3 CRC-32 polynomial.
pub const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_IEEE_POLY;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Computes the IEEE 802.3 CRC-32 checksum (reflected polynomial `0xEDB8_8320`).
#[must_use]
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    !crc32_update(0xFFFF_FFFF, bytes)
}

/// 92-byte little-endian UEFI GPT header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct GptHeader {
    pub signature: [u8; 8],
    pub revision: u32,
    pub header_size: u32,
    pub header_crc32: u32,
    pub my_lba: u64,
    pub alt_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: [u8; 16],
    pub part_entry_lba: u64,
    pub num_part_entries: u32,
    pub sizeof_part_entry: u32,
    pub part_entry_array_crc32: u32,
}

impl GptHeader {
    /// Validates structural header fields (signature, sizes, and usable LBA range).
    pub const fn validate_fields(&self) -> Result<(), Errno> {
        let sig_ok = self.signature[0] == GPT_SIGNATURE[0]
            && self.signature[1] == GPT_SIGNATURE[1]
            && self.signature[2] == GPT_SIGNATURE[2]
            && self.signature[3] == GPT_SIGNATURE[3]
            && self.signature[4] == GPT_SIGNATURE[4]
            && self.signature[5] == GPT_SIGNATURE[5]
            && self.signature[6] == GPT_SIGNATURE[6]
            && self.signature[7] == GPT_SIGNATURE[7];
        if !sig_ok {
            return Err(Errno::Einval);
        }
        if (self.header_size as usize) < GPT_HEADER_SIZE {
            return Err(Errno::Einval);
        }
        if self.sizeof_part_entry < GPT_MIN_PART_ENTRY_SIZE {
            return Err(Errno::Einval);
        }
        if self.first_usable_lba > self.last_usable_lba {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes the IEEE CRC-32 for the 92-byte header with `header_crc32` zeroed.
    #[must_use]
    pub fn compute_crc32(&self) -> u32 {
        let mut buf = [0u8; GPT_HEADER_SIZE];
        write_bytes_at(&mut buf, 0x00, &self.signature);
        write_u32_le(&mut buf, 0x08, self.revision);
        write_u32_le(&mut buf, 0x0C, GPT_HEADER_SIZE as u32);
        write_u32_le(&mut buf, 0x10, 0);
        write_u32_le(&mut buf, 0x14, 0);
        write_u64_le(&mut buf, 0x18, self.my_lba);
        write_u64_le(&mut buf, 0x20, self.alt_lba);
        write_u64_le(&mut buf, 0x28, self.first_usable_lba);
        write_u64_le(&mut buf, 0x30, self.last_usable_lba);
        write_bytes_at(&mut buf, 0x38, &self.disk_guid);
        write_u64_le(&mut buf, 0x48, self.part_entry_lba);
        write_u32_le(&mut buf, 0x50, self.num_part_entries);
        write_u32_le(&mut buf, 0x54, self.sizeof_part_entry);
        write_u32_le(&mut buf, 0x58, self.part_entry_array_crc32);
        crc32_ieee(&buf)
    }

    /// Encodes this header in 92-byte little-endian format with a freshly computed `header_crc32`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate_fields()?;
        let dst = out.get_mut(..GPT_HEADER_SIZE).ok_or(Errno::Einval)?;
        dst.fill(0);
        write_bytes_at(dst, 0x00, &self.signature);
        write_u32_le(dst, 0x08, self.revision);
        write_u32_le(dst, 0x0C, GPT_HEADER_SIZE as u32);
        write_u32_le(dst, 0x10, 0);
        write_u32_le(dst, 0x14, 0);
        write_u64_le(dst, 0x18, self.my_lba);
        write_u64_le(dst, 0x20, self.alt_lba);
        write_u64_le(dst, 0x28, self.first_usable_lba);
        write_u64_le(dst, 0x30, self.last_usable_lba);
        write_bytes_at(dst, 0x38, &self.disk_guid);
        write_u64_le(dst, 0x48, self.part_entry_lba);
        write_u32_le(dst, 0x50, self.num_part_entries);
        write_u32_le(dst, 0x54, self.sizeof_part_entry);
        write_u32_le(dst, 0x58, self.part_entry_array_crc32);
        let crc = crc32_ieee(dst);
        write_u32_le(dst, 0x10, crc);
        Ok(GPT_HEADER_SIZE)
    }

    /// Decodes and validates a little-endian UEFI GPT header, verifying exact IEEE CRC-32 match.
    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        let base = raw.get(..GPT_HEADER_SIZE).ok_or(Errno::Einval)?;
        let header_size = read_u32_le(base, 0x0C)?;
        let header_size_usize = usize::try_from(header_size).map_err(|_| Errno::Einval)?;
        if header_size_usize < GPT_HEADER_SIZE || header_size_usize > raw.len() {
            return Err(Errno::Einval);
        }

        let header_crc32 = read_u32_le(base, 0x10)?;
        let mut crc = 0xFFFF_FFFFu32;
        if let Some(before) = raw.get(0x00..0x10) {
            crc = crc32_update(crc, before);
        }
        crc = crc32_update(crc, &[0, 0, 0, 0]);
        if let Some(after) = raw.get(0x14..header_size_usize) {
            crc = crc32_update(crc, after);
        }
        let computed = !crc;
        if computed != header_crc32 {
            return Err(Errno::Einval);
        }

        let mut signature = [0u8; 8];
        if let Some(src) = base.get(0x00..0x08) {
            signature.copy_from_slice(src);
        }
        let mut disk_guid = [0u8; 16];
        if let Some(src) = base.get(0x38..0x48) {
            disk_guid.copy_from_slice(src);
        }

        let hdr = Self {
            signature,
            revision: read_u32_le(base, 0x08)?,
            header_size,
            header_crc32,
            my_lba: read_u64_le(base, 0x18)?,
            alt_lba: read_u64_le(base, 0x20)?,
            first_usable_lba: read_u64_le(base, 0x28)?,
            last_usable_lba: read_u64_le(base, 0x30)?,
            disk_guid,
            part_entry_lba: read_u64_le(base, 0x48)?,
            num_part_entries: read_u32_le(base, 0x50)?,
            sizeof_part_entry: read_u32_le(base, 0x54)?,
            part_entry_array_crc32: read_u32_le(base, 0x58)?,
        };
        hdr.validate_fields()?;
        Ok(hdr)
    }

    /// Deterministically hashes this GPT header into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.signature);
        hasher.write_u32(self.revision);
        hasher.write_u32(self.header_size);
        hasher.write_u32(self.header_crc32);
        hasher.write_u64(self.my_lba);
        hasher.write_u64(self.alt_lba);
        hasher.write_u64(self.first_usable_lba);
        hasher.write_u64(self.last_usable_lba);
        hasher.write_bytes(&self.disk_guid);
        hasher.write_u64(self.part_entry_lba);
        hasher.write_u32(self.num_part_entries);
        hasher.write_u32(self.sizeof_part_entry);
        hasher.write_u32(self.part_entry_array_crc32);
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of the header state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

fn write_bytes_at(dst: &mut [u8], off: usize, src: &[u8]) {
    if let Some(end) = off.checked_add(src.len())
        && let Some(slice) = dst.get_mut(off..end)
    {
        slice.copy_from_slice(src);
    }
}

fn write_u32_le(dst: &mut [u8], off: usize, val: u32) {
    write_bytes_at(dst, off, &val.to_le_bytes());
}

fn write_u64_le(dst: &mut [u8], off: usize, val: u64) {
    write_bytes_at(dst, off, &val.to_le_bytes());
}

fn read_u32_le(src: &[u8], off: usize) -> Result<u32, Errno> {
    let end = off.checked_add(4).ok_or(Errno::Einval)?;
    let s = src.get(off..end).ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
        *s.get(2).ok_or(Errno::Einval)?,
        *s.get(3).ok_or(Errno::Einval)?,
    ]))
}

fn read_u64_le(src: &[u8], off: usize) -> Result<u64, Errno> {
    let end = off.checked_add(8).ok_or(Errno::Einval)?;
    let s = src.get(off..end).ok_or(Errno::Einval)?;
    Ok(u64::from_le_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
        *s.get(2).ok_or(Errno::Einval)?,
        *s.get(3).ok_or(Errno::Einval)?,
        *s.get(4).ok_or(Errno::Einval)?,
        *s.get(5).ok_or(Errno::Einval)?,
        *s.get(6).ok_or(Errno::Einval)?,
        *s.get(7).ok_or(Errno::Einval)?,
    ]))
}
