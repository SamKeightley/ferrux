//! Deterministic, zero-allocation Linux RomFS (`"-rom1fs-"`) superblock and file header codec.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - Overflow-safe [`align16`] and big-endian 32-bit word-sum checksum ([`romfs_checksum`]).
//! - [`RomfsSuperblock`] enforcing magic `"-rom1fs-"`, `full_size >= 16`, checksum == 0 over
//!   `min(full_size, 512)` bytes, and NUL-terminated 16-byte-aligned volume name.
//! - [`RomfsFileHeader`] decoding `next_filehdr` (offset, 3-bit file type, executable flag),
//!   `spec_info`, `size`, `checksum`, and 16-byte-aligned filename slice.
//! - Deterministic FNV-1a `hash_state` helpers via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Required 8-byte RomFS superblock magic.
pub const ROMFS_MAGIC: [u8; 8] = *b"-rom1fs-";
/// Fixed size of the RomFS superblock header before the volume name.
pub const ROMFS_MIN_SIZE: usize = 16;
/// Maximum number of leading bytes covered by the RomFS superblock checksum.
pub const ROMFS_CHECKSUM_LIMIT: usize = 512;

/// `next_filehdr` bit flag indicating an executable entry.
pub const ROMFS_FLAG_EXEC: u32 = 0x08;
/// `next_filehdr` mask extracting the 3-bit file type.
pub const ROMFS_TYPE_MASK: u32 = 0x07;
/// `next_filehdr` mask extracting the 16-byte-aligned next header offset.
pub const ROMFS_NEXT_MASK: u32 = !0x0F;

/// Overflow-safe round-up to the next 16-byte boundary.
pub const fn align16(n: usize) -> Result<usize, Errno> {
    let Some(rounded) = n.checked_add(15) else {
        return Err(Errno::Einval);
    };
    Ok(rounded & !15usize)
}

/// Computes the big-endian 32-bit wrapping word sum over `data`.
#[must_use]
pub fn romfs_checksum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, _) = data.as_chunks::<4>();
    for chunk in chunks {
        sum = sum.wrapping_add(u32::from_be_bytes(*chunk));
    }
    sum
}

/// RomFS file type encoded in the lower 3 bits of `next_filehdr`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RomfsFileType {
    HardLink = 0,
    Directory = 1,
    Regular = 2,
    Symlink = 3,
    BlockDev = 4,
    CharDev = 5,
    Socket = 6,
    Fifo = 7,
}

impl RomfsFileType {
    /// Decodes the 3-bit file type from a `next_filehdr` word.
    #[must_use]
    pub const fn from_next_word(next: u32) -> Self {
        match (next & ROMFS_TYPE_MASK) as u8 {
            0 => Self::HardLink,
            1 => Self::Directory,
            2 => Self::Regular,
            3 => Self::Symlink,
            4 => Self::BlockDev,
            5 => Self::CharDev,
            6 => Self::Socket,
            _ => Self::Fifo,
        }
    }
}

/// Zero-copy decoded view of a big-endian RomFS superblock.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct RomfsSuperblock<'a> {
    pub full_size: u32,
    pub checksum: u32,
    pub volume_name: &'a [u8],
    pub header_len: usize,
}

impl<'a> RomfsSuperblock<'a> {
    /// Encodes a RomFS superblock header and NUL-terminated 16-byte-aligned `volume_name` into
    /// `out`, computing the valid big-endian word-sum checksum.
    ///
    /// Returns the total encoded header length (16-byte aligned).
    pub fn encode(full_size: u32, volume_name: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
        let name_with_nul = volume_name.len().checked_add(1).ok_or(Errno::Einval)?;
        let padded_name = align16(name_with_nul)?;
        let header_len = ROMFS_MIN_SIZE.checked_add(padded_name).ok_or(Errno::Einval)?;
        if (full_size as usize) < header_len || out.len() < header_len {
            return Err(Errno::Einval);
        }
        if volume_name.contains(&0) {
            return Err(Errno::Einval);
        }

        let dst = out.get_mut(..header_len).ok_or(Errno::Einval)?;
        dst.fill(0);
        write_bytes_at(dst, 0, &ROMFS_MAGIC)?;
        write_u32_be(dst, 8, full_size)?;
        write_u32_be(dst, 12, 0)?;
        write_bytes_at(dst, 16, volume_name)?;

        let csum_len = (full_size as usize).min(ROMFS_CHECKSUM_LIMIT);
        let csum_slice = out.get(..csum_len).ok_or(Errno::Einval)?;
        let csum = 0u32.wrapping_sub(romfs_checksum(csum_slice));
        if let Some(dst_hdr) = out.get_mut(12..16) {
            dst_hdr.copy_from_slice(&csum.to_be_bytes());
        }
        Ok(header_len)
    }

    /// Parses and validates a big-endian RomFS superblock from `raw`.
    pub fn parse(raw: &'a [u8]) -> Result<Self, Errno> {
        if raw.len() < ROMFS_MIN_SIZE {
            return Err(Errno::Einval);
        }
        if raw.get(0..8) != Some(ROMFS_MAGIC.as_slice()) {
            return Err(Errno::Einval);
        }

        let full_size = read_u32_be(raw, 8)?;
        let checksum = read_u32_be(raw, 12)?;
        let full_usize = usize::try_from(full_size).map_err(|_| Errno::Einval)?;
        if full_usize < ROMFS_MIN_SIZE || full_usize > raw.len() {
            return Err(Errno::Einval);
        }

        let csum_len = full_usize.min(ROMFS_CHECKSUM_LIMIT);
        let csum_slice = raw.get(..csum_len).ok_or(Errno::Einval)?;
        if (csum_len % 4) != 0 || romfs_checksum(csum_slice) != 0 {
            return Err(Errno::Einval);
        }

        let rest = raw.get(ROMFS_MIN_SIZE..full_usize).ok_or(Errno::Einval)?;
        let Some(nul_pos) = rest.iter().position(|&b| b == 0) else {
            return Err(Errno::Einval);
        };
        let padded_name = align16(nul_pos.checked_add(1).ok_or(Errno::Einval)?)?;
        let header_len = ROMFS_MIN_SIZE.checked_add(padded_name).ok_or(Errno::Einval)?;
        if header_len > full_usize {
            return Err(Errno::Einval);
        }
        let volume_name = rest.get(..nul_pos).ok_or(Errno::Einval)?;

        Ok(Self {
            full_size,
            checksum,
            volume_name,
            header_len,
        })
    }

    /// Deterministically hashes this superblock into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.full_size);
        hasher.write_u32(self.checksum);
        hasher.write_bytes(self.volume_name);
        hasher.write_u64(self.header_len as u64);
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of this superblock.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

/// Zero-copy decoded view of a big-endian RomFS file header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct RomfsFileHeader<'a> {
    pub next_filehdr: u32,
    pub spec_info: u32,
    pub size: u32,
    pub checksum: u32,
    pub filename: &'a [u8],
    pub header_len: usize,
}

impl<'a> RomfsFileHeader<'a> {
    /// Parses a RomFS file header from `raw` with NUL-terminated 16-byte-aligned filename.
    pub fn parse(raw: &'a [u8]) -> Result<Self, Errno> {
        if raw.len() < ROMFS_MIN_SIZE {
            return Err(Errno::Einval);
        }
        let next_filehdr = read_u32_be(raw, 0)?;
        let spec_info = read_u32_be(raw, 4)?;
        let size = read_u32_be(raw, 8)?;
        let checksum = read_u32_be(raw, 12)?;

        let rest = raw.get(ROMFS_MIN_SIZE..).ok_or(Errno::Einval)?;
        let Some(nul_pos) = rest.iter().position(|&b| b == 0) else {
            return Err(Errno::Einval);
        };
        let padded_name = align16(nul_pos.checked_add(1).ok_or(Errno::Einval)?)?;
        let header_len = ROMFS_MIN_SIZE.checked_add(padded_name).ok_or(Errno::Einval)?;
        if header_len > raw.len() {
            return Err(Errno::Einval);
        }
        let filename = rest.get(..nul_pos).ok_or(Errno::Einval)?;

        Ok(Self {
            next_filehdr,
            spec_info,
            size,
            checksum,
            filename,
            header_len,
        })
    }

    /// Returns the 16-byte-aligned offset of the next file header (`0` if last).
    #[must_use]
    pub const fn next_offset(&self) -> u32 {
        self.next_filehdr & ROMFS_NEXT_MASK
    }

    /// Returns `true` if the executable flag bit (`0x08`) is set.
    #[must_use]
    pub const fn is_executable(&self) -> bool {
        (self.next_filehdr & ROMFS_FLAG_EXEC) != 0
    }

    /// Returns the decoded 3-bit [`RomfsFileType`].
    #[must_use]
    pub const fn file_type(&self) -> RomfsFileType {
        RomfsFileType::from_next_word(self.next_filehdr)
    }

    /// Deterministically hashes this file header into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.next_filehdr);
        hasher.write_u32(self.spec_info);
        hasher.write_u32(self.size);
        hasher.write_u32(self.checksum);
        hasher.write_bytes(self.filename);
        hasher.write_u64(self.header_len as u64);
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of this file header.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

fn write_bytes_at(dst: &mut [u8], off: usize, src: &[u8]) -> Result<(), Errno> {
    let end = off.checked_add(src.len()).ok_or(Errno::Einval)?;
    let slice = dst.get_mut(off..end).ok_or(Errno::Einval)?;
    slice.copy_from_slice(src);
    Ok(())
}

fn write_u32_be(dst: &mut [u8], off: usize, val: u32) -> Result<(), Errno> {
    write_bytes_at(dst, off, &val.to_be_bytes())
}

fn read_u32_be(src: &[u8], off: usize) -> Result<u32, Errno> {
    let end = off.checked_add(4).ok_or(Errno::Einval)?;
    let s = src.get(off..end).ok_or(Errno::Einval)?;
    Ok(u32::from_be_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
        *s.get(2).ok_or(Errno::Einval)?,
        *s.get(3).ok_or(Errno::Einval)?,
    ]))
}
