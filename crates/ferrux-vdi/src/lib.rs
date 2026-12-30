#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Oracle VirtualBox VDI image signature at file offset `0x40`.
pub const VDI_IMAGE_SIGNATURE: u32 = 0xBEDA_107F;

/// File offset where the VDI pre-header signature begins.
pub const VDI_PRE_HEADER_OFFSET: usize = 0x40;

/// Supported VDI major version.
pub const VDI_VERSION_MAJOR: u16 = 1;

/// Supported VDI minor version.
pub const VDI_VERSION_MINOR: u16 = 1;

/// Minimum valid VDI 1.1 header size in bytes.
pub const VDI_MIN_HEADER_SIZE: u32 = 400;

/// Required VDI sector size in bytes.
pub const VDI_SECTOR_SIZE: u32 = 512;

/// Minimum valid VDI block size in bytes.
pub const VDI_MIN_BLOCK_SIZE: u32 = 4096;

/// Encoded byte length of `VdiPreHeader`.
pub const VDI_PRE_HEADER_SIZE: usize = 12;

/// Encoded byte length of the core `VdiHeader11` representation.
pub const VDI_HEADER_SIZE: usize = 56;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_le_bytes(arr))
}

fn read_bytes_16(bytes: &[u8], offset: usize) -> Result<[u8; 16], Errno> {
    let end = offset.checked_add(16).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    slice.try_into().map_err(|_| Errno::Einval)
}

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    target.copy_from_slice(src);
    Ok(())
}

/// VDI Pre-Header located at file offset `0x40`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VdiPreHeader {
    pub image_signature: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub header_size: u32,
}

impl VdiPreHeader {
    /// Validates signature, version (`1.1`), and minimum `header_size` (`>= 400`).
    pub fn validate(&self) -> Result<(), Errno> {
        if self.image_signature != VDI_IMAGE_SIGNATURE {
            return Err(Errno::Einval);
        }
        if self.version_major != VDI_VERSION_MAJOR || self.version_minor != VDI_VERSION_MINOR {
            return Err(Errno::Einval);
        }
        if self.header_size < VDI_MIN_HEADER_SIZE {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Validates invariants and encodes the pre-header into 12 little-endian bytes.
    pub fn encode(&self) -> Result<[u8; VDI_PRE_HEADER_SIZE], Errno> {
        self.validate()?;
        let mut out = [0u8; VDI_PRE_HEADER_SIZE];
        write_slice(&mut out, 0, &self.image_signature.to_le_bytes())?;
        write_slice(&mut out, 4, &self.version_major.to_le_bytes())?;
        write_slice(&mut out, 6, &self.version_minor.to_le_bytes())?;
        write_slice(&mut out, 8, &self.header_size.to_le_bytes())?;
        Ok(out)
    }

    /// Decodes a pre-header from bytes starting at the signature (`0x40` relative offset `0`).
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes.get(0..VDI_PRE_HEADER_SIZE).ok_or(Errno::Einval)?;
        let pre = Self {
            image_signature: read_u32_le(slice, 0)?,
            version_major: read_u16_le(slice, 4)?,
            version_minor: read_u16_le(slice, 6)?,
            header_size: read_u32_le(slice, 8)?,
        };
        pre.validate()?;
        Ok(pre)
    }

    /// Decodes a pre-header directly from a full VDI image buffer at offset `0x40`.
    pub fn decode_at_offset(image: &[u8]) -> Result<Self, Errno> {
        let tail = image.get(VDI_PRE_HEADER_OFFSET..).ok_or(Errno::Einval)?;
        Self::decode(tail)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the pre-header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.image_signature.to_le_bytes());
        h = fnv1a_update(h, &self.version_major.to_le_bytes());
        h = fnv1a_update(h, &self.version_minor.to_le_bytes());
        h = fnv1a_update(h, &self.header_size.to_le_bytes());
        h
    }
}

/// Core little-endian Oracle VirtualBox VDI Header 1.1 fields.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VdiHeader11 {
    pub image_type: u32,
    pub image_flags: u32,
    pub offset_blocks: u32,
    pub offset_data: u32,
    pub sector_size: u32,
    pub disk_size: u64,
    pub block_size: u32,
    pub blocks_in_hdd: u32,
    pub blocks_allocated: u32,
    pub uuid_create: [u8; 16],
}

impl VdiHeader11 {
    /// Validates `image_type`, `sector_size`, `disk_size`, `block_size`, and allocation counts.
    pub fn validate(&self) -> Result<(), Errno> {
        if !(1..=4).contains(&self.image_type) {
            return Err(Errno::Einval);
        }
        if self.sector_size != VDI_SECTOR_SIZE {
            return Err(Errno::Einval);
        }
        if self.disk_size == 0 {
            return Err(Errno::Einval);
        }
        if !self.block_size.is_power_of_two() || self.block_size < VDI_MIN_BLOCK_SIZE {
            return Err(Errno::Einval);
        }
        if self.blocks_allocated > self.blocks_in_hdd {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Validates invariants and encodes the core header into 56 little-endian bytes.
    pub fn encode(&self) -> Result<[u8; VDI_HEADER_SIZE], Errno> {
        self.validate()?;
        let mut out = [0u8; VDI_HEADER_SIZE];
        write_slice(&mut out, 0, &self.image_type.to_le_bytes())?;
        write_slice(&mut out, 4, &self.image_flags.to_le_bytes())?;
        write_slice(&mut out, 8, &self.offset_blocks.to_le_bytes())?;
        write_slice(&mut out, 12, &self.offset_data.to_le_bytes())?;
        write_slice(&mut out, 16, &self.sector_size.to_le_bytes())?;
        write_slice(&mut out, 20, &self.disk_size.to_le_bytes())?;
        write_slice(&mut out, 28, &self.block_size.to_le_bytes())?;
        write_slice(&mut out, 32, &self.blocks_in_hdd.to_le_bytes())?;
        write_slice(&mut out, 36, &self.blocks_allocated.to_le_bytes())?;
        write_slice(&mut out, 40, &self.uuid_create)?;
        Ok(out)
    }

    /// Decodes the 56-byte core VDI 1.1 header and validates invariants.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes.get(0..VDI_HEADER_SIZE).ok_or(Errno::Einval)?;
        let header = Self {
            image_type: read_u32_le(slice, 0)?,
            image_flags: read_u32_le(slice, 4)?,
            offset_blocks: read_u32_le(slice, 8)?,
            offset_data: read_u32_le(slice, 12)?,
            sector_size: read_u32_le(slice, 16)?,
            disk_size: read_u64_le(slice, 20)?,
            block_size: read_u32_le(slice, 28)?,
            blocks_in_hdd: read_u32_le(slice, 32)?,
            blocks_allocated: read_u32_le(slice, 36)?,
            uuid_create: read_bytes_16(slice, 40)?,
        };
        header.validate()?;
        Ok(header)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all core header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.image_type.to_le_bytes());
        h = fnv1a_update(h, &self.image_flags.to_le_bytes());
        h = fnv1a_update(h, &self.offset_blocks.to_le_bytes());
        h = fnv1a_update(h, &self.offset_data.to_le_bytes());
        h = fnv1a_update(h, &self.sector_size.to_le_bytes());
        h = fnv1a_update(h, &self.disk_size.to_le_bytes());
        h = fnv1a_update(h, &self.block_size.to_le_bytes());
        h = fnv1a_update(h, &self.blocks_in_hdd.to_le_bytes());
        h = fnv1a_update(h, &self.blocks_allocated.to_le_bytes());
        h = fnv1a_update(h, &self.uuid_create);
        h
    }
}
