#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// GIF87a 6-byte magic header.
pub const GIF87A_MAGIC: [u8; 6] = *b"GIF87a";

/// GIF89a 6-byte magic header.
pub const GIF89A_MAGIC: [u8; 6] = *b"GIF89a";

/// Encoded byte length of the Logical Screen Descriptor.
pub const GIF_LSD_SIZE: usize = 7;

/// Image Descriptor introducer/separator byte (`','`).
pub const GIF_IMAGE_SEPARATOR: u8 = 0x2C;

/// Encoded byte length of an Image Descriptor (including the `0x2C` separator).
pub const GIF_IMAGE_DESCRIPTOR_SIZE: usize = 10;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

fn read_u8(bytes: &[u8], offset: usize) -> Result<u8, Errno> {
    bytes.get(offset).copied().ok_or(Errno::Einval)
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<usize, Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    target.copy_from_slice(src);
    Ok(end)
}

/// Computes the color-table entry count (`1 << (size_field + 1)`) for a 3-bit table size field.
pub fn color_table_entries(size_field: u8) -> Result<usize, Errno> {
    if size_field > 7 {
        return Err(Errno::Einval);
    }
    let shift = u32::from(size_field).saturating_add(1);
    1usize.checked_shl(shift).ok_or(Errno::Einval)
}

/// Computes the color-table byte length (`3 * entries`) for a 3-bit table size field.
pub fn color_table_bytes(size_field: u8) -> Result<usize, Errno> {
    let entries = color_table_entries(size_field)?;
    entries.checked_mul(3).ok_or(Errno::Einval)
}

/// GIF format version identified by the 6-byte magic header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum GifVersion {
    V87a,
    V89a,
}

impl GifVersion {
    /// Encodes the version as its 6-byte ASCII signature.
    #[must_use]
    pub fn encode(self) -> [u8; 6] {
        match self {
            Self::V87a => GIF87A_MAGIC,
            Self::V89a => GIF89A_MAGIC,
        }
    }

    /// Decodes a `GifVersion` from the first 6 bytes of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let head = bytes.get(0..6).ok_or(Errno::Einval)?;
        if head == GIF87A_MAGIC.as_slice() {
            Ok(Self::V87a)
        } else if head == GIF89A_MAGIC.as_slice() {
            Ok(Self::V89a)
        } else {
            Err(Errno::Einval)
        }
    }

    /// Computes a deterministic FNV-1a 64-bit hash of the version header.
    #[must_use]
    pub fn hash_state(self) -> u64 {
        fnv1a_update(FNV1A_OFFSET_BASIS, &self.encode())
    }
}

/// 7-byte little-endian GIF Logical Screen Descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct LogicalScreenDescriptor {
    pub width: u16,
    pub height: u16,
    pub global_color_table_flag: bool,
    pub color_resolution: u8,
    pub sort_flag: bool,
    pub global_color_table_size: u8,
    pub background_color_index: u8,
    pub pixel_aspect_ratio: u8,
}

impl LogicalScreenDescriptor {
    /// Validates non-zero dimensions and 3-bit packed flag fields.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.width == 0 || self.height == 0 {
            return Err(Errno::Einval);
        }
        if self.color_resolution > 7 || self.global_color_table_size > 7 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns the global color table entry count when `global_color_table_flag` is set.
    #[must_use]
    pub fn global_color_table_entries(&self) -> usize {
        if self.global_color_table_flag {
            color_table_entries(self.global_color_table_size).unwrap_or(0)
        } else {
            0
        }
    }

    /// Returns the global color table size in bytes (`3 * entries`) when enabled.
    #[must_use]
    pub fn global_color_table_byte_len(&self) -> usize {
        if self.global_color_table_flag {
            color_table_bytes(self.global_color_table_size).unwrap_or(0)
        } else {
            0
        }
    }

    /// Validates invariants and encodes the descriptor into 7 little-endian bytes.
    pub fn encode(&self) -> Result<[u8; GIF_LSD_SIZE], Errno> {
        self.validate()?;
        let mut packed = ((self.color_resolution & 0x07) << 4) | (self.global_color_table_size & 0x07);
        if self.global_color_table_flag {
            packed |= 0x80;
        }
        if self.sort_flag {
            packed |= 0x08;
        }

        let mut out = [0u8; GIF_LSD_SIZE];
        let mut off = write_slice(&mut out, 0, &self.width.to_le_bytes())?;
        off = write_slice(&mut out, off, &self.height.to_le_bytes())?;
        off = write_slice(&mut out, off, &[packed])?;
        off = write_slice(&mut out, off, &[self.background_color_index])?;
        let _ = write_slice(&mut out, off, &[self.pixel_aspect_ratio])?;
        Ok(out)
    }

    /// Decodes a 7-byte little-endian Logical Screen Descriptor and validates invariants.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes.get(0..GIF_LSD_SIZE).ok_or(Errno::Einval)?;
        let packed = read_u8(slice, 4)?;
        let lsd = Self {
            width: read_u16_le(slice, 0)?,
            height: read_u16_le(slice, 2)?,
            global_color_table_flag: (packed & 0x80) != 0,
            color_resolution: (packed >> 4) & 0x07,
            sort_flag: (packed & 0x08) != 0,
            global_color_table_size: packed & 0x07,
            background_color_index: read_u8(slice, 5)?,
            pixel_aspect_ratio: read_u8(slice, 6)?,
        };
        lsd.validate()?;
        Ok(lsd)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all descriptor fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.width.to_le_bytes());
        h = fnv1a_update(h, &self.height.to_le_bytes());
        h = fnv1a_update(h, &[u8::from(self.global_color_table_flag)]);
        h = fnv1a_update(h, &[self.color_resolution]);
        h = fnv1a_update(h, &[u8::from(self.sort_flag)]);
        h = fnv1a_update(h, &[self.global_color_table_size]);
        h = fnv1a_update(h, &[self.background_color_index]);
        h = fnv1a_update(h, &[self.pixel_aspect_ratio]);
        h
    }
}

/// 10-byte little-endian GIF Image Descriptor (beginning with separator `0x2C`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ImageDescriptor {
    pub left: u16,
    pub top: u16,
    pub width: u16,
    pub height: u16,
    pub local_color_table_flag: bool,
    pub interlace_flag: bool,
    pub sort_flag: bool,
    pub local_color_table_size: u8,
}

impl ImageDescriptor {
    /// Validates non-zero dimensions and 3-bit local color table size field.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.width == 0 || self.height == 0 {
            return Err(Errno::Einval);
        }
        if self.local_color_table_size > 7 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns the local color table size in bytes (`3 * entries`) when enabled.
    #[must_use]
    pub fn local_color_table_byte_len(&self) -> usize {
        if self.local_color_table_flag {
            color_table_bytes(self.local_color_table_size).unwrap_or(0)
        } else {
            0
        }
    }

    /// Validates invariants and encodes the descriptor into 10 little-endian bytes.
    pub fn encode(&self) -> Result<[u8; GIF_IMAGE_DESCRIPTOR_SIZE], Errno> {
        self.validate()?;
        let mut packed = self.local_color_table_size & 0x07;
        if self.local_color_table_flag {
            packed |= 0x80;
        }
        if self.interlace_flag {
            packed |= 0x40;
        }
        if self.sort_flag {
            packed |= 0x20;
        }

        let mut out = [0u8; GIF_IMAGE_DESCRIPTOR_SIZE];
        let mut off = write_slice(&mut out, 0, &[GIF_IMAGE_SEPARATOR])?;
        off = write_slice(&mut out, off, &self.left.to_le_bytes())?;
        off = write_slice(&mut out, off, &self.top.to_le_bytes())?;
        off = write_slice(&mut out, off, &self.width.to_le_bytes())?;
        off = write_slice(&mut out, off, &self.height.to_le_bytes())?;
        let _ = write_slice(&mut out, off, &[packed])?;
        Ok(out)
    }

    /// Decodes a 10-byte little-endian Image Descriptor, enforcing separator `0x2C`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes
            .get(0..GIF_IMAGE_DESCRIPTOR_SIZE)
            .ok_or(Errno::Einval)?;
        if read_u8(slice, 0)? != GIF_IMAGE_SEPARATOR {
            return Err(Errno::Einval);
        }
        let packed = read_u8(slice, 9)?;
        let desc = Self {
            left: read_u16_le(slice, 1)?,
            top: read_u16_le(slice, 3)?,
            width: read_u16_le(slice, 5)?,
            height: read_u16_le(slice, 7)?,
            local_color_table_flag: (packed & 0x80) != 0,
            interlace_flag: (packed & 0x40) != 0,
            sort_flag: (packed & 0x20) != 0,
            local_color_table_size: packed & 0x07,
        };
        desc.validate()?;
        Ok(desc)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all image descriptor fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &self.left.to_le_bytes());
        h = fnv1a_update(h, &self.top.to_le_bytes());
        h = fnv1a_update(h, &self.width.to_le_bytes());
        h = fnv1a_update(h, &self.height.to_le_bytes());
        h = fnv1a_update(h, &[u8::from(self.local_color_table_flag)]);
        h = fnv1a_update(h, &[u8::from(self.interlace_flag)]);
        h = fnv1a_update(h, &[u8::from(self.sort_flag)]);
        h = fnv1a_update(h, &[self.local_color_table_size]);
        h
    }
}
