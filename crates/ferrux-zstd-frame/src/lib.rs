#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// RFC 8878 Zstandard frame magic number (little-endian: `28 B5 2F FD`).
pub const ZSTD_MAGIC: u32 = 0xFD2F_B528;

/// Maximum encodable 21-bit Zstandard block size field value.
pub const ZSTD_MAX_BLOCK_SIZE: u32 = 0x001F_FFFF;

/// Maximum byte length of an encoded RFC 8878 frame header.
pub const ZSTD_MAX_FRAME_HEADER_SIZE: usize = 18;

/// Encoded byte length of an RFC 8878 block header.
pub const ZSTD_BLOCK_HEADER_SIZE: usize = 3;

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

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<usize, Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    target.copy_from_slice(src);
    Ok(end)
}

fn dict_id_len(flag: u8) -> Result<usize, Errno> {
    match flag {
        0 => Ok(0),
        1 => Ok(1),
        2 => Ok(2),
        3 => Ok(4),
        _ => Err(Errno::Einval),
    }
}

fn fcs_len(fcs_flag: u8, single_segment: bool) -> Result<usize, Errno> {
    match fcs_flag {
        0 => Ok(usize::from(single_segment)),
        1 => Ok(2),
        2 => Ok(4),
        3 => Ok(8),
        _ => Err(Errno::Einval),
    }
}

/// Computes the RFC 8878 window size in bytes from a `Window_Descriptor` byte.
#[must_use]
pub fn compute_window_size(window_descriptor: u8) -> u64 {
    let exponent = u32::from(window_descriptor >> 3);
    let mantissa = u64::from(window_descriptor & 0x07);
    let window_log = 10u32.saturating_add(exponent);
    let window_base = 1u64.wrapping_shl(window_log);
    let window_add = (window_base >> 3).wrapping_mul(mantissa);
    window_base.saturating_add(window_add)
}

/// RFC 8878 Zstandard frame header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ZstdFrameHeader {
    pub frame_content_size_flag: u8,
    pub single_segment_flag: bool,
    pub content_checksum_flag: bool,
    pub dictionary_id_flag: u8,
    pub window_descriptor: Option<u8>,
    pub dictionary_id: Option<u32>,
    pub frame_content_size: Option<u64>,
}

impl ZstdFrameHeader {
    /// Validates descriptor flags and optional field consistency.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.frame_content_size_flag > 3 || self.dictionary_id_flag > 3 {
            return Err(Errno::Einval);
        }
        if self.single_segment_flag {
            if self.window_descriptor.is_some() {
                return Err(Errno::Einval);
            }
        } else if self.window_descriptor.is_none() {
            return Err(Errno::Einval);
        }

        let d_len = dict_id_len(self.dictionary_id_flag)?;
        match (d_len, self.dictionary_id) {
            (0, None) => {}
            (1, Some(v)) if v <= u32::from(u8::MAX) => {}
            (2, Some(v)) if v <= u32::from(u16::MAX) => {}
            (4, Some(_)) => {}
            _ => return Err(Errno::Einval),
        }

        let f_len = fcs_len(self.frame_content_size_flag, self.single_segment_flag)?;
        match (f_len, self.frame_content_size) {
            (0, None) => {}
            (1, Some(v)) if v <= u64::from(u8::MAX) => {}
            (2, Some(v)) if (256..=65791).contains(&v) => {}
            (4, Some(v)) if v <= u64::from(u32::MAX) => {}
            (8, Some(_)) => {}
            _ => return Err(Errno::Einval),
        }
        Ok(())
    }

    /// Returns the decoded window size in bytes (from `window_descriptor`, or
    /// `frame_content_size` when `single_segment_flag` is set).
    #[must_use]
    pub fn window_size(&self) -> Option<u64> {
        if self.single_segment_flag {
            self.frame_content_size
        } else {
            self.window_descriptor.map(compute_window_size)
        }
    }

    /// Encodes the frame header (including the 4-byte LE magic) into `out` and
    /// returns the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let mut off = write_slice(out, 0, &ZSTD_MAGIC.to_le_bytes())?;

        let mut desc: u8 = (self.frame_content_size_flag << 6) | (self.dictionary_id_flag & 0x03);
        if self.single_segment_flag {
            desc |= 0x20;
        }
        if self.content_checksum_flag {
            desc |= 0x04;
        }
        // bit 3 is reserved (always 0)
        off = write_slice(out, off, &[desc])?;

        if let Some(wd) = self.window_descriptor {
            off = write_slice(out, off, &[wd])?;
        }

        if let Some(dict_id) = self.dictionary_id {
            match self.dictionary_id_flag {
                1 => {
                    let b = u8::try_from(dict_id).map_err(|_| Errno::Einval)?;
                    off = write_slice(out, off, &[b])?;
                }
                2 => {
                    let v = u16::try_from(dict_id).map_err(|_| Errno::Einval)?;
                    off = write_slice(out, off, &v.to_le_bytes())?;
                }
                4 => {
                    off = write_slice(out, off, &dict_id.to_le_bytes())?;
                }
                _ => return Err(Errno::Einval),
            }
        }

        if let Some(fcs) = self.frame_content_size {
            let f_len = fcs_len(self.frame_content_size_flag, self.single_segment_flag)?;
            match f_len {
                1 => {
                    let b = u8::try_from(fcs).map_err(|_| Errno::Einval)?;
                    off = write_slice(out, off, &[b])?;
                }
                2 => {
                    let adj = fcs.checked_sub(256).ok_or(Errno::Einval)?;
                    let v = u16::try_from(adj).map_err(|_| Errno::Einval)?;
                    off = write_slice(out, off, &v.to_le_bytes())?;
                }
                4 => {
                    let v = u32::try_from(fcs).map_err(|_| Errno::Einval)?;
                    off = write_slice(out, off, &v.to_le_bytes())?;
                }
                8 => {
                    off = write_slice(out, off, &fcs.to_le_bytes())?;
                }
                _ => return Err(Errno::Einval),
            }
        }

        Ok(off)
    }

    /// Decodes a Zstandard frame header from bytes, returning `(header, bytes_consumed)`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), Errno> {
        let magic = read_u32_le(bytes, 0)?;
        if magic != ZSTD_MAGIC {
            return Err(Errno::Einval);
        }

        let desc = read_u8(bytes, 4)?;
        if (desc & 0x08) != 0 {
            // Reserved bit MUST be 0 per RFC 8878.
            return Err(Errno::Einval);
        }

        let frame_content_size_flag = (desc >> 6) & 0x03;
        let single_segment_flag = (desc & 0x20) != 0;
        let content_checksum_flag = (desc & 0x04) != 0;
        let dictionary_id_flag = desc & 0x03;

        let mut off: usize = 5;
        let window_descriptor = if single_segment_flag {
            None
        } else {
            let wd = read_u8(bytes, off)?;
            off = off.checked_add(1).ok_or(Errno::Einval)?;
            Some(wd)
        };

        let d_len = dict_id_len(dictionary_id_flag)?;
        let dictionary_id = match d_len {
            0 => None,
            1 => {
                let v = u32::from(read_u8(bytes, off)?);
                off = off.checked_add(1).ok_or(Errno::Einval)?;
                Some(v)
            }
            2 => {
                let v = u32::from(read_u16_le(bytes, off)?);
                off = off.checked_add(2).ok_or(Errno::Einval)?;
                Some(v)
            }
            4 => {
                let v = read_u32_le(bytes, off)?;
                off = off.checked_add(4).ok_or(Errno::Einval)?;
                Some(v)
            }
            _ => return Err(Errno::Einval),
        };

        let f_len = fcs_len(frame_content_size_flag, single_segment_flag)?;
        let frame_content_size = match f_len {
            0 => None,
            1 => {
                let v = u64::from(read_u8(bytes, off)?);
                off = off.checked_add(1).ok_or(Errno::Einval)?;
                Some(v)
            }
            2 => {
                let raw = u64::from(read_u16_le(bytes, off)?);
                off = off.checked_add(2).ok_or(Errno::Einval)?;
                Some(raw.checked_add(256).ok_or(Errno::Einval)?)
            }
            4 => {
                let v = u64::from(read_u32_le(bytes, off)?);
                off = off.checked_add(4).ok_or(Errno::Einval)?;
                Some(v)
            }
            8 => {
                let v = read_u64_le(bytes, off)?;
                off = off.checked_add(8).ok_or(Errno::Einval)?;
                Some(v)
            }
            _ => return Err(Errno::Einval),
        };

        let header = Self {
            frame_content_size_flag,
            single_segment_flag,
            content_checksum_flag,
            dictionary_id_flag,
            window_descriptor,
            dictionary_id,
            frame_content_size,
        };
        Ok((header, off))
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all frame header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &[self.frame_content_size_flag]);
        h = fnv1a_update(h, &[u8::from(self.single_segment_flag)]);
        h = fnv1a_update(h, &[u8::from(self.content_checksum_flag)]);
        h = fnv1a_update(h, &[self.dictionary_id_flag]);
        match self.window_descriptor {
            Some(wd) => h = fnv1a_update(h, &[1, wd]),
            None => h = fnv1a_update(h, &[0]),
        }
        match self.dictionary_id {
            Some(id) => {
                h = fnv1a_update(h, &[1]);
                h = fnv1a_update(h, &id.to_le_bytes());
            }
            None => h = fnv1a_update(h, &[0]),
        }
        match self.frame_content_size {
            Some(fcs) => {
                h = fnv1a_update(h, &[1]);
                h = fnv1a_update(h, &fcs.to_le_bytes());
            }
            None => h = fnv1a_update(h, &[0]),
        }
        h
    }
}

/// RFC 8878 Zstandard block type (values `0..=2`; `3` is reserved and rejected).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ZstdBlockType {
    Raw = 0,
    Rle = 1,
    Compressed = 2,
}

/// RFC 8878 3-byte little-endian Zstandard block header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ZstdBlockHeader {
    pub last_block: bool,
    pub block_type: ZstdBlockType,
    pub block_size: u32,
}

impl ZstdBlockHeader {
    /// Encodes the block header into 3 little-endian bytes, rejecting sizes > 21 bits.
    pub fn encode(&self) -> Result<[u8; ZSTD_BLOCK_HEADER_SIZE], Errno> {
        if self.block_size > ZSTD_MAX_BLOCK_SIZE {
            return Err(Errno::Einval);
        }
        let raw = u32::from(self.last_block)
            | (u32::from(self.block_type as u8) << 1)
            | (self.block_size << 3);
        let le = raw.to_le_bytes();
        let b0 = le.first().copied().ok_or(Errno::Einval)?;
        let b1 = le.get(1).copied().ok_or(Errno::Einval)?;
        let b2 = le.get(2).copied().ok_or(Errno::Einval)?;
        Ok([b0, b1, b2])
    }

    /// Decodes a 3-byte little-endian block header, rejecting reserved block type `3`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let b0 = u32::from(read_u8(bytes, 0)?);
        let b1 = u32::from(read_u8(bytes, 1)?);
        let b2 = u32::from(read_u8(bytes, 2)?);
        let raw = b0 | (b1 << 8) | (b2 << 16);

        let last_block = (raw & 0x01) != 0;
        let block_type = match (raw >> 1) & 0x03 {
            0 => ZstdBlockType::Raw,
            1 => ZstdBlockType::Rle,
            2 => ZstdBlockType::Compressed,
            _ => return Err(Errno::Einval),
        };
        let block_size = raw >> 3;
        Ok(Self {
            last_block,
            block_type,
            block_size,
        })
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the block header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &[u8::from(self.last_block)]);
        h = fnv1a_update(h, &[self.block_type as u8]);
        h = fnv1a_update(h, &self.block_size.to_le_bytes());
        h
    }
}
