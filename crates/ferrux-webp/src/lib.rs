#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// RIFF container signature (4 bytes).
pub const RIFF_SIGNATURE: [u8; 4] = *b"RIFF";

/// WebP form type signature (4 bytes).
pub const WEBP_SIGNATURE: [u8; 4] = *b"WEBP";

/// VP8X extended header chunk FourCC (4 bytes).
pub const VP8X_FOURCC: [u8; 4] = *b"VP8X";

/// Encoded byte length of `WebpRiffHeader`.
pub const WEBP_RIFF_HEADER_SIZE: usize = 12;

/// Encoded byte length of the `Vp8xHeader` chunk payload.
pub const VP8X_PAYLOAD_SIZE: usize = 10;

/// Maximum encodable 24-bit `canvas_*_minus_1` field value.
pub const VP8X_MAX_DIM_MINUS_1: u32 = 0x00FF_FFFF;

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

fn read_u24_le(bytes: &[u8], offset: usize) -> Result<u32, Errno> {
    let b0 = u32::from(read_u8(bytes, offset)?);
    let b1 = u32::from(read_u8(bytes, offset.checked_add(1).ok_or(Errno::Einval)?)?);
    let b2 = u32::from(read_u8(bytes, offset.checked_add(2).ok_or(Errno::Einval)?)?);
    Ok(b0 | (b1 << 8) | (b2 << 16))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = bytes.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<usize, Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Einval)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    target.copy_from_slice(src);
    Ok(end)
}

fn write_u24_le(dst: &mut [u8], offset: usize, value: u32) -> Result<usize, Errno> {
    if value > VP8X_MAX_DIM_MINUS_1 {
        return Err(Errno::Einval);
    }
    let le = value.to_le_bytes();
    let b0 = le.first().copied().ok_or(Errno::Einval)?;
    let b1 = le.get(1).copied().ok_or(Errno::Einval)?;
    let b2 = le.get(2).copied().ok_or(Errno::Einval)?;
    write_slice(dst, offset, &[b0, b1, b2])
}

/// 12-byte RIFF/WEBP container header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct WebpRiffHeader {
    pub file_size_minus_8: u32,
}

impl WebpRiffHeader {
    /// Validates that `file_size_minus_8 >= 4`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.file_size_minus_8 < 4 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Validates invariants and encodes the 12-byte `RIFF <size> WEBP` header.
    pub fn encode(&self) -> Result<[u8; WEBP_RIFF_HEADER_SIZE], Errno> {
        self.validate()?;
        let mut out = [0u8; WEBP_RIFF_HEADER_SIZE];
        let mut off = write_slice(&mut out, 0, &RIFF_SIGNATURE)?;
        off = write_slice(&mut out, off, &self.file_size_minus_8.to_le_bytes())?;
        let _ = write_slice(&mut out, off, &WEBP_SIGNATURE)?;
        Ok(out)
    }

    /// Decodes a 12-byte RIFF/WEBP header, enforcing `b"RIFF"`, `size >= 4`, and `b"WEBP"`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes.get(0..WEBP_RIFF_HEADER_SIZE).ok_or(Errno::Einval)?;
        if slice.get(0..4) != Some(RIFF_SIGNATURE.as_slice()) {
            return Err(Errno::Einval);
        }
        if slice.get(8..12) != Some(WEBP_SIGNATURE.as_slice()) {
            return Err(Errno::Einval);
        }
        let header = Self {
            file_size_minus_8: read_u32_le(slice, 4)?,
        };
        header.validate()?;
        Ok(header)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &RIFF_SIGNATURE);
        h = fnv1a_update(h, &self.file_size_minus_8.to_le_bytes());
        h = fnv1a_update(h, &WEBP_SIGNATURE);
        h
    }
}

/// 10-byte VP8X extended header chunk payload (RFC 9649).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Vp8xHeader {
    pub icc: bool,
    pub alpha: bool,
    pub exif: bool,
    pub xmp: bool,
    pub animation: bool,
    pub canvas_width_minus_1: u32,
    pub canvas_height_minus_1: u32,
}

impl Vp8xHeader {
    /// Returns the decoded canvas width in pixels (`canvas_width_minus_1 + 1`).
    pub fn width(&self) -> Result<u32, Errno> {
        if self.canvas_width_minus_1 > VP8X_MAX_DIM_MINUS_1 {
            return Err(Errno::Einval);
        }
        self.canvas_width_minus_1
            .checked_add(1)
            .ok_or(Errno::Einval)
    }

    /// Returns the decoded canvas height in pixels (`canvas_height_minus_1 + 1`).
    pub fn height(&self) -> Result<u32, Errno> {
        if self.canvas_height_minus_1 > VP8X_MAX_DIM_MINUS_1 {
            return Err(Errno::Einval);
        }
        self.canvas_height_minus_1
            .checked_add(1)
            .ok_or(Errno::Einval)
    }

    /// Returns the total canvas pixel count (`width * height`) when it fits in `u32`.
    pub fn pixel_count(&self) -> Result<u32, Errno> {
        let w = self.width()?;
        let h = self.height()?;
        w.checked_mul(h).ok_or(Errno::Einval)
    }

    /// Validates 24-bit dimension bounds and that `width * height <= u32::MAX`.
    pub fn validate(&self) -> Result<(), Errno> {
        let _ = self.pixel_count()?;
        Ok(())
    }

    /// Validates invariants and encodes the 10-byte VP8X payload (with zeroed 24-bit reserved).
    pub fn encode(&self) -> Result<[u8; VP8X_PAYLOAD_SIZE], Errno> {
        self.validate()?;
        let mut flags: u8 = 0;
        if self.icc {
            flags |= 0x20;
        }
        if self.alpha {
            flags |= 0x10;
        }
        if self.exif {
            flags |= 0x08;
        }
        if self.xmp {
            flags |= 0x04;
        }
        if self.animation {
            flags |= 0x02;
        }

        let mut out = [0u8; VP8X_PAYLOAD_SIZE];
        let mut off = write_slice(&mut out, 0, &[flags])?;
        // bytes 1..4 are 24-bit reserved (always 0)
        off = off.checked_add(3).ok_or(Errno::Einval)?;
        off = write_u24_le(&mut out, off, self.canvas_width_minus_1)?;
        let _ = write_u24_le(&mut out, off, self.canvas_height_minus_1)?;
        Ok(out)
    }

    /// Decodes a 10-byte VP8X payload, enforcing zeroed 24-bit reserved bytes and pixel bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let slice = bytes.get(0..VP8X_PAYLOAD_SIZE).ok_or(Errno::Einval)?;
        let flags = read_u8(slice, 0)?;
        let reserved = slice.get(1..4).ok_or(Errno::Einval)?;
        if reserved != [0, 0, 0].as_slice() {
            return Err(Errno::Einval);
        }

        let header = Self {
            icc: (flags & 0x20) != 0,
            alpha: (flags & 0x10) != 0,
            exif: (flags & 0x08) != 0,
            xmp: (flags & 0x04) != 0,
            animation: (flags & 0x02) != 0,
            canvas_width_minus_1: read_u24_le(slice, 4)?,
            canvas_height_minus_1: read_u24_le(slice, 7)?,
        };
        header.validate()?;
        Ok(header)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all VP8X fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV1A_OFFSET_BASIS;
        h = fnv1a_update(h, &[u8::from(self.icc)]);
        h = fnv1a_update(h, &[u8::from(self.alpha)]);
        h = fnv1a_update(h, &[u8::from(self.exif)]);
        h = fnv1a_update(h, &[u8::from(self.xmp)]);
        h = fnv1a_update(h, &[u8::from(self.animation)]);
        h = fnv1a_update(h, &self.canvas_width_minus_1.to_le_bytes());
        h = fnv1a_update(h, &self.canvas_height_minus_1.to_le_bytes());
        h
    }
}

/// Zero-copy iterator over RIFF/WEBP chunks yielding `(fourcc, payload)` pairs,
/// skipping even-byte padding automatically.
#[derive(Debug, Copy, Clone)]
pub struct WebpChunkIter<'a> {
    bytes: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> WebpChunkIter<'a> {
    /// Creates an iterator starting at byte `0` of `chunk_stream` (after the 12-byte header).
    #[must_use]
    pub fn new(chunk_stream: &'a [u8]) -> Self {
        Self {
            bytes: chunk_stream,
            offset: 0,
            done: false,
        }
    }

    /// Validates the 12-byte RIFF/WEBP header at the start of `image` and returns a chunk iterator.
    pub fn from_webp(image: &'a [u8]) -> Result<Self, Errno> {
        let _ = WebpRiffHeader::decode(image)?;
        let tail = image.get(WEBP_RIFF_HEADER_SIZE..).ok_or(Errno::Einval)?;
        Ok(Self::new(tail))
    }
}

impl<'a> Iterator for WebpChunkIter<'a> {
    type Item = Result<([u8; 4], &'a [u8]), Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.offset >= self.bytes.len() {
            return None;
        }
        let fourcc_end = match self.offset.checked_add(4) {
            Some(v) => v,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let fourcc: [u8; 4] = match self
            .bytes
            .get(self.offset..fourcc_end)
            .and_then(|s| s.try_into().ok())
        {
            Some(f) => f,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let size = match read_u32_le(self.bytes, fourcc_end) {
            Ok(s) => s,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let payload_start = match fourcc_end.checked_add(4) {
            Some(v) => v,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let size_usize = match usize::try_from(size) {
            Ok(s) => s,
            Err(_) => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let payload_end = match payload_start.checked_add(size_usize) {
            Some(v) => v,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let payload = match self.bytes.get(payload_start..payload_end) {
            Some(p) => p,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        let pad = usize::from((size & 1) != 0);
        let next_off = match payload_end.checked_add(pad) {
            Some(v) => v,
            None => {
                self.done = true;
                return Some(Err(Errno::Einval));
            }
        };
        if next_off > self.bytes.len() {
            self.done = true;
            return Some(Err(Errno::Einval));
        }

        self.offset = next_off;
        Some(Ok((fourcc, payload)))
    }
}
