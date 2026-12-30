// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation linear framebuffer (`fbdev`) geometry and
//! pixel helper crate for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`PixelFormat`]: `Xrgb8888`, `Rgb888`, `Rgb565`, and `Bgrx8888` encoding/decoding.
//! - [`FbInfo`]: validated geometry (`width`, `height`, `stride_bytes`, `format`)
//!   with checked byte-offset and total-size overflow checks.
//! - Safe slice-backed [`put_pixel`], [`get_pixel`], clipped [`fill_rect`], and
//!   [`clear`] returning `Errno::Einval` on out-of-bounds coordinates or an
//!   undersized backing buffer.
//! - [`hash_state`]: deterministic 64-bit FNV-1a digest over geometry and visible pixels.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// 8-bit-per-channel RGB color.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct Rgb {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
}

impl Rgb {
    /// Creates a new [`Rgb`] color.
    #[must_use]
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }
}

/// Supported linear framebuffer pixel formats (little-endian memory order).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PixelFormat {
    /// 32-bit `0x00RRGGBB` stored as `[B, G, R, 0]`.
    Xrgb8888,
    /// 24-bit packed `[R, G, B]`.
    Rgb888,
    /// 16-bit RGB565 stored little-endian as `[lo, hi]`.
    Rgb565,
    /// 32-bit `0xBBGGRR00` stored as `[0, R, G, B]`.
    Bgrx8888,
}

impl PixelFormat {
    /// Number of bytes occupied by a single pixel.
    #[must_use]
    pub const fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Xrgb8888 | Self::Bgrx8888 => 4,
            Self::Rgb888 => 3,
            Self::Rgb565 => 2,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Xrgb8888 => 1,
            Self::Rgb888 => 2,
            Self::Rgb565 => 3,
            Self::Bgrx8888 => 4,
        }
    }

    /// Encodes `color` into the leading `self.bytes_per_pixel()` bytes of the returned array.
    #[must_use]
    pub const fn encode(self, color: Rgb) -> [u8; 4] {
        match self {
            Self::Xrgb8888 => [color.b, color.g, color.r, 0],
            Self::Rgb888 => [color.r, color.g, color.b, 0],
            Self::Bgrx8888 => [0, color.r, color.g, color.b],
            Self::Rgb565 => {
                let r5 = (color.r >> 3) as u16;
                let g6 = (color.g >> 2) as u16;
                let b5 = (color.b >> 3) as u16;
                let packed = (r5 << 11) | (g6 << 5) | b5;
                let le = packed.to_le_bytes();
                [le[0], le[1], 0, 0]
            }
        }
    }

    /// Decodes a pixel from the leading `self.bytes_per_pixel()` bytes of `bytes`.
    pub fn decode(self, bytes: &[u8]) -> Result<Rgb, Errno> {
        match self {
            Self::Xrgb8888 => {
                let b = bytes.first().copied().ok_or(Errno::Einval)?;
                let g = bytes.get(1).copied().ok_or(Errno::Einval)?;
                let r = bytes.get(2).copied().ok_or(Errno::Einval)?;
                Ok(Rgb::new(r, g, b))
            }
            Self::Rgb888 => {
                let r = bytes.first().copied().ok_or(Errno::Einval)?;
                let g = bytes.get(1).copied().ok_or(Errno::Einval)?;
                let b = bytes.get(2).copied().ok_or(Errno::Einval)?;
                Ok(Rgb::new(r, g, b))
            }
            Self::Bgrx8888 => {
                let r = bytes.get(1).copied().ok_or(Errno::Einval)?;
                let g = bytes.get(2).copied().ok_or(Errno::Einval)?;
                let b = bytes.get(3).copied().ok_or(Errno::Einval)?;
                Ok(Rgb::new(r, g, b))
            }
            Self::Rgb565 => {
                let lo = bytes.first().copied().ok_or(Errno::Einval)?;
                let hi = bytes.get(1).copied().ok_or(Errno::Einval)?;
                let packed = u16::from_le_bytes([lo, hi]);
                let r5 = ((packed >> 11) & 0x1F) as u8;
                let g6 = ((packed >> 5) & 0x3F) as u8;
                let b5 = (packed & 0x1F) as u8;
                let r = (r5 << 3) | (r5 >> 2);
                let g = (g6 << 2) | (g6 >> 4);
                let b = (b5 << 3) | (b5 >> 2);
                Ok(Rgb::new(r, g, b))
            }
        }
    }
}

/// Validated linear framebuffer geometry descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct FbInfo {
    /// Width in pixels (`> 0`).
    pub width: u32,
    /// Height in pixels (`> 0`).
    pub height: u32,
    /// Bytes per scanline (`>= width * format.bytes_per_pixel()`).
    pub stride_bytes: usize,
    /// Pixel encoding format.
    pub format: PixelFormat,
}

impl FbInfo {
    /// Constructs a validated [`FbInfo`], checking stride width and total-size overflow.
    pub fn new(
        width: u32,
        height: u32,
        stride_bytes: usize,
        format: PixelFormat,
    ) -> Result<Self, Errno> {
        if width == 0 || height == 0 {
            return Err(Errno::Einval);
        }
        let w = usize::try_from(width).map_err(|_| Errno::Eoverflow)?;
        let h = usize::try_from(height).map_err(|_| Errno::Eoverflow)?;
        let min_stride = w
            .checked_mul(format.bytes_per_pixel())
            .ok_or(Errno::Eoverflow)?;
        if stride_bytes < min_stride {
            return Err(Errno::Einval);
        }
        let _total = stride_bytes.checked_mul(h).ok_or(Errno::Eoverflow)?;
        Ok(Self {
            width,
            height,
            stride_bytes,
            format,
        })
    }

    /// Active (non-padding) byte width of one scanline (`width * bytes_per_pixel`).
    pub fn row_bytes(&self) -> Result<usize, Errno> {
        let w = usize::try_from(self.width).map_err(|_| Errno::Eoverflow)?;
        w.checked_mul(self.format.bytes_per_pixel())
            .ok_or(Errno::Eoverflow)
    }

    /// Total byte size required for the framebuffer backing slice (`stride_bytes * height`).
    pub fn total_bytes(&self) -> Result<usize, Errno> {
        let h = usize::try_from(self.height).map_err(|_| Errno::Eoverflow)?;
        self.stride_bytes.checked_mul(h).ok_or(Errno::Eoverflow)
    }

    /// Checked byte offset of pixel `(x, y)` inside the backing buffer.
    pub fn pixel_offset(&self, x: u32, y: u32) -> Result<usize, Errno> {
        if x >= self.width || y >= self.height {
            return Err(Errno::Einval);
        }
        let x_us = usize::try_from(x).map_err(|_| Errno::Eoverflow)?;
        let y_us = usize::try_from(y).map_err(|_| Errno::Eoverflow)?;
        let row_off = y_us
            .checked_mul(self.stride_bytes)
            .ok_or(Errno::Eoverflow)?;
        let col_off = x_us
            .checked_mul(self.format.bytes_per_pixel())
            .ok_or(Errno::Eoverflow)?;
        row_off.checked_add(col_off).ok_or(Errno::Eoverflow)
    }

    fn validate_buf(&self, buf_len: usize) -> Result<usize, Errno> {
        let required = self.total_bytes()?;
        if buf_len < required {
            return Err(Errno::Einval);
        }
        Ok(required)
    }
}

/// Writes a single pixel at `(x, y)` into the backing buffer.
pub fn put_pixel(info: &FbInfo, buf: &mut [u8], x: u32, y: u32, color: Rgb) -> Result<(), Errno> {
    info.validate_buf(buf.len())?;
    let bpp = info.format.bytes_per_pixel();
    let offset = info.pixel_offset(x, y)?;
    let end = offset.checked_add(bpp).ok_or(Errno::Eoverflow)?;
    let encoded = info.format.encode(color);
    let dst = buf.get_mut(offset..end).ok_or(Errno::Einval)?;
    let src = encoded.get(..bpp).ok_or(Errno::Einval)?;
    dst.copy_from_slice(src);
    Ok(())
}

/// Reads and decodes a single pixel at `(x, y)` from the backing buffer.
pub fn get_pixel(info: &FbInfo, buf: &[u8], x: u32, y: u32) -> Result<Rgb, Errno> {
    info.validate_buf(buf.len())?;
    let bpp = info.format.bytes_per_pixel();
    let offset = info.pixel_offset(x, y)?;
    let end = offset.checked_add(bpp).ok_or(Errno::Eoverflow)?;
    let src = buf.get(offset..end).ok_or(Errno::Einval)?;
    info.format.decode(src)
}

/// Fills a rectangle clipped to framebuffer bounds `[0..width, 0..height)`.
///
/// Returns the number of pixels actually written (`0` if empty or fully off-screen).
pub fn fill_rect(
    info: &FbInfo,
    buf: &mut [u8],
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    color: Rgb,
) -> Result<usize, Errno> {
    info.validate_buf(buf.len())?;
    if w == 0 || h == 0 || x >= info.width || y >= info.height {
        return Ok(0);
    }
    let x_end = x.saturating_add(w).min(info.width);
    let y_end = y.saturating_add(h).min(info.height);
    let bpp = info.format.bytes_per_pixel();
    let encoded = info.format.encode(color);
    let src = encoded.get(..bpp).ok_or(Errno::Einval)?;

    let mut written = 0usize;
    let mut py = y;
    while py < y_end {
        let mut px = x;
        while px < x_end {
            let offset = info.pixel_offset(px, py)?;
            let end = offset.checked_add(bpp).ok_or(Errno::Eoverflow)?;
            let dst = buf.get_mut(offset..end).ok_or(Errno::Einval)?;
            dst.copy_from_slice(src);
            written = written.saturating_add(1);
            px = px.saturating_add(1);
        }
        py = py.saturating_add(1);
    }
    Ok(written)
}

/// Clears the entire visible framebuffer region `[0..width, 0..height)` to `color`.
pub fn clear(info: &FbInfo, buf: &mut [u8], color: Rgb) -> Result<(), Errno> {
    let _ = fill_rect(info, buf, 0, 0, info.width, info.height, color)?;
    Ok(())
}

/// Computes a deterministic 64-bit FNV-1a digest over geometry and visible pixel bytes.
pub fn hash_state(info: &FbInfo, buf: &[u8]) -> Result<u64, Errno> {
    info.validate_buf(buf.len())?;
    let row_bytes = info.row_bytes()?;
    let mut hasher = DeterministicHasher::new();
    hasher.write_u32(info.width);
    hasher.write_u32(info.height);
    hasher.write_u64(info.stride_bytes as u64);
    hasher.write_bytes(&[info.format.tag()]);

    let mut y = 0u32;
    while y < info.height {
        let y_us = usize::try_from(y).map_err(|_| Errno::Eoverflow)?;
        let start = y_us
            .checked_mul(info.stride_bytes)
            .ok_or(Errno::Eoverflow)?;
        let end = start.checked_add(row_bytes).ok_or(Errno::Eoverflow)?;
        let row = buf.get(start..end).ok_or(Errno::Einval)?;
        hasher.write_bytes(row);
        y = y.saturating_add(1);
    }
    Ok(hasher.finish())
}
