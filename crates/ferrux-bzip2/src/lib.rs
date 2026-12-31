//! Deterministic, zero-allocation bzip2 Stream Header and Block/EOS Header codec and validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Byte length of a bzip2 stream header (`"BZh"` + level digit).
pub const BZIP2_STREAM_HEADER_LEN: usize = 4;
/// Byte length of a bzip2 block or EOS header (6-byte magic + 4-byte CRC-32).
pub const BZIP2_BLOCK_HEADER_LEN: usize = 10;

/// 3-byte bzip2 stream magic (`"BZh"`).
pub const BZIP2_STREAM_MAGIC: [u8; 3] = *b"BZh";
/// 48-bit BCD digits of pi marking a bzip2 compressed block header.
pub const BZIP2_BLOCK_MAGIC: [u8; 6] = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
/// 48-bit BCD digits of sqrt(pi) marking a bzip2 end-of-stream marker.
pub const BZIP2_EOS_MAGIC: [u8; 6] = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];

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

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let b0 = buf.get(off).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(off.saturating_add(1)).copied().ok_or(Errno::Einval)?;
    let b2 = buf.get(off.saturating_add(2)).copied().ok_or(Errno::Einval)?;
    let b3 = buf.get(off.saturating_add(3)).copied().ok_or(Errno::Einval)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn read_array<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], Errno> {
    let mut out = [0u8; N];
    let mut copied = 0usize;
    for (dst, &src) in out.iter_mut().zip(buf.iter().skip(off).take(N)) {
        *dst = src;
        copied = copied.saturating_add(1);
    }
    if copied != N {
        return Err(Errno::Einval);
    }
    Ok(out)
}

fn write_bytes(out: &mut [u8], off: usize, src: &[u8]) {
    for (i, &b) in src.iter().enumerate() {
        if let Some(dst) = out.get_mut(off.saturating_add(i)) {
            *dst = b;
        }
    }
}

/// Returns `true` if `magic` matches the 48-bit bzip2 end-of-stream marker.
pub fn is_eos_magic(magic: &[u8; 6]) -> bool {
    *magic == BZIP2_EOS_MAGIC
}

/// 4-byte bzip2 stream header (`"BZh1"` .. `"BZh9"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bzip2StreamHeader {
    /// Compression level / block size multiplier (`1..=9`).
    pub level: u8,
}

impl Bzip2StreamHeader {
    /// Creates a new stream header for `level` in `1..=9`.
    pub const fn new(level: u8) -> Result<Self, Errno> {
        if level < 1 || level > 9 {
            return Err(Errno::Einval);
        }
        Ok(Self { level })
    }

    /// Returns the uncompressed block size in bytes: `level * 100_000`.
    pub const fn block_size_bytes(&self) -> u32 {
        (self.level as u32).saturating_mul(100_000)
    }

    /// Encodes the 4-byte stream header.
    pub fn encode(&self) -> [u8; BZIP2_STREAM_HEADER_LEN] {
        [
            BZIP2_STREAM_MAGIC[0],
            BZIP2_STREAM_MAGIC[1],
            BZIP2_STREAM_MAGIC[2],
            b'0'.saturating_add(self.level),
        ]
    }

    /// Decodes and validates a 4-byte bzip2 stream header.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < BZIP2_STREAM_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let magic = read_array::<3>(bytes, 0)?;
        if magic != BZIP2_STREAM_MAGIC {
            return Err(Errno::Einval);
        }
        let digit = bytes.get(3).copied().ok_or(Errno::Einval)?;
        if !matches!(digit, b'1'..=b'9') {
            return Err(Errno::Einval);
        }
        let level = digit.saturating_sub(b'0');
        Self::new(level)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded stream header.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}

/// 10-byte bzip2 block or end-of-stream header (48-bit magic + big-endian 32-bit CRC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bzip2BlockHeader {
    /// 48-bit block (`BZIP2_BLOCK_MAGIC`) or EOS (`BZIP2_EOS_MAGIC`) identifier.
    pub magic: [u8; 6],
    /// Block CRC-32 (or combined stream CRC-32 for EOS headers).
    pub crc32: u32,
}

impl Bzip2BlockHeader {
    /// Creates a standard compressed block header with `BZIP2_BLOCK_MAGIC`.
    pub const fn new_block(crc32: u32) -> Self {
        Self {
            magic: BZIP2_BLOCK_MAGIC,
            crc32,
        }
    }

    /// Creates an end-of-stream marker header with `BZIP2_EOS_MAGIC`.
    pub const fn new_eos(combined_crc32: u32) -> Self {
        Self {
            magic: BZIP2_EOS_MAGIC,
            crc32: combined_crc32,
        }
    }

    /// Returns `true` if this header is an end-of-stream marker.
    pub fn is_eos(&self) -> bool {
        is_eos_magic(&self.magic)
    }

    /// Validates that `magic` is either `BZIP2_BLOCK_MAGIC` or `BZIP2_EOS_MAGIC`.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.magic != BZIP2_BLOCK_MAGIC && !is_eos_magic(&self.magic) {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the 10-byte header with a big-endian CRC-32.
    pub fn encode(&self) -> [u8; BZIP2_BLOCK_HEADER_LEN] {
        let mut out = [0u8; BZIP2_BLOCK_HEADER_LEN];
        write_bytes(&mut out, 0, &self.magic);
        write_bytes(&mut out, 6, &self.crc32.to_be_bytes());
        out
    }

    /// Decodes and validates a 10-byte bzip2 block or EOS header.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < BZIP2_BLOCK_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let header = Self {
            magic: read_array::<6>(bytes, 0)?,
            crc32: read_u32_be(bytes, 6)?,
        };
        header.validate()?;
        Ok(header)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded header.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}
