//! Deterministic, zero-allocation Snappy Framing Format (`sNaPpY`) chunk header
//! and masked CRC-32C helper codec and validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Byte length of a Snappy framing chunk header.
pub const SNAPPY_CHUNK_HEADER_LEN: usize = 4;
/// Maximum 24-bit payload length representable in a chunk header.
pub const SNAPPY_MAX_CHUNK_LEN: u32 = 0x00FF_FFFF;
/// Expected payload bytes of a stream identifier chunk (`"sNaPpY"`).
pub const SNAPPY_STREAM_ID_PAYLOAD: [u8; 6] = *b"sNaPpY";
/// Masking constant defined by the Snappy framing format specification.
pub const SNAPPY_CRC_MASK_DELTA: u32 = 0xA282_EAD8;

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

/// Applies the Snappy framing CRC-32C mask.
#[inline]
pub const fn mask_crc32c(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(SNAPPY_CRC_MASK_DELTA)
}

/// Reverses the Snappy framing CRC-32C mask.
#[inline]
pub const fn unmask_crc32c(masked: u32) -> u32 {
    let rot = masked.wrapping_sub(SNAPPY_CRC_MASK_DELTA);
    rot.rotate_left(15)
}

/// Recognized Snappy framing chunk types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SnappyChunkType {
    /// Compressed data chunk (`0x00`).
    CompressedData = 0x00,
    /// Uncompressed data chunk (`0x01`).
    UncompressedData = 0x01,
    /// Padding chunk (`0xFE`).
    Padding = 0xFE,
    /// Stream identifier chunk (`0xFF`, payload `"sNaPpY"`).
    StreamIdentifier = 0xFF,
}

impl SnappyChunkType {
    /// Parses a chunk type byte, rejecting unknown/reserved chunk IDs.
    pub const fn from_byte(byte: u8) -> Result<Self, Errno> {
        match byte {
            0x00 => Ok(Self::CompressedData),
            0x01 => Ok(Self::UncompressedData),
            0xFE => Ok(Self::Padding),
            0xFF => Ok(Self::StreamIdentifier),
            _ => Err(Errno::Einval),
        }
    }
}

/// 4-byte little-endian Snappy framing chunk header (1-byte type + 3-byte length).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SnappyChunkHeader {
    /// Chunk type identifier.
    pub chunk_type: SnappyChunkType,
    /// Chunk payload length in bytes (`<= 0x00FF_FFFF`; must be `6` for stream identifier).
    pub length: u32,
}

impl SnappyChunkHeader {
    /// Creates and validates a chunk header.
    pub const fn new(chunk_type: SnappyChunkType, length: u32) -> Result<Self, Errno> {
        let hdr = Self { chunk_type, length };
        match hdr.validate() {
            Ok(()) => Ok(hdr),
            Err(e) => Err(e),
        }
    }

    /// Validates length bounds and enforces `length == 6` for stream identifier chunks.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.length > SNAPPY_MAX_CHUNK_LEN {
            return Err(Errno::Einval);
        }
        if matches!(self.chunk_type, SnappyChunkType::StreamIdentifier)
            && self.length != SNAPPY_STREAM_ID_PAYLOAD.len() as u32
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the 4-byte little-endian chunk header.
    pub fn encode(&self) -> [u8; SNAPPY_CHUNK_HEADER_LEN] {
        let len_bytes = self.length.to_le_bytes();
        [self.chunk_type as u8, len_bytes[0], len_bytes[1], len_bytes[2]]
    }

    /// Decodes and validates a 4-byte Snappy framing chunk header.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < SNAPPY_CHUNK_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let chunk_type = SnappyChunkType::from_byte(bytes.first().copied().ok_or(Errno::Einval)?)?;
        let b0 = bytes.get(1).copied().ok_or(Errno::Einval)?;
        let b1 = bytes.get(2).copied().ok_or(Errno::Einval)?;
        let b2 = bytes.get(3).copied().ok_or(Errno::Einval)?;
        let length = u32::from_le_bytes([b0, b1, b2, 0]);
        Self::new(chunk_type, length)
    }

    /// Validates a full stream identifier chunk (header + 6-byte `"sNaPpY"` payload).
    pub fn validate_stream_id_chunk(chunk: &[u8]) -> Result<Self, Errno> {
        let hdr = Self::decode(chunk)?;
        if hdr.chunk_type != SnappyChunkType::StreamIdentifier {
            return Err(Errno::Einval);
        }
        let payload = chunk.get(SNAPPY_CHUNK_HEADER_LEN..).ok_or(Errno::Einval)?;
        if payload.len() < SNAPPY_STREAM_ID_PAYLOAD.len() {
            return Err(Errno::Einval);
        }
        for (i, &expected) in SNAPPY_STREAM_ID_PAYLOAD.iter().enumerate() {
            if payload.get(i).copied() != Some(expected) {
                return Err(Errno::Einval);
            }
        }
        Ok(hdr)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded chunk header.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}
