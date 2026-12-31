//! Deterministic, zero-allocation FLAC (RFC 9639) Stream Marker,
//! Metadata Block Header, and STREAMINFO codec and validator (big-endian layout).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// 4-byte FLAC stream marker (`"fLaC"`).
pub const FLAC_STREAM_MARKER: [u8; 4] = *b"fLaC";
/// Encoded byte length of a FLAC metadata block header.
pub const FLAC_META_HEADER_LEN: usize = 4;
/// Encoded byte length of a FLAC STREAMINFO metadata block.
pub const FLAC_STREAMINFO_LEN: usize = 34;

/// Maximum 24-bit metadata block length or frame size.
pub const FLAC_MAX_U24: u32 = 0x00FF_FFFF;
/// Maximum 20-bit sample rate value.
pub const FLAC_MAX_SAMPLE_RATE: u32 = 0x000F_FFFF;
/// Maximum 36-bit total sample count.
pub const FLAC_MAX_TOTAL_SAMPLES: u64 = 0x000F_FFFF_FFFF;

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

fn read_u16_be(buf: &[u8], off: usize) -> Result<u16, Errno> {
    let b0 = buf.get(off).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(off.saturating_add(1)).copied().ok_or(Errno::Einval)?;
    Ok(u16::from_be_bytes([b0, b1]))
}

fn read_u24_be(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let b0 = buf.get(off).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(off.saturating_add(1)).copied().ok_or(Errno::Einval)?;
    let b2 = buf.get(off.saturating_add(2)).copied().ok_or(Errno::Einval)?;
    Ok(u32::from_be_bytes([0, b0, b1, b2]))
}

fn read_u64_be(buf: &[u8], off: usize) -> Result<u64, Errno> {
    let b0 = buf.get(off).copied().ok_or(Errno::Einval)?;
    let b1 = buf.get(off.saturating_add(1)).copied().ok_or(Errno::Einval)?;
    let b2 = buf.get(off.saturating_add(2)).copied().ok_or(Errno::Einval)?;
    let b3 = buf.get(off.saturating_add(3)).copied().ok_or(Errno::Einval)?;
    let b4 = buf.get(off.saturating_add(4)).copied().ok_or(Errno::Einval)?;
    let b5 = buf.get(off.saturating_add(5)).copied().ok_or(Errno::Einval)?;
    let b6 = buf.get(off.saturating_add(6)).copied().ok_or(Errno::Einval)?;
    let b7 = buf.get(off.saturating_add(7)).copied().ok_or(Errno::Einval)?;
    Ok(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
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

/// Validates that `bytes` begins with the exact 4-byte FLAC stream marker `b"fLaC"`.
pub fn check_stream_marker(bytes: &[u8]) -> Result<(), Errno> {
    if read_array::<4>(bytes, 0)? != FLAC_STREAM_MARKER {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// Defined FLAC metadata block types (RFC 9639 §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FlacMetadataBlockType {
    /// Stream parameters (`0`).
    StreamInfo = 0,
    /// Padding (`1`).
    Padding = 1,
    /// Application-specific data (`2`).
    Application = 2,
    /// Seek table (`3`).
    SeekTable = 3,
    /// Vorbis comment tags (`4`).
    VorbisComment = 4,
    /// Cuesheet (`5`).
    CueSheet = 5,
    /// Embedded picture (`6`).
    Picture = 6,
}

impl FlacMetadataBlockType {
    /// Parses a 7-bit metadata block type, rejecting `127` (forbidden) and unknown IDs.
    pub const fn from_u8(val: u8) -> Result<Self, Errno> {
        match val {
            0 => Ok(Self::StreamInfo),
            1 => Ok(Self::Padding),
            2 => Ok(Self::Application),
            3 => Ok(Self::SeekTable),
            4 => Ok(Self::VorbisComment),
            5 => Ok(Self::CueSheet),
            6 => Ok(Self::Picture),
            _ => Err(Errno::Einval),
        }
    }
}

/// 4-byte FLAC metadata block header (big-endian layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlacMetadataBlockHeader {
    /// `true` if this is the last metadata block before audio frames.
    pub is_last: bool,
    /// Metadata block type (`0..=6`).
    pub block_type: FlacMetadataBlockType,
    /// Payload length in bytes (24-bit unsigned integer).
    pub length: u32,
}

impl FlacMetadataBlockHeader {
    /// Validates `length <= 0x00FF_FFFF`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.length > FLAC_MAX_U24 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the 4-byte big-endian metadata block header.
    pub fn encode(&self) -> [u8; FLAC_META_HEADER_LEN] {
        let mut b0 = self.block_type as u8;
        if self.is_last {
            b0 |= 0x80;
        }
        let len = self.length.to_be_bytes();
        [b0, len[1], len[2], len[3]]
    }

    /// Decodes and validates a 4-byte FLAC metadata block header.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < FLAC_META_HEADER_LEN {
            return Err(Errno::Einval);
        }
        let b0 = bytes.first().copied().ok_or(Errno::Einval)?;
        let is_last = (b0 & 0x80) != 0;
        let block_type = FlacMetadataBlockType::from_u8(b0 & 0x7F)?;
        let length = read_u24_be(bytes, 1)?;
        let hdr = Self {
            is_last,
            block_type,
            length,
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded header.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}

/// 34-byte FLAC `STREAMINFO` metadata block payload (big-endian layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlacStreamInfo {
    /// Minimum block size in samples (must be `>= 16`).
    pub min_block_size: u16,
    /// Maximum block size in samples (must be `>= min_block_size`).
    pub max_block_size: u16,
    /// Minimum frame size in bytes (24-bit; `0` if unknown).
    pub min_frame_size: u32,
    /// Maximum frame size in bytes (24-bit; `0` if unknown).
    pub max_frame_size: u32,
    /// Sample rate in Hz (20-bit, must be `> 0`).
    pub sample_rate: u32,
    /// Number of channels (`1..=8`, stored as `channels - 1`).
    pub channels: u8,
    /// Bits per sample (`4..=32`, stored as `bps - 1`).
    pub bits_per_sample: u8,
    /// Total inter-channel samples (36-bit; `0` if unknown).
    pub total_samples: u64,
    /// MD5 signature of the unencoded audio data.
    pub md5_signature: [u8; 16],
}

impl FlacStreamInfo {
    /// Validates all STREAMINFO field bounds.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.min_block_size < 16 || self.max_block_size < self.min_block_size {
            return Err(Errno::Einval);
        }
        if self.min_frame_size > FLAC_MAX_U24 || self.max_frame_size > FLAC_MAX_U24 {
            return Err(Errno::Einval);
        }
        if self.sample_rate == 0 || self.sample_rate > FLAC_MAX_SAMPLE_RATE {
            return Err(Errno::Einval);
        }
        if self.channels < 1 || self.channels > 8 {
            return Err(Errno::Einval);
        }
        if self.bits_per_sample < 4 || self.bits_per_sample > 32 {
            return Err(Errno::Einval);
        }
        if self.total_samples > FLAC_MAX_TOTAL_SAMPLES {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the 34-byte big-endian STREAMINFO block.
    pub fn encode(&self) -> [u8; FLAC_STREAMINFO_LEN] {
        let mut out = [0u8; FLAC_STREAMINFO_LEN];
        write_bytes(&mut out, 0, &self.min_block_size.to_be_bytes());
        write_bytes(&mut out, 2, &self.max_block_size.to_be_bytes());
        let min_f = self.min_frame_size.to_be_bytes();
        let max_f = self.max_frame_size.to_be_bytes();
        write_bytes(&mut out, 4, &[min_f[1], min_f[2], min_f[3]]);
        write_bytes(&mut out, 7, &[max_f[1], max_f[2], max_f[3]]);

        let packed: u64 = ((self.sample_rate as u64) << 44)
            | (((self.channels.saturating_sub(1)) as u64) << 41)
            | (((self.bits_per_sample.saturating_sub(1)) as u64) << 36)
            | (self.total_samples & FLAC_MAX_TOTAL_SAMPLES);
        write_bytes(&mut out, 10, &packed.to_be_bytes());
        write_bytes(&mut out, 18, &self.md5_signature);
        out
    }

    /// Decodes and validates a 34-byte big-endian STREAMINFO block.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < FLAC_STREAMINFO_LEN {
            return Err(Errno::Einval);
        }
        let packed = read_u64_be(bytes, 10)?;
        let sample_rate = ((packed >> 44) & (FLAC_MAX_SAMPLE_RATE as u64)) as u32;
        let channels = (((packed >> 41) & 0x07) as u8).saturating_add(1);
        let bits_per_sample = (((packed >> 36) & 0x1F) as u8).saturating_add(1);
        let total_samples = packed & FLAC_MAX_TOTAL_SAMPLES;

        let info = Self {
            min_block_size: read_u16_be(bytes, 0)?,
            max_block_size: read_u16_be(bytes, 2)?,
            min_frame_size: read_u24_be(bytes, 4)?,
            max_frame_size: read_u24_be(bytes, 7)?,
            sample_rate,
            channels,
            bits_per_sample,
            total_samples,
            md5_signature: read_array::<16>(bytes, 18)?,
        };
        info.validate()?;
        Ok(info)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the encoded STREAMINFO block.
    pub fn hash_state(&self) -> u64 {
        fnv1a_bytes(FNV_OFFSET_BASIS, &self.encode())
    }
}
