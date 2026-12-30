//! Deterministic, zero-allocation 9P2000.L (`virtio-9p`) message header and
//! length-prefixed UTF-8 string codec for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]` implementation of:
//! - 7-byte little-endian [`P9Header`] (`size: u32`, `msg_type: u8`, `tag: u16`)
//!   with strict `size >= 7` and `size <= max_msize` validation
//! - Standard 9P2000.L message type constants and [`P9MsgType`] helper enum
//! - 2-byte little-endian length-prefixed UTF-8 string encode/decode helpers
//! - Deterministic `hash_state` helpers for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::str;
use ferrux_types::{DeterministicHasher, Errno};

/// Encoded byte length of [`P9Header`].
pub const P9_HEADER_SIZE: usize = 7;
/// Default maximum 9P message size (`msize`) used in standard configurations.
pub const P9_DEFAULT_MSIZE: u32 = 8192;
/// Sentinel tag used by `TVERSION` / `RVERSION`.
pub const P9_NOTAG: u16 = 0xFFFF;

/// Standard 9P2000.L message types.
pub const TLERROR: u8 = 6;
pub const RLERROR: u8 = 7;
pub const TSTATFS: u8 = 8;
pub const RSTATFS: u8 = 9;
pub const TLOPEN: u8 = 12;
pub const RLOPEN: u8 = 13;
pub const TVERSION: u8 = 100;
pub const RVERSION: u8 = 101;
pub const TATTACH: u8 = 104;
pub const RATTACH: u8 = 105;
pub const TWALK: u8 = 110;
pub const RWALK: u8 = 111;
pub const TREAD: u8 = 116;
pub const RREAD: u8 = 117;
pub const TWRITE: u8 = 118;
pub const RWRITE: u8 = 119;
pub const TCLUNK: u8 = 120;
pub const RCLUNK: u8 = 121;

/// Typed representation of standard 9P2000.L message types.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum P9MsgType {
    Tlerror = TLERROR,
    Rlerror = RLERROR,
    Tstatfs = TSTATFS,
    Rstatfs = RSTATFS,
    Tlopen = TLOPEN,
    Rlopen = RLOPEN,
    Tversion = TVERSION,
    Rversion = RVERSION,
    Tattach = TATTACH,
    Rattach = RATTACH,
    Twalk = TWALK,
    Rwalk = RWALK,
    Tread = TREAD,
    Rread = RREAD,
    Twrite = TWRITE,
    Rwrite = RWRITE,
    Tclunk = TCLUNK,
    Rclunk = RCLUNK,
}

impl P9MsgType {
    /// Converts a raw `u8` message type into a [`P9MsgType`], or `Err(Errno::Einval)` if unknown.
    pub const fn from_u8(raw: u8) -> Result<Self, Errno> {
        match raw {
            TLERROR => Ok(Self::Tlerror),
            RLERROR => Ok(Self::Rlerror),
            TSTATFS => Ok(Self::Tstatfs),
            RSTATFS => Ok(Self::Rstatfs),
            TLOPEN => Ok(Self::Tlopen),
            RLOPEN => Ok(Self::Rlopen),
            TVERSION => Ok(Self::Tversion),
            RVERSION => Ok(Self::Rversion),
            TATTACH => Ok(Self::Tattach),
            RATTACH => Ok(Self::Rattach),
            TWALK => Ok(Self::Twalk),
            RWALK => Ok(Self::Rwalk),
            TREAD => Ok(Self::Tread),
            RREAD => Ok(Self::Rread),
            TWRITE => Ok(Self::Twrite),
            RWRITE => Ok(Self::Rwrite),
            TCLUNK => Ok(Self::Tclunk),
            RCLUNK => Ok(Self::Rclunk),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw `u8` message type byte.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Returns `true` for request (`T*`) message types (even codes).
    #[must_use]
    pub const fn is_request(self) -> bool {
        (self as u8).is_multiple_of(2)
    }

    /// Returns `true` for response (`R*`) message types (odd codes).
    #[must_use]
    pub const fn is_response(self) -> bool {
        !(self as u8).is_multiple_of(2)
    }

    /// Returns the paired `R*` response type for a `T*` request type, or `None` if already `R*`.
    #[must_use]
    pub const fn response_type(self) -> Option<Self> {
        match self {
            Self::Tlerror => Some(Self::Rlerror),
            Self::Tstatfs => Some(Self::Rstatfs),
            Self::Tlopen => Some(Self::Rlopen),
            Self::Tversion => Some(Self::Rversion),
            Self::Tattach => Some(Self::Rattach),
            Self::Twalk => Some(Self::Rwalk),
            Self::Tread => Some(Self::Rread),
            Self::Twrite => Some(Self::Rwrite),
            Self::Tclunk => Some(Self::Rclunk),
            Self::Rlerror
            | Self::Rstatfs
            | Self::Rlopen
            | Self::Rversion
            | Self::Rattach
            | Self::Rwalk
            | Self::Rread
            | Self::Rwrite
            | Self::Rclunk => None,
        }
    }
}

/// 7-byte little-endian 9P2000.L message header (`size[4] type[1] tag[2]`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct P9Header {
    pub size: u32,
    pub msg_type: u8,
    pub tag: u16,
}

impl P9Header {
    /// Validates `size >= P9_HEADER_SIZE` and `size <= max_msize`.
    pub const fn validate(&self, max_msize: u32) -> Result<(), Errno> {
        if (self.size as usize) < P9_HEADER_SIZE {
            return Err(Errno::Einval);
        }
        if self.size > max_msize {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the header as 7 little-endian bytes without validation.
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; P9_HEADER_SIZE] {
        let s = self.size.to_le_bytes();
        let t = self.tag.to_le_bytes();
        [s[0], s[1], s[2], s[3], self.msg_type, t[0], t[1]]
    }

    /// Decodes and validates a 7-byte little-endian 9P header from `bytes`.
    pub fn from_le_bytes(bytes: &[u8], max_msize: u32) -> Result<Self, Errno> {
        let (head, _) = bytes
            .split_first_chunk::<P9_HEADER_SIZE>()
            .ok_or(Errno::Einval)?;
        let (size_b, rest) = head.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (type_b, rest) = rest.split_first_chunk::<1>().ok_or(Errno::Einval)?;
        let (tag_b, _) = rest.split_first_chunk::<2>().ok_or(Errno::Einval)?;

        let hdr = Self {
            size: u32::from_le_bytes(*size_b),
            msg_type: type_b[0],
            tag: u16::from_le_bytes(*tag_b),
        };
        hdr.validate(max_msize)?;
        Ok(hdr)
    }

    /// Decodes a complete 9P frame, requiring `hdr.size as usize == frame.len()`.
    pub fn decode_frame(frame: &[u8], max_msize: u32) -> Result<(Self, &[u8]), Errno> {
        let hdr = Self::from_le_bytes(frame, max_msize)?;
        if hdr.size as usize != frame.len() {
            return Err(Errno::Einval);
        }
        let payload = frame.get(P9_HEADER_SIZE..).ok_or(Errno::Einval)?;
        Ok((hdr, payload))
    }

    /// Computes a deterministic 64-bit hash of the header bytes.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_bytes(&self.to_le_bytes());
        h.finish()
    }
}

/// Encodes `s` as a 2-byte little-endian length prefix followed by UTF-8 bytes.
/// Returns the total number of bytes written (`2 + s.len()`).
pub fn encode_p9_str(s: &str, out: &mut [u8]) -> Result<usize, Errno> {
    let raw = s.as_bytes();
    let len_u16 = u16::try_from(raw.len()).map_err(|_| Errno::Einval)?;
    let total = raw.len().checked_add(2).ok_or(Errno::Einval)?;
    let target = out.get_mut(..total).ok_or(Errno::Einval)?;
    let (len_dst, data_dst) = target.split_at_mut(2);
    len_dst.copy_from_slice(&len_u16.to_le_bytes());
    data_dst.copy_from_slice(raw);
    Ok(total)
}

/// Decodes a 2-byte little-endian length-prefixed UTF-8 string from `bytes`,
/// returning `(decoded_str, remaining_bytes)`.
pub fn decode_p9_str(bytes: &[u8]) -> Result<(&str, &[u8]), Errno> {
    let (len_b, rest) = bytes.split_first_chunk::<2>().ok_or(Errno::Einval)?;
    let len = usize::from(u16::from_le_bytes(*len_b));
    let str_bytes = rest.get(..len).ok_or(Errno::Einval)?;
    let remaining = rest.get(len..).ok_or(Errno::Einval)?;
    let decoded = str::from_utf8(str_bytes).map_err(|_| Errno::Einval)?;
    Ok((decoded, remaining))
}

/// Computes a deterministic 64-bit hash over a 9P header and payload bytes.
#[must_use]
pub fn hash_state(header: &P9Header, payload: &[u8]) -> u64 {
    let mut h = DeterministicHasher::new();
    h.write_bytes(&header.to_le_bytes());
    h.write_u64(payload.len() as u64);
    h.write_bytes(payload);
    h.finish()
}
