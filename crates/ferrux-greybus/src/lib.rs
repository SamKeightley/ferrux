//! Deterministic, zero-allocation Linux Greybus operation message header codec.
//!
//! Encodes and decodes the 8-byte little-endian `gb_operation_msg_hdr` wire
//! format with strict `size >= 8`, zero-padding, and buffer-length validation,
//! standard `TYPE_RESPONSE` flag and result code helpers, and deterministic
//! FNV-1a state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Encoded byte size of [`GbOpMsgHdr`].
pub const GB_OP_MSG_HDR_SIZE: usize = 8;

/// Bit flag set in `msg_type` for Greybus response messages.
pub const GB_OP_TYPE_RESPONSE: u8 = 0x80;

/// Operation succeeded.
pub const GB_OP_RES_SUCCESS: u8 = 0;
/// Operation was interrupted.
pub const GB_OP_RES_INTERRUPTED: u8 = 1;
/// Operation timed out.
pub const GB_OP_RES_TIMEOUT: u8 = 2;
/// Out of memory on the remote side.
pub const GB_OP_RES_NO_MEMORY: u8 = 3;
/// Protocol error in message format or sequencing.
pub const GB_OP_RES_PROTOCOL_BAD: u8 = 4;
/// Buffer or counter overflow.
pub const GB_OP_RES_OVERFLOW: u8 = 5;
/// Invalid argument or parameter.
pub const GB_OP_RES_INVALID: u8 = 6;
/// Caller should retry the operation.
pub const GB_OP_RES_RETRY: u8 = 7;
/// Target entity does not exist.
pub const GB_OP_RES_NONEXISTENT: u8 = 8;
/// Unspecified error.
pub const GB_OP_RES_UNKNOWN_ERROR: u8 = 255;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
fn read_u16_le(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

/// Typed representation of standard Greybus operation result codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GbOpResult {
    /// Operation succeeded (`0`).
    Success = GB_OP_RES_SUCCESS,
    /// Operation interrupted (`1`).
    Interrupted = GB_OP_RES_INTERRUPTED,
    /// Operation timed out (`2`).
    Timeout = GB_OP_RES_TIMEOUT,
    /// Out of memory (`3`).
    NoMemory = GB_OP_RES_NO_MEMORY,
    /// Bad protocol message (`4`).
    ProtocolBad = GB_OP_RES_PROTOCOL_BAD,
    /// Overflow (`5`).
    Overflow = GB_OP_RES_OVERFLOW,
    /// Invalid argument (`6`).
    Invalid = GB_OP_RES_INVALID,
    /// Retry operation (`7`).
    Retry = GB_OP_RES_RETRY,
    /// Target does not exist (`8`).
    Nonexistent = GB_OP_RES_NONEXISTENT,
    /// Unknown error (`255`).
    UnknownError = GB_OP_RES_UNKNOWN_ERROR,
}

impl GbOpResult {
    /// Decodes a raw `u8` result code into a standard [`GbOpResult`].
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            GB_OP_RES_SUCCESS => Some(Self::Success),
            GB_OP_RES_INTERRUPTED => Some(Self::Interrupted),
            GB_OP_RES_TIMEOUT => Some(Self::Timeout),
            GB_OP_RES_NO_MEMORY => Some(Self::NoMemory),
            GB_OP_RES_PROTOCOL_BAD => Some(Self::ProtocolBad),
            GB_OP_RES_OVERFLOW => Some(Self::Overflow),
            GB_OP_RES_INVALID => Some(Self::Invalid),
            GB_OP_RES_RETRY => Some(Self::Retry),
            GB_OP_RES_NONEXISTENT => Some(Self::Nonexistent),
            GB_OP_RES_UNKNOWN_ERROR => Some(Self::UnknownError),
            _ => None,
        }
    }
}

/// 8-byte little-endian Greybus operation message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GbOpMsgHdr {
    /// Total message size in bytes, including this 8-byte header (`>= 8`).
    pub size: u16,
    /// Operation correlation identifier.
    pub id: u16,
    /// Operation type byte; bit `0x80` (`TYPE_RESPONSE`) marks responses.
    pub msg_type: u8,
    /// Operation result code (meaningful on responses; `0` on requests).
    pub result: u8,
    /// Reserved padding bytes (must be `[0, 0]`).
    pub pad: [u8; 2],
}

impl GbOpMsgHdr {
    /// Bit flag marking a response message (`0x80`).
    pub const TYPE_RESPONSE: u8 = GB_OP_TYPE_RESPONSE;

    /// Result code: success (`0`).
    pub const SUCCESS: u8 = GB_OP_RES_SUCCESS;
    /// Result code: interrupted (`1`).
    pub const INTERRUPTED: u8 = GB_OP_RES_INTERRUPTED;
    /// Result code: timeout (`2`).
    pub const TIMEOUT: u8 = GB_OP_RES_TIMEOUT;
    /// Result code: no memory (`3`).
    pub const NO_MEMORY: u8 = GB_OP_RES_NO_MEMORY;
    /// Result code: protocol bad (`4`).
    pub const PROTOCOL_BAD: u8 = GB_OP_RES_PROTOCOL_BAD;
    /// Result code: overflow (`5`).
    pub const OVERFLOW: u8 = GB_OP_RES_OVERFLOW;
    /// Result code: invalid (`6`).
    pub const INVALID: u8 = GB_OP_RES_INVALID;
    /// Result code: retry (`7`).
    pub const RETRY: u8 = GB_OP_RES_RETRY;
    /// Result code: nonexistent (`8`).
    pub const NONEXISTENT: u8 = GB_OP_RES_NONEXISTENT;
    /// Result code: unknown error (`255`).
    pub const UNKNOWN_ERROR: u8 = GB_OP_RES_UNKNOWN_ERROR;

    /// Constructs a validated request header (`result = 0`, `pad = [0, 0]`).
    ///
    /// Returns `Errno::Einval` if `size < 8` or `msg_type` has `TYPE_RESPONSE`
    /// set.
    pub fn new_request(id: u16, msg_type: u8, size: u16) -> Result<Self, Errno> {
        if (msg_type & Self::TYPE_RESPONSE) != 0 {
            return Err(Errno::Einval);
        }
        let hdr = Self {
            size,
            id,
            msg_type,
            result: Self::SUCCESS,
            pad: [0, 0],
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Constructs a validated response header with `TYPE_RESPONSE` set and
    /// `pad = [0, 0]`.
    pub fn new_response(id: u16, msg_type: u8, result: u8, size: u16) -> Result<Self, Errno> {
        let hdr = Self {
            size,
            id,
            msg_type: msg_type | Self::TYPE_RESPONSE,
            result,
            pad: [0, 0],
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Validates `size >= 8` and `pad == [0, 0]`.
    pub fn validate(&self) -> Result<(), Errno> {
        if usize::from(self.size) < GB_OP_MSG_HDR_SIZE || self.pad != [0, 0] {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns `true` if the `TYPE_RESPONSE` bit is set.
    #[must_use]
    pub const fn is_response(&self) -> bool {
        (self.msg_type & Self::TYPE_RESPONSE) != 0
    }

    /// Returns `msg_type` with the `TYPE_RESPONSE` flag cleared.
    #[must_use]
    pub const fn base_type(&self) -> u8 {
        self.msg_type & !Self::TYPE_RESPONSE
    }

    /// Decodes `result` into a standard [`GbOpResult`], if recognized.
    #[must_use]
    pub const fn decode_result(&self) -> Option<GbOpResult> {
        GbOpResult::from_u8(self.result)
    }

    /// Encodes this header into a fixed 8-byte little-endian array.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; GB_OP_MSG_HDR_SIZE] {
        let s = self.size.to_le_bytes();
        let i = self.id.to_le_bytes();
        [
            s[0],
            s[1],
            i[0],
            i[1],
            self.msg_type,
            self.result,
            self.pad[0],
            self.pad[1],
        ]
    }

    /// Validates and encodes this header into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let dst = out.get_mut(..GB_OP_MSG_HDR_SIZE).ok_or(Errno::Einval)?;
        dst.copy_from_slice(&self.to_le_bytes());
        Ok(GB_OP_MSG_HDR_SIZE)
    }

    /// Decodes an 8-byte little-endian header from `src`, validating
    /// `src.len() >= 8`, `size >= 8`, and `pad == [0, 0]`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < GB_OP_MSG_HDR_SIZE {
            return Err(Errno::Einval);
        }
        let size = read_u16_le(src, 0)?;
        let id = read_u16_le(src, 2)?;
        let msg_type = *src.get(4).ok_or(Errno::Einval)?;
        let result = *src.get(5).ok_or(Errno::Einval)?;
        let pad0 = *src.get(6).ok_or(Errno::Einval)?;
        let pad1 = *src.get(7).ok_or(Errno::Einval)?;
        let hdr = Self {
            size,
            id,
            msg_type,
            result,
            pad: [pad0, pad1],
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Decodes a header and additionally verifies `src.len() >= size`.
    pub fn decode_full(src: &[u8]) -> Result<Self, Errno> {
        let hdr = Self::decode(src)?;
        if src.len() < usize::from(hdr.size) {
            return Err(Errno::Einval);
        }
        Ok(hdr)
    }

    /// Deterministic 64-bit FNV-1a hash of the encoded header.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        fnv1a_update(FNV_OFFSET_BASIS, &self.to_le_bytes())
    }
}
