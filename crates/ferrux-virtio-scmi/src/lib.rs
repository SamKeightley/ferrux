// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation ARM SCMI (System Control and Management
//! Interface) message header codec (`no_std`, zero `unsafe`, zero heap
//! allocation).
//!
//! Provides:
//! - 4-byte little-endian [`ScmiMsgHeader`] bitfield packer/unpacker
//!   (`msg_id: 8`, `msg_type: 2`, `protocol_id: 8`, `token: 10`,
//!   `reserved: 4`) with strict `reserved == 0`, field-width, and buffer-length
//!   validation (`Errno::Einval`).
//! - Standard SCMI protocol IDs and [`ScmiProtocol`] helpers.
//! - Standard SCMI status codes and [`ScmiStatus`] decoding helpers.
//! - Deterministic [`ScmiMsgHeader::hash_state`] helper for deterministic
//!   simulation testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Fixed wire size of an SCMI message header in bytes.
pub const SCMI_MSG_HEADER_LEN: usize = 4;

// Bitfield shifts and masks for the 32-bit LE SCMI message header.
const MSG_ID_MASK: u32 = 0xff;
const MSG_TYPE_SHIFT: u32 = 8;
const MSG_TYPE_MASK: u32 = 0x03;
const PROTOCOL_ID_SHIFT: u32 = 10;
const PROTOCOL_ID_MASK: u32 = 0xff;
const TOKEN_SHIFT: u32 = 18;
const TOKEN_MASK: u32 = 0x03ff;
const RESERVED_SHIFT: u32 = 28;
const RESERVED_MASK: u32 = 0x0f;

// Standard SCMI protocol identifiers.
pub const PROTOCOL_BASE: u8 = 0x10;
pub const PROTOCOL_POWER_DOMAIN: u8 = 0x11;
pub const PROTOCOL_SYSTEM_POWER: u8 = 0x12;
pub const PROTOCOL_PERF: u8 = 0x13;
pub const PROTOCOL_CLOCK: u8 = 0x14;
pub const PROTOCOL_SENSOR: u8 = 0x15;
pub const PROTOCOL_RESET: u8 = 0x16;

// Standard SCMI status codes.
pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_NOT_SUPPORTED: i32 = -1;
pub const STATUS_INVALID_PARAMETERS: i32 = -2;
pub const STATUS_DENIED: i32 = -3;
pub const STATUS_NOT_FOUND: i32 = -4;
pub const STATUS_OUT_OF_RANGE: i32 = -5;
pub const STATUS_BUSY: i32 = -6;
pub const STATUS_COMMS_ERROR: i32 = -7;

/// Standard ARM SCMI protocol identifier.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ScmiProtocol {
    Base = PROTOCOL_BASE,
    PowerDomain = PROTOCOL_POWER_DOMAIN,
    SystemPower = PROTOCOL_SYSTEM_POWER,
    Perf = PROTOCOL_PERF,
    Clock = PROTOCOL_CLOCK,
    Sensor = PROTOCOL_SENSOR,
    Reset = PROTOCOL_RESET,
}

impl ScmiProtocol {
    /// Decodes a raw protocol ID byte into a standard [`ScmiProtocol`].
    pub const fn from_id(id: u8) -> Result<Self, Errno> {
        match id {
            PROTOCOL_BASE => Ok(Self::Base),
            PROTOCOL_POWER_DOMAIN => Ok(Self::PowerDomain),
            PROTOCOL_SYSTEM_POWER => Ok(Self::SystemPower),
            PROTOCOL_PERF => Ok(Self::Perf),
            PROTOCOL_CLOCK => Ok(Self::Clock),
            PROTOCOL_SENSOR => Ok(Self::Sensor),
            PROTOCOL_RESET => Ok(Self::Reset),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw protocol ID byte.
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Returns `true` if `id` matches one of the standard SCMI protocol IDs.
    #[must_use]
    pub const fn is_standard(id: u8) -> bool {
        Self::from_id(id).is_ok()
    }
}

/// Standard ARM SCMI return status code.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum ScmiStatus {
    Success = STATUS_SUCCESS,
    NotSupported = STATUS_NOT_SUPPORTED,
    InvalidParameters = STATUS_INVALID_PARAMETERS,
    Denied = STATUS_DENIED,
    NotFound = STATUS_NOT_FOUND,
    OutOfRange = STATUS_OUT_OF_RANGE,
    Busy = STATUS_BUSY,
    CommsError = STATUS_COMMS_ERROR,
}

impl ScmiStatus {
    /// Decodes a raw 32-bit signed SCMI status code.
    pub const fn from_code(code: i32) -> Result<Self, Errno> {
        match code {
            STATUS_SUCCESS => Ok(Self::Success),
            STATUS_NOT_SUPPORTED => Ok(Self::NotSupported),
            STATUS_INVALID_PARAMETERS => Ok(Self::InvalidParameters),
            STATUS_DENIED => Ok(Self::Denied),
            STATUS_NOT_FOUND => Ok(Self::NotFound),
            STATUS_OUT_OF_RANGE => Ok(Self::OutOfRange),
            STATUS_BUSY => Ok(Self::Busy),
            STATUS_COMMS_ERROR => Ok(Self::CommsError),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw 32-bit signed SCMI status code.
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// Decodes a 4-byte little-endian status word from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        let slice = buf.get(..4).ok_or(Errno::Einval)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(slice);
        Self::from_code(i32::from_le_bytes(raw))
    }

    /// Encodes the status code in 4-byte little-endian wire format into `out`.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, Errno> {
        let slice = out.get_mut(..4).ok_or(Errno::Einval)?;
        slice.copy_from_slice(&self.code().to_le_bytes());
        Ok(4)
    }

    /// Maps an SCMI status code to a corresponding kernel [`Errno`] (`None` on success).
    #[must_use]
    pub const fn to_errno(self) -> Option<Errno> {
        match self {
            Self::Success => None,
            Self::NotSupported => Some(Errno::Enosys),
            Self::InvalidParameters => Some(Errno::Einval),
            Self::Denied => Some(Errno::Eacces),
            Self::NotFound => Some(Errno::Enoent),
            Self::OutOfRange => Some(Errno::Erange),
            Self::Busy => Some(Errno::Ebusy),
            Self::CommsError => Some(Errno::Eio),
        }
    }
}

/// 4-byte little-endian ARM SCMI message header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ScmiMsgHeader {
    pub msg_id: u8,
    pub msg_type: u8,
    pub protocol_id: u8,
    pub token: u16,
    pub reserved: u8,
}

impl ScmiMsgHeader {
    /// Constructs a new [`ScmiMsgHeader`] with `reserved = 0`, validating
    /// bitfield widths (`msg_type <= 3`, `token <= 0x3ff`).
    pub const fn new(msg_id: u8, msg_type: u8, protocol_id: u8, token: u16) -> Result<Self, Errno> {
        let hdr = Self {
            msg_id,
            msg_type,
            protocol_id,
            token,
            reserved: 0,
        };
        match hdr.validate() {
            Ok(()) => Ok(hdr),
            Err(e) => Err(e),
        }
    }

    /// Validates bitfield width bounds and `reserved == 0`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.msg_type > (MSG_TYPE_MASK as u8) {
            return Err(Errno::Einval);
        }
        if self.token > (TOKEN_MASK as u16) {
            return Err(Errno::Einval);
        }
        if self.reserved != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Packs the header into a 32-bit bitfield word.
    pub const fn pack(&self) -> Result<u32, Errno> {
        match self.validate() {
            Ok(()) => {}
            Err(e) => return Err(e),
        }
        let word = (self.msg_id as u32 & MSG_ID_MASK)
            | ((self.msg_type as u32 & MSG_TYPE_MASK) << MSG_TYPE_SHIFT)
            | ((self.protocol_id as u32 & PROTOCOL_ID_MASK) << PROTOCOL_ID_SHIFT)
            | ((self.token as u32 & TOKEN_MASK) << TOKEN_SHIFT);
        Ok(word)
    }

    /// Unpacks a 32-bit bitfield word into [`ScmiMsgHeader`], rejecting non-zero
    /// reserved bits (`bits 28..32`).
    pub const fn unpack(word: u32) -> Result<Self, Errno> {
        let reserved = ((word >> RESERVED_SHIFT) & RESERVED_MASK) as u8;
        if reserved != 0 {
            return Err(Errno::Einval);
        }
        let msg_id = (word & MSG_ID_MASK) as u8;
        let msg_type = ((word >> MSG_TYPE_SHIFT) & MSG_TYPE_MASK) as u8;
        let protocol_id = ((word >> PROTOCOL_ID_SHIFT) & PROTOCOL_ID_MASK) as u8;
        let token = ((word >> TOKEN_SHIFT) & TOKEN_MASK) as u16;
        Ok(Self {
            msg_id,
            msg_type,
            protocol_id,
            token,
            reserved,
        })
    }

    /// Encodes the header in 4-byte little-endian wire format into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let word = self.pack()?;
        let slice = out.get_mut(..SCMI_MSG_HEADER_LEN).ok_or(Errno::Einval)?;
        slice.copy_from_slice(&word.to_le_bytes());
        Ok(SCMI_MSG_HEADER_LEN)
    }

    /// Decodes a 4-byte little-endian SCMI message header from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        let slice = buf.get(..SCMI_MSG_HEADER_LEN).ok_or(Errno::Einval)?;
        let mut raw = [0u8; SCMI_MSG_HEADER_LEN];
        raw.copy_from_slice(slice);
        Self::unpack(u32::from_le_bytes(raw))
    }

    /// Returns the parsed standard [`ScmiProtocol`] if `protocol_id` is standard.
    pub const fn protocol(&self) -> Result<ScmiProtocol, Errno> {
        ScmiProtocol::from_id(self.protocol_id)
    }

    /// Computes a deterministic 64-bit FNV-1a state digest for this header.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(u32::from(self.msg_id));
        hasher.write_u32(u32::from(self.msg_type));
        hasher.write_u32(u32::from(self.protocol_id));
        hasher.write_u32(u32::from(self.token));
        hasher.write_u32(u32::from(self.reserved));
        hasher.finish()
    }
}
