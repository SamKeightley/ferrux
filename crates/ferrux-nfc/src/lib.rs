// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation Linux NFC NCI (NFC Controller Interface)
//! packet header codec (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - 3-byte NCI header codec ([`NciHeader`]) supporting [`NciMsgType`]
//!   (`Data`, `Command`, `Response`, `Notification`), `pbf`, `gid` (`0..=15`),
//!   `oid` (`0..=63`), and `conn_id` (`0..=15`) for data packets.
//! - Strict header/RFU/payload-length validation (`Errno::Einval`) and
//!   encode/decode roundtrips.
//! - Standard NCI status codes and [`NciStatus`] decoding helpers.
//! - Deterministic [`NciHeader::hash_state`] helper for deterministic
//!   simulation testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Fixed wire size of an NCI packet header in bytes.
pub const NCI_HDR_LEN: usize = 3;

const MT_SHIFT: u8 = 5;
const MT_MASK: u8 = 0x07;
const PBF_BIT: u8 = 1 << 4;
const GID_MASK: u8 = 0x0f;
const OID_MASK: u8 = 0x3f;

// Standard NCI status codes.
pub const STATUS_OK: u8 = 0x00;
pub const STATUS_REJECTED: u8 = 0x01;
pub const STATUS_RF_FRAME_CORRUPTED: u8 = 0x02;
pub const STATUS_FAILED: u8 = 0x03;
pub const STATUS_NOT_INITIALIZED: u8 = 0x04;
pub const STATUS_SYNTAX_ERROR: u8 = 0x05;
pub const STATUS_SEMANTIC_ERROR: u8 = 0x06;
pub const STATUS_INVALID_PARAM: u8 = 0x09;

/// NCI packet message type (MT field, bits 7..5 of byte 0).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NciMsgType {
    Data = 0,
    Command = 1,
    Response = 2,
    Notification = 3,
}

impl NciMsgType {
    /// Decodes a raw MT value (`0..=3`).
    pub const fn from_raw(raw: u8) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Data),
            1 => Ok(Self::Command),
            2 => Ok(Self::Response),
            3 => Ok(Self::Notification),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw MT field value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        self as u8
    }
}

/// Standard NCI status codes.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NciStatus {
    Ok = STATUS_OK,
    Rejected = STATUS_REJECTED,
    RfFrameCorrupted = STATUS_RF_FRAME_CORRUPTED,
    Failed = STATUS_FAILED,
    NotInitialized = STATUS_NOT_INITIALIZED,
    SyntaxError = STATUS_SYNTAX_ERROR,
    SemanticError = STATUS_SEMANTIC_ERROR,
    InvalidParam = STATUS_INVALID_PARAM,
}

impl NciStatus {
    /// Decodes a raw NCI status byte.
    pub const fn from_code(code: u8) -> Result<Self, Errno> {
        match code {
            STATUS_OK => Ok(Self::Ok),
            STATUS_REJECTED => Ok(Self::Rejected),
            STATUS_RF_FRAME_CORRUPTED => Ok(Self::RfFrameCorrupted),
            STATUS_FAILED => Ok(Self::Failed),
            STATUS_NOT_INITIALIZED => Ok(Self::NotInitialized),
            STATUS_SYNTAX_ERROR => Ok(Self::SyntaxError),
            STATUS_SEMANTIC_ERROR => Ok(Self::SemanticError),
            STATUS_INVALID_PARAM => Ok(Self::InvalidParam),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw status byte.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Maps an NCI status code to a corresponding kernel [`Errno`] (`None` on OK).
    #[must_use]
    pub const fn to_errno(self) -> Option<Errno> {
        match self {
            Self::Ok => None,
            Self::Rejected => Some(Errno::Eacces),
            Self::RfFrameCorrupted => Some(Errno::Eio),
            Self::Failed => Some(Errno::Eio),
            Self::NotInitialized => Some(Errno::Enodev),
            Self::SyntaxError | Self::SemanticError | Self::InvalidParam => Some(Errno::Einval),
        }
    }
}

/// 3-byte NCI control or data packet header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NciHeader {
    pub msg_type: NciMsgType,
    pub pbf: bool,
    /// `gid` (`0..=15`) for control packets, or `conn_id` (`0..=15`) for data packets.
    pub gid_or_conn_id: u8,
    /// `oid` (`0..=63`) for control packets; must be `0` for data packets.
    pub oid: u8,
    pub payload_len: u8,
}

impl NciHeader {
    /// Constructs a validated NCI control packet header (`Command`, `Response`, or `Notification`).
    pub const fn new_control(
        msg_type: NciMsgType,
        pbf: bool,
        gid: u8,
        oid: u8,
        payload_len: u8,
    ) -> Result<Self, Errno> {
        if matches!(msg_type, NciMsgType::Data) {
            return Err(Errno::Einval);
        }
        let hdr = Self {
            msg_type,
            pbf,
            gid_or_conn_id: gid,
            oid,
            payload_len,
        };
        match hdr.validate() {
            Ok(()) => Ok(hdr),
            Err(e) => Err(e),
        }
    }

    /// Constructs a validated NCI data packet header.
    pub const fn new_data(pbf: bool, conn_id: u8, payload_len: u8) -> Result<Self, Errno> {
        let hdr = Self {
            msg_type: NciMsgType::Data,
            pbf,
            gid_or_conn_id: conn_id,
            oid: 0,
            payload_len,
        };
        match hdr.validate() {
            Ok(()) => Ok(hdr),
            Err(e) => Err(e),
        }
    }

    /// Returns `true` if this is a data packet header.
    #[must_use]
    pub const fn is_data(&self) -> bool {
        matches!(self.msg_type, NciMsgType::Data)
    }

    /// Returns `gid` if this is a control packet header.
    #[must_use]
    pub const fn gid(&self) -> Option<u8> {
        if self.is_data() {
            None
        } else {
            Some(self.gid_or_conn_id)
        }
    }

    /// Returns `conn_id` if this is a data packet header.
    #[must_use]
    pub const fn conn_id(&self) -> Option<u8> {
        if self.is_data() {
            Some(self.gid_or_conn_id)
        } else {
            None
        }
    }

    /// Validates field ranges and RFU constraints.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.gid_or_conn_id > GID_MASK {
            return Err(Errno::Einval);
        }
        if self.is_data() {
            if self.oid != 0 {
                return Err(Errno::Einval);
            }
        } else if self.oid > OID_MASK {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the 3-byte NCI header into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let target = out.get_mut(..NCI_HDR_LEN).ok_or(Errno::Einval)?;
        let pbf_bit = if self.pbf { PBF_BIT } else { 0 };
        let b0 = (self.msg_type.as_raw() << MT_SHIFT) | pbf_bit | (self.gid_or_conn_id & GID_MASK);
        let b1 = if self.is_data() {
            0
        } else {
            self.oid & OID_MASK
        };
        if let Some(slot) = target.get_mut(0) {
            *slot = b0;
        }
        if let Some(slot) = target.get_mut(1) {
            *slot = b1;
        }
        if let Some(slot) = target.get_mut(2) {
            *slot = self.payload_len;
        }
        Ok(NCI_HDR_LEN)
    }

    /// Decodes a 3-byte NCI header from `buf`, rejecting invalid MT or reserved bits.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        let slice = buf.get(..NCI_HDR_LEN).ok_or(Errno::Einval)?;
        let b0 = slice.first().copied().ok_or(Errno::Einval)?;
        let b1 = slice.get(1).copied().ok_or(Errno::Einval)?;
        let payload_len = slice.get(2).copied().ok_or(Errno::Einval)?;

        let msg_type = NciMsgType::from_raw((b0 >> MT_SHIFT) & MT_MASK)?;
        let pbf = (b0 & PBF_BIT) != 0;
        let gid_or_conn_id = b0 & GID_MASK;

        let oid = if matches!(msg_type, NciMsgType::Data) {
            if b1 != 0 {
                return Err(Errno::Einval);
            }
            0
        } else {
            if (b1 & !OID_MASK) != 0 {
                return Err(Errno::Einval);
            }
            b1 & OID_MASK
        };

        let hdr = Self {
            msg_type,
            pbf,
            gid_or_conn_id,
            oid,
            payload_len,
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Decodes an NCI header and validates that `buf` holds the exact declared payload length.
    pub fn decode_packet(buf: &[u8]) -> Result<(Self, &[u8]), Errno> {
        let hdr = Self::decode(buf)?;
        let expected_total = NCI_HDR_LEN
            .checked_add(usize::from(hdr.payload_len))
            .ok_or(Errno::Einval)?;
        if buf.len() != expected_total {
            return Err(Errno::Einval);
        }
        let payload = buf.get(NCI_HDR_LEN..expected_total).ok_or(Errno::Einval)?;
        Ok((hdr, payload))
    }

    /// Computes a deterministic 64-bit FNV-1a state digest for this header.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(u32::from(self.msg_type.as_raw()));
        hasher.write_u32(u32::from(self.pbf));
        hasher.write_u32(u32::from(self.gid_or_conn_id));
        hasher.write_u32(u32::from(self.oid));
        hasher.write_u32(u32::from(self.payload_len));
        hasher.finish()
    }
}
