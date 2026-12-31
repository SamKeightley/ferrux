#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation BGP-4 (RFC 4271) message framing and
//! header codec.

use ferrux_types::Errno;

/// Length of the BGP-4 synchronization marker in bytes.
pub const BGP_MARKER_LEN: usize = 16;

/// Length of the fixed BGP-4 message header in bytes (16-byte marker + 2-byte length + 1-byte type).
pub const BGP_HEADER_LEN: usize = 16 + 2 + 1;

/// Maximum permitted BGP-4 message length in bytes (RFC 4271 Section 4.1).
pub const BGP_MAX_MESSAGE_LEN: usize = 4096;

/// Fixed 16-byte BGP-4 synchronization marker (all `0xFF`).
pub const BGP_MARKER: [u8; 16] = [0xFF; 16];

/// Fixed length of the BGP-4 OPEN message payload before optional parameters.
const BGP_OPEN_FIXED_LEN: usize = 10;

/// Length of the fixed BGP-4 NOTIFICATION header (error code + subcode).
const BGP_NOTIFICATION_LEN: usize = 2;

/// BGP-4 message type (RFC 4271 Section 4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    /// OPEN message (`1`).
    Open = 1,
    /// UPDATE message (`2`).
    Update = 2,
    /// NOTIFICATION message (`3`).
    Notification = 3,
    /// KEEPALIVE message (`4`).
    Keepalive = 4,
}

impl MsgType {
    /// Converts a raw byte into a `MsgType`.
    ///
    /// Returns `Err(Errno::Einval)` for unknown message types.
    pub const fn from_u8(v: u8) -> Result<Self, Errno> {
        match v {
            1 => Ok(Self::Open),
            2 => Ok(Self::Update),
            3 => Ok(Self::Notification),
            4 => Ok(Self::Keepalive),
            _ => Err(Errno::Einval),
        }
    }
}

/// Fixed 19-byte BGP-4 message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BgpHeader {
    /// Total message length in bytes (`19..=4096`), including the header.
    pub length: u16,
    /// BGP-4 message type.
    pub msg_type: MsgType,
}

impl BgpHeader {
    /// Parses a 19-byte BGP-4 header from `buf`.
    ///
    /// Validates the 16-byte all-`0xFF` marker, `19 <= length <= 4096`, and a
    /// valid `msg_type`.
    pub fn parse(buf: &[u8]) -> Result<Self, Errno> {
        let hdr = buf.get(..BGP_HEADER_LEN).ok_or(Errno::Einval)?;
        let marker = hdr.get(..BGP_MARKER_LEN).ok_or(Errno::Einval)?;
        if marker != BGP_MARKER {
            return Err(Errno::Einval);
        }

        let length = u16::from_be_bytes([
            *hdr.get(16).ok_or(Errno::Einval)?,
            *hdr.get(17).ok_or(Errno::Einval)?,
        ]);
        let len_usize = usize::from(length);
        if !(BGP_HEADER_LEN..=BGP_MAX_MESSAGE_LEN).contains(&len_usize) {
            return Err(Errno::Einval);
        }

        let msg_type = MsgType::from_u8(*hdr.get(18).ok_or(Errno::Einval)?)?;
        Ok(Self { length, msg_type })
    }

    /// Encodes this 19-byte BGP-4 header into `out`.
    ///
    /// Returns `Err(Errno::Einval)` if `length` is outside `19..=4096`, or
    /// `Err(Errno::Enomem)` if `out` is shorter than 19 bytes.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let len_usize = usize::from(self.length);
        if !(BGP_HEADER_LEN..=BGP_MAX_MESSAGE_LEN).contains(&len_usize) {
            return Err(Errno::Einval);
        }

        let dst = out.get_mut(..BGP_HEADER_LEN).ok_or(Errno::Enomem)?;
        if let Some(m_dst) = dst.get_mut(..BGP_MARKER_LEN) {
            m_dst.copy_from_slice(&BGP_MARKER);
        }
        if let Some(l_dst) = dst.get_mut(16..18) {
            l_dst.copy_from_slice(&self.length.to_be_bytes());
        }
        if let Some(t_dst) = dst.get_mut(18) {
            *t_dst = self.msg_type as u8;
        }

        Ok(BGP_HEADER_LEN)
    }
}

/// Fixed 10-byte BGP-4 OPEN message payload fields (RFC 4271 Section 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BgpOpen {
    /// BGP protocol version (must be `4`).
    pub version: u8,
    /// Autonomous System number of the sender (big-endian).
    pub my_as: u16,
    /// Proposed Hold Time in seconds (big-endian).
    pub hold_time: u16,
    /// BGP Identifier (IPv4-format router ID).
    pub bgp_id: [u8; 4],
    /// Length of optional parameters following the fixed 10-byte payload.
    pub opt_params_len: u8,
}

impl BgpOpen {
    /// Parses the fixed 10-byte BGP-4 OPEN payload from `payload`.
    ///
    /// Validates `version == 4`, `payload.len() >= 10`, and
    /// `10 + opt_params_len <= payload.len()`.
    pub fn parse_open(payload: &[u8]) -> Result<Self, Errno> {
        let fixed = payload.get(..BGP_OPEN_FIXED_LEN).ok_or(Errno::Einval)?;
        let version = *fixed.first().ok_or(Errno::Einval)?;
        if version != 4 {
            return Err(Errno::Einval);
        }

        let my_as = u16::from_be_bytes([
            *fixed.get(1).ok_or(Errno::Einval)?,
            *fixed.get(2).ok_or(Errno::Einval)?,
        ]);
        let hold_time = u16::from_be_bytes([
            *fixed.get(3).ok_or(Errno::Einval)?,
            *fixed.get(4).ok_or(Errno::Einval)?,
        ]);
        let bgp_id = [
            *fixed.get(5).ok_or(Errno::Einval)?,
            *fixed.get(6).ok_or(Errno::Einval)?,
            *fixed.get(7).ok_or(Errno::Einval)?,
            *fixed.get(8).ok_or(Errno::Einval)?,
        ];
        let opt_params_len = *fixed.get(9).ok_or(Errno::Einval)?;

        let expected = BGP_OPEN_FIXED_LEN
            .checked_add(usize::from(opt_params_len))
            .ok_or(Errno::Einval)?;
        if expected > payload.len() {
            return Err(Errno::Einval);
        }

        Ok(Self {
            version,
            my_as,
            hold_time,
            bgp_id,
            opt_params_len,
        })
    }

    /// Encodes the fixed 10-byte BGP-4 OPEN payload fields into `out`.
    ///
    /// Validates `version == 4`, returning `Err(Errno::Einval)` otherwise or
    /// `Err(Errno::Enomem)` if `out` is shorter than 10 bytes.
    pub fn encode_open(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if self.version != 4 {
            return Err(Errno::Einval);
        }

        let dst = out.get_mut(..BGP_OPEN_FIXED_LEN).ok_or(Errno::Enomem)?;
        let as_be = self.my_as.to_be_bytes();
        let hold_be = self.hold_time.to_be_bytes();

        let (Some(&a0), Some(&a1)) = (as_be.first(), as_be.get(1)) else {
            return Err(Errno::Einval);
        };
        let (Some(&h0), Some(&h1)) = (hold_be.first(), hold_be.get(1)) else {
            return Err(Errno::Einval);
        };
        let [id0, id1, id2, id3] = self.bgp_id;

        dst.copy_from_slice(&[
            self.version,
            a0,
            a1,
            h0,
            h1,
            id0,
            id1,
            id2,
            id3,
            self.opt_params_len,
        ]);

        Ok(BGP_OPEN_FIXED_LEN)
    }
}

/// Fixed 2-byte BGP-4 NOTIFICATION header (RFC 4271 Section 4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BgpNotification {
    /// Notification error code.
    pub error_code: u8,
    /// Notification error subcode.
    pub error_subcode: u8,
}

impl BgpNotification {
    /// Parses the 2-byte error code and subcode from a NOTIFICATION payload.
    pub fn parse_notification(payload: &[u8]) -> Result<Self, Errno> {
        let fixed = payload.get(..BGP_NOTIFICATION_LEN).ok_or(Errno::Einval)?;
        let error_code = *fixed.first().ok_or(Errno::Einval)?;
        let error_subcode = *fixed.get(1).ok_or(Errno::Einval)?;
        Ok(Self {
            error_code,
            error_subcode,
        })
    }

    /// Encodes the 2-byte NOTIFICATION error code and subcode into `out`.
    pub fn encode_notification(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let dst = out.get_mut(..BGP_NOTIFICATION_LEN).ok_or(Errno::Enomem)?;
        dst.copy_from_slice(&[self.error_code, self.error_subcode]);
        Ok(BGP_NOTIFICATION_LEN)
    }
}

/// Writes a valid 19-byte BGP-4 KEEPALIVE message into `out`.
pub fn encode_keepalive(out: &mut [u8]) -> Result<usize, Errno> {
    let hdr = BgpHeader {
        length: 19,
        msg_type: MsgType::Keepalive,
    };
    hdr.encode(out)
}
