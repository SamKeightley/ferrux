//! Deterministic, zero-allocation PPTP (RFC 2637) control message header codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed length of a PPTP control message header in bytes (RFC 2637 §2).
pub const PPTP_HEADER_LEN: usize = 12;
/// Default PPTP TCP control connection port.
pub const PPTP_TCP_PORT: u16 = 1723;
/// PPTP header magic cookie (`0x1A2B3C4D`).
pub const PPTP_MAGIC_COOKIE: u32 = 0x1A2B_3C4D;
/// PPTP message type: Control Message.
pub const PPTP_MSG_CONTROL: u16 = 1;
/// PPTP message type: Management Message.
pub const PPTP_MSG_MANAGEMENT: u16 = 2;

/// PPTP control message types (RFC 2637 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ControlMsgType {
    /// Start-Control-Connection-Request.
    StartCtrlConnReq = 1,
    /// Start-Control-Connection-Reply.
    StartCtrlConnReply = 2,
    /// Stop-Control-Connection-Request.
    StopCtrlConnReq = 3,
    /// Stop-Control-Connection-Reply.
    StopCtrlConnReply = 4,
    /// Echo-Request.
    EchoReq = 5,
    /// Echo-Reply.
    EchoReply = 6,
    /// Outgoing-Call-Request.
    OutCallReq = 7,
    /// Outgoing-Call-Reply.
    OutCallReply = 8,
    /// Incoming-Call-Request.
    InCallReq = 9,
    /// Incoming-Call-Reply.
    InCallReply = 10,
    /// Incoming-Call-Connected.
    InCallConnected = 11,
    /// Call-Clear-Request.
    CallClearReq = 12,
    /// Call-Disconnect-Notify.
    CallDisconnectNotify = 13,
    /// WAN-Error-Notify.
    WanErrorNotify = 14,
    /// Set-Link-Info.
    SetLinkInfo = 15,
}

impl ControlMsgType {
    /// Convert a raw 16-bit wire value to a [`ControlMsgType`].
    pub fn from_u16(v: u16) -> Result<Self, Errno> {
        match v {
            1 => Ok(Self::StartCtrlConnReq),
            2 => Ok(Self::StartCtrlConnReply),
            3 => Ok(Self::StopCtrlConnReq),
            4 => Ok(Self::StopCtrlConnReply),
            5 => Ok(Self::EchoReq),
            6 => Ok(Self::EchoReply),
            7 => Ok(Self::OutCallReq),
            8 => Ok(Self::OutCallReply),
            9 => Ok(Self::InCallReq),
            10 => Ok(Self::InCallReply),
            11 => Ok(Self::InCallConnected),
            12 => Ok(Self::CallClearReq),
            13 => Ok(Self::CallDisconnectNotify),
            14 => Ok(Self::WanErrorNotify),
            15 => Ok(Self::SetLinkInfo),
            _ => Err(Errno::Einval),
        }
    }
}

/// Parsed 12-byte PPTP control message header (RFC 2637 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PptpHeader {
    /// Total length of the PPTP message in bytes, including this 12-byte header.
    pub length: u16,
    /// Message type (`PPTP_MSG_CONTROL` or `PPTP_MSG_MANAGEMENT`).
    pub msg_type: u16,
    /// Magic cookie (must be [`PPTP_MAGIC_COOKIE`]).
    pub magic_cookie: u32,
    /// Control message type identifier.
    pub control_type: ControlMsgType,
}

impl PptpHeader {
    /// Parse a 12-byte big-endian PPTP control message header from `buf`,
    /// returning the header and the borrowed payload slice (`12..length`).
    pub fn parse_packet(buf: &[u8]) -> Result<(Self, &[u8]), Errno> {
        let hdr = buf.get(..PPTP_HEADER_LEN).ok_or(Errno::Einval)?;
        let &[l0, l1, m0, m1, k0, k1, k2, k3, c0, c1, _, _] = hdr else {
            return Err(Errno::Einval);
        };

        let length = u16::from_be_bytes([l0, l1]);
        let msg_type = u16::from_be_bytes([m0, m1]);
        let magic_cookie = u32::from_be_bytes([k0, k1, k2, k3]);
        let control_raw = u16::from_be_bytes([c0, c1]);

        if magic_cookie != PPTP_MAGIC_COOKIE
            || (msg_type != PPTP_MSG_CONTROL && msg_type != PPTP_MSG_MANAGEMENT)
        {
            return Err(Errno::Einval);
        }
        let len_usize = usize::from(length);
        if len_usize < PPTP_HEADER_LEN || len_usize > buf.len() {
            return Err(Errno::Einval);
        }

        let control_type = ControlMsgType::from_u16(control_raw)?;
        let payload = buf.get(PPTP_HEADER_LEN..len_usize).ok_or(Errno::Einval)?;

        Ok((
            Self {
                length,
                msg_type,
                magic_cookie,
                control_type,
            },
            payload,
        ))
    }

    /// Encode this 12-byte PPTP control message header into `out` (with
    /// `reserved0` set to `0`).
    ///
    /// Returns [`Errno::Einval`] if `magic_cookie`, `length`, or `msg_type` is
    /// invalid, and [`Errno::Enomem`] if `out` is shorter than 12 bytes.
    pub fn encode_header(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if self.magic_cookie != PPTP_MAGIC_COOKIE
            || (self.msg_type != PPTP_MSG_CONTROL && self.msg_type != PPTP_MSG_MANAGEMENT)
            || usize::from(self.length) < PPTP_HEADER_LEN
        {
            return Err(Errno::Einval);
        }

        let dst = out.get_mut(..PPTP_HEADER_LEN).ok_or(Errno::Enomem)?;
        let [l0, l1] = self.length.to_be_bytes();
        let [m0, m1] = self.msg_type.to_be_bytes();
        let [k0, k1, k2, k3] = self.magic_cookie.to_be_bytes();
        let [c0, c1] = (self.control_type as u16).to_be_bytes();

        dst.copy_from_slice(&[l0, l1, m0, m1, k0, k1, k2, k3, c0, c1, 0, 0]);
        Ok(PPTP_HEADER_LEN)
    }
}
