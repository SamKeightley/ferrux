//! Deterministic, zero-allocation VirtIO-BT (Bluetooth HCI H4) packet framing codec.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`HciPacketType`] and H4 packet indicator constants (`CMD`, `ACL`, `SCO`,
//!   `EVENT`, `ISO`).
//! - Little-endian header codecs: [`HciCmdHdr`] (3 bytes), [`HciAclHdr`] (4 bytes),
//!   and [`HciEventHdr`] (2 bytes).
//! - Bounded opcode `OGF`/`OCF` extraction and construction helpers.
//! - Strict H4 packet encode/decode helpers enforcing exact payload-length matching
//!   and invalid packet-type rejection (`Errno::Einval`).
//! - Deterministic [`HciPacketView::hash_state`] helper.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// H4 packet indicator: HCI Command packet.
pub const HCI_PKT_CMD: u8 = 0x01;
/// H4 packet indicator: HCI ACL Data packet.
pub const HCI_PKT_ACL: u8 = 0x02;
/// H4 packet indicator: HCI Synchronous (SCO/eSCO) Data packet.
pub const HCI_PKT_SCO: u8 = 0x03;
/// H4 packet indicator: HCI Event packet.
pub const HCI_PKT_EVENT: u8 = 0x04;
/// H4 packet indicator: HCI Isochronous (ISO) Data packet.
pub const HCI_PKT_ISO: u8 = 0x05;

/// Byte length of an HCI Command header (`opcode: u16`, `param_len: u8`).
pub const HCI_CMD_HDR_LEN: usize = 3;
/// Byte length of an HCI ACL header (`handle_flags: u16`, `data_len: u16`).
pub const HCI_ACL_HDR_LEN: usize = 4;
/// Byte length of an HCI Event header (`event_code: u8`, `param_len: u8`).
pub const HCI_EVENT_HDR_LEN: usize = 2;

/// Maximum valid 6-bit Opcode Group Field (OGF).
pub const HCI_OGF_MAX: u8 = 0x3f;
/// Maximum valid 10-bit Opcode Command Field (OCF).
pub const HCI_OCF_MAX: u16 = 0x03ff;

fn read_u16_le(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *slice.first().ok_or(Errno::Einval)?;
    let b1 = *slice.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn write_u16_le(dst: &mut [u8], offset: usize, val: u16) -> Result<(), Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// HCI H4 packet indicator type.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum HciPacketType {
    Cmd = HCI_PKT_CMD,
    Acl = HCI_PKT_ACL,
    Sco = HCI_PKT_SCO,
    Event = HCI_PKT_EVENT,
    Iso = HCI_PKT_ISO,
}

impl HciPacketType {
    /// Parses an H4 packet indicator byte, rejecting unknown values with `Errno::Einval`.
    pub const fn from_u8(val: u8) -> Result<Self, Errno> {
        match val {
            HCI_PKT_CMD => Ok(Self::Cmd),
            HCI_PKT_ACL => Ok(Self::Acl),
            HCI_PKT_SCO => Ok(Self::Sco),
            HCI_PKT_EVENT => Ok(Self::Event),
            HCI_PKT_ISO => Ok(Self::Iso),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw H4 packet indicator byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// 3-byte little-endian HCI Command header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct HciCmdHdr {
    pub opcode: u16,
    pub param_len: u8,
}

impl HciCmdHdr {
    /// Constructs a command header from raw `opcode` and `param_len`.
    #[must_use]
    pub const fn new(opcode: u16, param_len: u8) -> Self {
        Self { opcode, param_len }
    }

    /// Constructs a command header from bounded 6-bit `ogf` and 10-bit `ocf`.
    pub const fn from_ogf_ocf(ogf: u8, ocf: u16, param_len: u8) -> Result<Self, Errno> {
        if ogf > HCI_OGF_MAX || ocf > HCI_OCF_MAX {
            return Err(Errno::Einval);
        }
        let opcode = ((ogf as u16) << 10) | ocf;
        Ok(Self { opcode, param_len })
    }

    /// Extracts the 6-bit Opcode Group Field (OGF, bits `15..=10`).
    #[must_use]
    pub const fn ogf(&self) -> u8 {
        ((self.opcode >> 10) & 0x3f) as u8
    }

    /// Extracts the 10-bit Opcode Command Field (OCF, bits `9..=0`).
    #[must_use]
    pub const fn ocf(&self) -> u16 {
        self.opcode & HCI_OCF_MAX
    }

    /// Encodes the 3-byte command header into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < HCI_CMD_HDR_LEN {
            return Err(Errno::Enospc);
        }
        write_u16_le(dst, 0, self.opcode)?;
        let len_slot = dst.get_mut(2).ok_or(Errno::Enospc)?;
        *len_slot = self.param_len;
        Ok(HCI_CMD_HDR_LEN)
    }

    /// Decodes a 3-byte command header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < HCI_CMD_HDR_LEN {
            return Err(Errno::Einval);
        }
        let opcode = read_u16_le(src, 0)?;
        let param_len = *src.get(2).ok_or(Errno::Einval)?;
        Ok(Self { opcode, param_len })
    }
}

/// 4-byte little-endian HCI ACL Data header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct HciAclHdr {
    pub handle_flags: u16,
    pub data_len: u16,
}

impl HciAclHdr {
    /// Constructs an ACL header from raw `handle_flags` and `data_len`.
    #[must_use]
    pub const fn new(handle_flags: u16, data_len: u16) -> Self {
        Self {
            handle_flags,
            data_len,
        }
    }

    /// Extracts the 12-bit connection handle (bits `11..=0`).
    #[must_use]
    pub const fn handle(&self) -> u16 {
        self.handle_flags & 0x0fff
    }

    /// Extracts the 2-bit Packet Boundary (PB) flag (bits `13..=12`).
    #[must_use]
    pub const fn pb_flag(&self) -> u8 {
        ((self.handle_flags >> 12) & 0x03) as u8
    }

    /// Extracts the 2-bit Broadcast (BC) flag (bits `15..=14`).
    #[must_use]
    pub const fn bc_flag(&self) -> u8 {
        ((self.handle_flags >> 14) & 0x03) as u8
    }

    /// Encodes the 4-byte ACL header into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < HCI_ACL_HDR_LEN {
            return Err(Errno::Enospc);
        }
        write_u16_le(dst, 0, self.handle_flags)?;
        write_u16_le(dst, 2, self.data_len)?;
        Ok(HCI_ACL_HDR_LEN)
    }

    /// Decodes a 4-byte ACL header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < HCI_ACL_HDR_LEN {
            return Err(Errno::Einval);
        }
        let handle_flags = read_u16_le(src, 0)?;
        let data_len = read_u16_le(src, 2)?;
        Ok(Self {
            handle_flags,
            data_len,
        })
    }
}

/// 2-byte little-endian HCI Event header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct HciEventHdr {
    pub event_code: u8,
    pub param_len: u8,
}

impl HciEventHdr {
    /// Constructs an event header from `event_code` and `param_len`.
    #[must_use]
    pub const fn new(event_code: u8, param_len: u8) -> Self {
        Self {
            event_code,
            param_len,
        }
    }

    /// Encodes the 2-byte event header into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < HCI_EVENT_HDR_LEN {
            return Err(Errno::Enospc);
        }
        let code_slot = dst.get_mut(0).ok_or(Errno::Enospc)?;
        *code_slot = self.event_code;
        let len_slot = dst.get_mut(1).ok_or(Errno::Enospc)?;
        *len_slot = self.param_len;
        Ok(HCI_EVENT_HDR_LEN)
    }

    /// Decodes a 2-byte event header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < HCI_EVENT_HDR_LEN {
            return Err(Errno::Einval);
        }
        let event_code = *src.first().ok_or(Errno::Einval)?;
        let param_len = *src.get(1).ok_or(Errno::Einval)?;
        Ok(Self {
            event_code,
            param_len,
        })
    }
}

/// Zero-copy view of a validated H4 packet.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum HciPacketView<'a> {
    Cmd { hdr: HciCmdHdr, payload: &'a [u8] },
    Acl { hdr: HciAclHdr, payload: &'a [u8] },
    Sco { raw: &'a [u8] },
    Event { hdr: HciEventHdr, payload: &'a [u8] },
    Iso { raw: &'a [u8] },
}

impl HciPacketView<'_> {
    /// Returns the H4 packet type indicator for this packet.
    #[must_use]
    pub const fn packet_type(&self) -> HciPacketType {
        match self {
            Self::Cmd { .. } => HciPacketType::Cmd,
            Self::Acl { .. } => HciPacketType::Acl,
            Self::Sco { .. } => HciPacketType::Sco,
            Self::Event { .. } => HciPacketType::Event,
            Self::Iso { .. } => HciPacketType::Iso,
        }
    }

    /// Computes a deterministic FNV-1a digest of the packet indicator, header, and payload.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[self.packet_type().as_u8()]);
        match self {
            Self::Cmd { hdr, payload } => {
                hasher.write_bytes(&hdr.opcode.to_le_bytes());
                hasher.write_bytes(&[hdr.param_len]);
                hasher.write_bytes(payload);
            }
            Self::Acl { hdr, payload } => {
                hasher.write_bytes(&hdr.handle_flags.to_le_bytes());
                hasher.write_bytes(&hdr.data_len.to_le_bytes());
                hasher.write_bytes(payload);
            }
            Self::Sco { raw } | Self::Iso { raw } => {
                hasher.write_u64(raw.len() as u64);
                hasher.write_bytes(raw);
            }
            Self::Event { hdr, payload } => {
                hasher.write_bytes(&[hdr.event_code, hdr.param_len]);
                hasher.write_bytes(payload);
            }
        }
        hasher.finish()
    }
}

/// Decodes a complete H4 packet from `src`, rejecting unknown indicators,
/// truncated headers, and payload-length mismatches with `Errno::Einval`.
pub fn decode_h4_packet(src: &[u8]) -> Result<HciPacketView<'_>, Errno> {
    let (&indicator, rest) = src.split_first().ok_or(Errno::Einval)?;
    match HciPacketType::from_u8(indicator)? {
        HciPacketType::Cmd => {
            let hdr = HciCmdHdr::decode(rest)?;
            let payload = rest.get(HCI_CMD_HDR_LEN..).ok_or(Errno::Einval)?;
            if payload.len() != usize::from(hdr.param_len) {
                return Err(Errno::Einval);
            }
            Ok(HciPacketView::Cmd { hdr, payload })
        }
        HciPacketType::Acl => {
            let hdr = HciAclHdr::decode(rest)?;
            let payload = rest.get(HCI_ACL_HDR_LEN..).ok_or(Errno::Einval)?;
            if payload.len() != usize::from(hdr.data_len) {
                return Err(Errno::Einval);
            }
            Ok(HciPacketView::Acl { hdr, payload })
        }
        HciPacketType::Sco => Ok(HciPacketView::Sco { raw: rest }),
        HciPacketType::Event => {
            let hdr = HciEventHdr::decode(rest)?;
            let payload = rest.get(HCI_EVENT_HDR_LEN..).ok_or(Errno::Einval)?;
            if payload.len() != usize::from(hdr.param_len) {
                return Err(Errno::Einval);
            }
            Ok(HciPacketView::Event { hdr, payload })
        }
        HciPacketType::Iso => Ok(HciPacketView::Iso { raw: rest }),
    }
}

/// Encodes an H4 Command packet into `dst`, enforcing `payload.len() == hdr.param_len`.
pub fn encode_cmd_packet(
    hdr: HciCmdHdr,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, Errno> {
    if payload.len() != usize::from(hdr.param_len) {
        return Err(Errno::Einval);
    }
    let total = 1usize
        .checked_add(HCI_CMD_HDR_LEN)
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or(Errno::Eoverflow)?;
    if dst.len() < total {
        return Err(Errno::Enospc);
    }
    let indicator_slot = dst.first_mut().ok_or(Errno::Enospc)?;
    *indicator_slot = HCI_PKT_CMD;
    let hdr_slice = dst
        .get_mut(1..1usize.checked_add(HCI_CMD_HDR_LEN).ok_or(Errno::Eoverflow)?)
        .ok_or(Errno::Enospc)?;
    let _ = hdr.encode(hdr_slice)?;
    let payload_start = 1usize
        .checked_add(HCI_CMD_HDR_LEN)
        .ok_or(Errno::Eoverflow)?;
    let payload_slice = dst.get_mut(payload_start..total).ok_or(Errno::Enospc)?;
    payload_slice.copy_from_slice(payload);
    Ok(total)
}

/// Encodes an H4 ACL packet into `dst`, enforcing `payload.len() == hdr.data_len`.
pub fn encode_acl_packet(
    hdr: HciAclHdr,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, Errno> {
    if payload.len() != usize::from(hdr.data_len) {
        return Err(Errno::Einval);
    }
    let total = 1usize
        .checked_add(HCI_ACL_HDR_LEN)
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or(Errno::Eoverflow)?;
    if dst.len() < total {
        return Err(Errno::Enospc);
    }
    let indicator_slot = dst.first_mut().ok_or(Errno::Enospc)?;
    *indicator_slot = HCI_PKT_ACL;
    let hdr_end = 1usize
        .checked_add(HCI_ACL_HDR_LEN)
        .ok_or(Errno::Eoverflow)?;
    let hdr_slice = dst.get_mut(1..hdr_end).ok_or(Errno::Enospc)?;
    let _ = hdr.encode(hdr_slice)?;
    let payload_slice = dst.get_mut(hdr_end..total).ok_or(Errno::Enospc)?;
    payload_slice.copy_from_slice(payload);
    Ok(total)
}

/// Encodes an H4 Event packet into `dst`, enforcing `payload.len() == hdr.param_len`.
pub fn encode_event_packet(
    hdr: HciEventHdr,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, Errno> {
    if payload.len() != usize::from(hdr.param_len) {
        return Err(Errno::Einval);
    }
    let total = 1usize
        .checked_add(HCI_EVENT_HDR_LEN)
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or(Errno::Eoverflow)?;
    if dst.len() < total {
        return Err(Errno::Enospc);
    }
    let indicator_slot = dst.first_mut().ok_or(Errno::Enospc)?;
    *indicator_slot = HCI_PKT_EVENT;
    let hdr_end = 1usize
        .checked_add(HCI_EVENT_HDR_LEN)
        .ok_or(Errno::Eoverflow)?;
    let hdr_slice = dst.get_mut(1..hdr_end).ok_or(Errno::Enospc)?;
    let _ = hdr.encode(hdr_slice)?;
    let payload_slice = dst.get_mut(hdr_end..total).ok_or(Errno::Enospc)?;
    payload_slice.copy_from_slice(payload);
    Ok(total)
}
