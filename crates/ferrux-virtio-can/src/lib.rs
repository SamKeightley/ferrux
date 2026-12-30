#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Fixed byte length of the VirtIO-CAN TX/RX message header (`msg_type` + `length` + `reserved` + `flags` + `can_id`).
pub const VIRTIO_CAN_HDR_LEN: usize = 16;
/// Maximum payload length for classical CAN 2.0 frames.
pub const VIRTIO_CAN_MAX_CLASSIC_DLEN: usize = 8;
/// Maximum payload length for CAN FD frames.
pub const VIRTIO_CAN_MAX_FD_DLEN: usize = 64;
/// Maximum wire length for a complete VirtIO-CAN TX/RX message (header + 64-byte payload).
pub const VIRTIO_CAN_MAX_FRAME_LEN: usize = VIRTIO_CAN_HDR_LEN + VIRTIO_CAN_MAX_FD_DLEN;

/// Standard 11-bit CAN identifier mask.
pub const VIRTIO_CAN_SFF_MASK: u32 = 0x0000_07FF;
/// Extended 29-bit CAN identifier mask.
pub const VIRTIO_CAN_EFF_MASK: u32 = 0x1FFF_FFFF;

/// VirtIO-CAN message types.
pub const VIRTIO_CAN_MSG_TYPE_TX: u16 = 0x0001;
pub const VIRTIO_CAN_MSG_TYPE_RX: u16 = 0x0101;

/// VirtIO-CAN frame flags.
pub const VIRTIO_CAN_FLAG_EFF: u32 = 1 << 0;
pub const VIRTIO_CAN_FLAG_RTR: u32 = 1 << 1;
pub const VIRTIO_CAN_FLAG_FDF: u32 = 1 << 2;
pub const VIRTIO_CAN_FLAG_BRS: u32 = 1 << 3;
pub const VIRTIO_CAN_FLAG_ESI: u32 = 1 << 4;

const KNOWN_FLAGS: u32 = VIRTIO_CAN_FLAG_EFF
    | VIRTIO_CAN_FLAG_RTR
    | VIRTIO_CAN_FLAG_FDF
    | VIRTIO_CAN_FLAG_BRS
    | VIRTIO_CAN_FLAG_ESI;

/// VirtIO-CAN operation result codes.
pub const VIRTIO_CAN_RESULT_OK: u8 = 0;
pub const VIRTIO_CAN_RESULT_NOT_OK: u8 = 1;

fn write_slice(dst: &mut [u8], start: usize, src: &[u8]) {
    let Some(end) = start.checked_add(src.len()) else {
        return;
    };
    if let Some(target) = dst.get_mut(start..end) {
        target.copy_from_slice(src);
    }
}

fn read_u16_le(src: &[u8], start: usize) -> Option<u16> {
    let end = start.checked_add(2)?;
    let bytes: [u8; 2] = src.get(start..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(src: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(4)?;
    let bytes: [u8; 4] = src.get(start..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn validate_common(
    msg_type: u16,
    expected_msg_type: u16,
    length: u16,
    flags: u32,
    can_id: u32,
) -> Result<(), Errno> {
    if msg_type != expected_msg_type {
        return Err(Errno::Einval);
    }
    if (flags & !KNOWN_FLAGS) != 0 {
        return Err(Errno::Einval);
    }
    let is_eff = (flags & VIRTIO_CAN_FLAG_EFF) != 0;
    let is_rtr = (flags & VIRTIO_CAN_FLAG_RTR) != 0;
    let is_fdf = (flags & VIRTIO_CAN_FLAG_FDF) != 0;
    let is_brs = (flags & VIRTIO_CAN_FLAG_BRS) != 0;
    let is_esi = (flags & VIRTIO_CAN_FLAG_ESI) != 0;

    if (is_brs || is_esi) && !is_fdf {
        return Err(Errno::Einval);
    }
    if is_rtr && is_fdf {
        return Err(Errno::Einval);
    }

    let max_id = if is_eff {
        VIRTIO_CAN_EFF_MASK
    } else {
        VIRTIO_CAN_SFF_MASK
    };
    if can_id > max_id {
        return Err(Errno::Einval);
    }

    let len = length as usize;
    let max_len = if is_fdf {
        VIRTIO_CAN_MAX_FD_DLEN
    } else {
        VIRTIO_CAN_MAX_CLASSIC_DLEN
    };
    if len > max_len {
        return Err(Errno::Einval);
    }
    Ok(())
}

fn encode_frame(
    msg_type: u16,
    length: u16,
    reserved: u32,
    flags: u32,
    can_id: u32,
    sdu: &[u8; VIRTIO_CAN_MAX_FD_DLEN],
    out: &mut [u8],
) -> Result<usize, Errno> {
    let len = length as usize;
    let total = VIRTIO_CAN_HDR_LEN.checked_add(len).ok_or(Errno::Einval)?;
    if out.len() < total {
        return Err(Errno::Einval);
    }
    let payload = sdu.get(..len).ok_or(Errno::Einval)?;
    write_slice(out, 0, &msg_type.to_le_bytes());
    write_slice(out, 2, &length.to_le_bytes());
    write_slice(out, 4, &reserved.to_le_bytes());
    write_slice(out, 8, &flags.to_le_bytes());
    write_slice(out, 12, &can_id.to_le_bytes());
    write_slice(out, VIRTIO_CAN_HDR_LEN, payload);
    Ok(total)
}

struct RawFrame {
    msg_type: u16,
    length: u16,
    reserved: u32,
    flags: u32,
    can_id: u32,
    sdu: [u8; VIRTIO_CAN_MAX_FD_DLEN],
}

fn decode_frame(bytes: &[u8], expected_msg_type: u16) -> Result<RawFrame, Errno> {
    if bytes.len() < VIRTIO_CAN_HDR_LEN {
        return Err(Errno::Einval);
    }
    let msg_type = read_u16_le(bytes, 0).ok_or(Errno::Einval)?;
    let length = read_u16_le(bytes, 2).ok_or(Errno::Einval)?;
    let reserved = read_u32_le(bytes, 4).ok_or(Errno::Einval)?;
    let flags = read_u32_le(bytes, 8).ok_or(Errno::Einval)?;
    let can_id = read_u32_le(bytes, 12).ok_or(Errno::Einval)?;

    validate_common(msg_type, expected_msg_type, length, flags, can_id)?;

    let len = length as usize;
    let total = VIRTIO_CAN_HDR_LEN.checked_add(len).ok_or(Errno::Einval)?;
    if bytes.len() != total {
        return Err(Errno::Einval);
    }
    let mut sdu = [0u8; VIRTIO_CAN_MAX_FD_DLEN];
    let src_payload = bytes.get(VIRTIO_CAN_HDR_LEN..total).ok_or(Errno::Einval)?;
    let dst_payload = sdu.get_mut(..len).ok_or(Errno::Einval)?;
    dst_payload.copy_from_slice(src_payload);

    Ok(RawFrame {
        msg_type,
        length,
        reserved,
        flags,
        can_id,
        sdu,
    })
}

fn hash_frame(
    msg_type: u16,
    length: u16,
    reserved: u32,
    flags: u32,
    can_id: u32,
    sdu: &[u8; VIRTIO_CAN_MAX_FD_DLEN],
    hasher: &mut DeterministicHasher,
) {
    hasher.write_bytes(&msg_type.to_le_bytes());
    hasher.write_bytes(&length.to_le_bytes());
    hasher.write_u32(reserved);
    hasher.write_u32(flags);
    hasher.write_u32(can_id);
    let active = sdu.get(..length as usize).unwrap_or(sdu);
    hasher.write_bytes(active);
}

/// VirtIO-CAN outbound transmit frame (16-byte LE header + up to 64-byte payload).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioCanTxOut {
    pub msg_type: u16,
    pub length: u16,
    pub reserved: u32,
    pub flags: u32,
    pub can_id: u32,
    pub sdu: [u8; VIRTIO_CAN_MAX_FD_DLEN],
}

impl Default for VirtioCanTxOut {
    fn default() -> Self {
        Self {
            msg_type: VIRTIO_CAN_MSG_TYPE_TX,
            length: 0,
            reserved: 0,
            flags: 0,
            can_id: 0,
            sdu: [0u8; VIRTIO_CAN_MAX_FD_DLEN],
        }
    }
}

impl VirtioCanTxOut {
    /// Validates message type, flags, CAN ID range, and classical/FD payload length.
    pub fn validate(&self) -> Result<(), Errno> {
        validate_common(
            self.msg_type,
            VIRTIO_CAN_MSG_TYPE_TX,
            self.length,
            self.flags,
            self.can_id,
        )
    }

    /// Returns the active payload slice up to `length`.
    pub fn payload(&self) -> Result<&[u8], Errno> {
        self.validate()?;
        self.sdu.get(..self.length as usize).ok_or(Errno::Einval)
    }

    /// Encodes the header and active payload into `out`, returning bytes written.
    pub fn encode_le(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        encode_frame(
            self.msg_type,
            self.length,
            self.reserved,
            self.flags,
            self.can_id,
            &self.sdu,
            out,
        )
    }

    /// Decodes a TX frame from its exact little-endian wire representation.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        let raw = decode_frame(bytes, VIRTIO_CAN_MSG_TYPE_TX)?;
        Ok(Self {
            msg_type: raw.msg_type,
            length: raw.length,
            reserved: raw.reserved,
            flags: raw.flags,
            can_id: raw.can_id,
            sdu: raw.sdu,
        })
    }

    /// Deterministically hashes canonical fields and active payload bytes.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hash_frame(
            self.msg_type,
            self.length,
            self.reserved,
            self.flags,
            self.can_id,
            &self.sdu,
            hasher,
        );
    }
}

/// VirtIO-CAN inbound receive frame (16-byte LE header + up to 64-byte payload).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioCanRx {
    pub msg_type: u16,
    pub length: u16,
    pub reserved: u32,
    pub flags: u32,
    pub can_id: u32,
    pub sdu: [u8; VIRTIO_CAN_MAX_FD_DLEN],
}

impl Default for VirtioCanRx {
    fn default() -> Self {
        Self {
            msg_type: VIRTIO_CAN_MSG_TYPE_RX,
            length: 0,
            reserved: 0,
            flags: 0,
            can_id: 0,
            sdu: [0u8; VIRTIO_CAN_MAX_FD_DLEN],
        }
    }
}

impl VirtioCanRx {
    /// Validates message type, flags, CAN ID range, and classical/FD payload length.
    pub fn validate(&self) -> Result<(), Errno> {
        validate_common(
            self.msg_type,
            VIRTIO_CAN_MSG_TYPE_RX,
            self.length,
            self.flags,
            self.can_id,
        )
    }

    /// Returns the active payload slice up to `length`.
    pub fn payload(&self) -> Result<&[u8], Errno> {
        self.validate()?;
        self.sdu.get(..self.length as usize).ok_or(Errno::Einval)
    }

    /// Encodes the header and active payload into `out`, returning bytes written.
    pub fn encode_le(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        encode_frame(
            self.msg_type,
            self.length,
            self.reserved,
            self.flags,
            self.can_id,
            &self.sdu,
            out,
        )
    }

    /// Decodes an RX frame from its exact little-endian wire representation.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        let raw = decode_frame(bytes, VIRTIO_CAN_MSG_TYPE_RX)?;
        Ok(Self {
            msg_type: raw.msg_type,
            length: raw.length,
            reserved: raw.reserved,
            flags: raw.flags,
            can_id: raw.can_id,
            sdu: raw.sdu,
        })
    }

    /// Deterministically hashes canonical fields and active payload bytes.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hash_frame(
            self.msg_type,
            self.length,
            self.reserved,
            self.flags,
            self.can_id,
            &self.sdu,
            hasher,
        );
    }
}
