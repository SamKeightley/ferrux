//! Deterministic, zero-allocation iSCSI (RFC 7143) 48-byte Basic Header
//! Segment (BHS) codec (big-endian network order).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard iSCSI TCP port (`3260`).
pub const ISCSI_PORT: u16 = 3260;
/// Fixed length of the iSCSI Basic Header Segment (`48` bytes).
pub const ISCSI_BHS_LEN: usize = 48;

/// Initiator NOP-Out opcode.
pub const OP_NOP_OUT: u8 = 0x00;
/// Initiator SCSI Command opcode.
pub const OP_SCSI_CMD: u8 = 0x01;
/// Initiator Login Request opcode.
pub const OP_LOGIN_REQ: u8 = 0x03;
/// Initiator Text Request opcode.
pub const OP_TEXT_REQ: u8 = 0x04;
/// Initiator SCSI Data-Out opcode.
pub const OP_DATA_OUT: u8 = 0x05;
/// Initiator Logout Request opcode.
pub const OP_LOGOUT_REQ: u8 = 0x06;
/// Target NOP-In opcode.
pub const OP_NOP_IN: u8 = 0x20;
/// Target SCSI Response opcode.
pub const OP_SCSI_RSP: u8 = 0x21;
/// Target Login Response opcode.
pub const OP_LOGIN_RSP: u8 = 0x23;
/// Target SCSI Data-In opcode.
pub const OP_DATA_IN: u8 = 0x25;

/// Parsed 48-byte iSCSI Basic Header Segment (RFC 7143 §10.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IscsiBhs {
    /// Immediate delivery flag (byte 0, bit 6).
    pub immediate: bool,
    /// 6-bit iSCSI opcode (`0x00..=0x3F`).
    pub opcode: u8,
    /// Opcode-specific flags (byte 1).
    pub flags: u8,
    /// Total Additional Header Segments length in 4-byte words (byte 4).
    pub total_ahs_len_words: u8,
    /// 24-bit data segment length in bytes (bytes 5..8).
    pub data_segment_len: u32,
    /// Logical Unit Number (bytes 8..16, big-endian).
    pub lun: u64,
    /// Initiator Task Tag (bytes 16..20, big-endian).
    pub initiator_task_tag: u32,
    /// Remaining opcode-specific header bytes (bytes 20..48).
    pub raw_tail: [u8; 28],
}

impl IscsiBhs {
    /// Encodes this BHS into the first 48 bytes of `out`.
    ///
    /// Validates `opcode <= 0x3F` and `data_segment_len <= 0x00FF_FFFF`
    /// (`Errno::Einval`), and returns [`Errno::Enomem`] if `out.len() < 48`.
    pub fn encode_bhs(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if self.opcode > 0x3F || self.data_segment_len > 0x00FF_FFFF {
            return Err(Errno::Einval);
        }
        let dst = out.get_mut(..ISCSI_BHS_LEN).ok_or(Errno::Enomem)?;
        dst.fill(0);

        if let Some(b0) = dst.first_mut() {
            *b0 = (if self.immediate { 0x40 } else { 0x00 }) | self.opcode;
        }
        if let Some(b1) = dst.get_mut(1) {
            *b1 = self.flags;
        }
        if let Some(b4) = dst.get_mut(4) {
            *b4 = self.total_ahs_len_words;
        }
        let len_be = self.data_segment_len.to_be_bytes();
        if let (Some(dst_len), Some(src_len)) = (dst.get_mut(5..8), len_be.get(1..4)) {
            dst_len.copy_from_slice(src_len);
        }
        if let Some(lun_dst) = dst.get_mut(8..16) {
            lun_dst.copy_from_slice(&self.lun.to_be_bytes());
        }
        if let Some(itt_dst) = dst.get_mut(16..20) {
            itt_dst.copy_from_slice(&self.initiator_task_tag.to_be_bytes());
        }
        if let Some(tail_dst) = dst.get_mut(20..48) {
            tail_dst.copy_from_slice(&self.raw_tail);
        }
        Ok(ISCSI_BHS_LEN)
    }
}

/// Parses a 48-byte iSCSI BHS and slices its data segment and remainder.
///
/// Checks `buf.len() >= 48`, extracts the 24-bit big-endian
/// `data_segment_len`, computes the 4-byte padded `ahs + data` length with
/// checked arithmetic, and returns `(bhs, data_segment, remainder)`.
pub fn parse_bhs(buf: &[u8]) -> Result<(IscsiBhs, &[u8], &[u8]), Errno> {
    let hdr = buf.get(..ISCSI_BHS_LEN).ok_or(Errno::Einval)?;
    let b0 = hdr.first().copied().ok_or(Errno::Einval)?;
    let immediate = (b0 & 0x40) != 0;
    let opcode = b0 & 0x3F;
    let flags = hdr.get(1).copied().ok_or(Errno::Einval)?;
    let total_ahs_len_words = hdr.get(4).copied().ok_or(Errno::Einval)?;

    let ds_slice = hdr.get(5..8).ok_or(Errno::Einval)?;
    let data_segment_len = u32::from_be_bytes([
        0,
        ds_slice.first().copied().ok_or(Errno::Einval)?,
        ds_slice.get(1).copied().ok_or(Errno::Einval)?,
        ds_slice.get(2).copied().ok_or(Errno::Einval)?,
    ]);

    let lun_slice = hdr.get(8..16).ok_or(Errno::Einval)?;
    let mut lun_bytes = [0u8; 8];
    lun_bytes.copy_from_slice(lun_slice);
    let lun = u64::from_be_bytes(lun_bytes);

    let itt_slice = hdr.get(16..20).ok_or(Errno::Einval)?;
    let mut itt_bytes = [0u8; 4];
    itt_bytes.copy_from_slice(itt_slice);
    let initiator_task_tag = u32::from_be_bytes(itt_bytes);

    let tail_slice = hdr.get(20..48).ok_or(Errno::Einval)?;
    let mut raw_tail = [0u8; 28];
    raw_tail.copy_from_slice(tail_slice);

    let ahs_bytes = usize::from(total_ahs_len_words)
        .checked_mul(4)
        .ok_or(Errno::Einval)?;
    let data_len = usize::try_from(data_segment_len).map_err(|_| Errno::Einval)?;
    let padded_data_len = data_len
        .checked_add(3)
        .map(|n| n & !3)
        .ok_or(Errno::Einval)?;

    let data_start = ISCSI_BHS_LEN.checked_add(ahs_bytes).ok_or(Errno::Einval)?;
    let data_end = data_start.checked_add(data_len).ok_or(Errno::Einval)?;
    let pdu_end = data_start
        .checked_add(padded_data_len)
        .ok_or(Errno::Einval)?;

    let data_segment = buf.get(data_start..data_end).ok_or(Errno::Einval)?;
    let remainder = buf.get(pdu_end..).ok_or(Errno::Einval)?;

    Ok((
        IscsiBhs {
            immediate,
            opcode,
            flags,
            total_ahs_len_words,
            data_segment_len,
            lun,
            initiator_task_tag,
            raw_tail,
        },
        data_segment,
        remainder,
    ))
}