//! Deterministic, zero-allocation SMB2/3 (MS-SMB2 §2.2.1.2) 64-byte Sync Header
//! and NetBIOS Direct-TCP framing codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Default TCP port for SMB Direct-TCP (RFC 1002 / MS-SMB2).
pub const SMB_PORT: u16 = 445;
/// Fixed length of the SMB2/3 synchronous header in bytes.
pub const SMB2_HEADER_LEN: usize = 64;
/// SMB2/3 protocol identifier magic bytes (`\xFESMB`).
pub const SMB2_PROTOCOL_ID: [u8; 4] = [0xFE, b'S', b'M', b'B'];

const NETBIOS_HDR_LEN: usize = 4;

/// Parsed SMB2/3 synchronous 64-byte header (MS-SMB2 §2.2.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Smb2Header {
    /// Credit charge for the request.
    pub credit_charge: u16,
    /// NTSTATUS code (or ChannelSequence/Reserved on requests).
    pub status: u32,
    /// Command code.
    pub command: u16,
    /// Number of credits requested or granted.
    pub credits: u16,
    /// Header flags bitmask.
    pub flags: u32,
    /// Byte offset to the next compounded command, or `0`.
    pub next_command: u32,
    /// Unique message identifier.
    pub message_id: u64,
    /// Tree identifier.
    pub tree_id: u32,
    /// Session identifier.
    pub session_id: u64,
    /// 16-byte message signature.
    pub signature: [u8; 16],
}

fn read_le_u16(buf: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *s.first().ok_or(Errno::Einval)?;
    let b1 = *s.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_le_u32(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *s.first().ok_or(Errno::Einval)?;
    let b1 = *s.get(1).ok_or(Errno::Einval)?;
    let b2 = *s.get(2).ok_or(Errno::Einval)?;
    let b3 = *s.get(3).ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn read_le_u64(buf: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *s.first().ok_or(Errno::Einval)?;
    let b1 = *s.get(1).ok_or(Errno::Einval)?;
    let b2 = *s.get(2).ok_or(Errno::Einval)?;
    let b3 = *s.get(3).ok_or(Errno::Einval)?;
    let b4 = *s.get(4).ok_or(Errno::Einval)?;
    let b5 = *s.get(5).ok_or(Errno::Einval)?;
    let b6 = *s.get(6).ok_or(Errno::Einval)?;
    let b7 = *s.get(7).ok_or(Errno::Einval)?;
    Ok(u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
}

fn write_slice(out: &mut [u8], offset: usize, data: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(data.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    dst.copy_from_slice(data);
    Ok(())
}

/// Parses a 4-byte NetBIOS Direct-TCP frame header from the front of `buf`.
///
/// Validates `buf.len() >= 4`, `buf[0] == 0x00`, and that the 24-bit big-endian
/// length fits within the remaining bytes of `buf`.
/// Returns `(smb_payload, remainder)` borrowing directly from `buf`.
pub fn parse_netbios_frame(buf: &[u8]) -> Result<(&[u8], &[u8]), Errno> {
    let hdr = buf.get(..NETBIOS_HDR_LEN).ok_or(Errno::Einval)?;
    let zero = *hdr.first().ok_or(Errno::Einval)?;
    if zero != 0x00 {
        return Err(Errno::Einval);
    }

    let b1 = *hdr.get(1).ok_or(Errno::Einval)?;
    let b2 = *hdr.get(2).ok_or(Errno::Einval)?;
    let b3 = *hdr.get(3).ok_or(Errno::Einval)?;
    let len = u32::from_be_bytes([0, b1, b2, b3]);
    let len_usize = usize::try_from(len).map_err(|_| Errno::Einval)?;
    let end = NETBIOS_HDR_LEN.checked_add(len_usize).ok_or(Errno::Einval)?;
    if end > buf.len() {
        return Err(Errno::Einval);
    }

    let payload = buf.get(NETBIOS_HDR_LEN..end).ok_or(Errno::Einval)?;
    let remainder = buf.get(end..).ok_or(Errno::Einval)?;
    Ok((payload, remainder))
}

impl Smb2Header {
    /// Parses a 64-byte SMB2/3 synchronous header from the front of `buf`.
    ///
    /// Validates `buf.len() >= 64`, `SMB2_PROTOCOL_ID`, and `structure_size == 64`.
    /// Returns `(header, &buf[64..])` borrowing directly from `buf`.
    pub fn parse_header(buf: &[u8]) -> Result<(Self, &[u8]), Errno> {
        let hdr = buf.get(..SMB2_HEADER_LEN).ok_or(Errno::Einval)?;
        let magic = hdr.get(0..4).ok_or(Errno::Einval)?;
        if magic != SMB2_PROTOCOL_ID {
            return Err(Errno::Einval);
        }

        let structure_size = read_le_u16(hdr, 4)?;
        if structure_size != 64 {
            return Err(Errno::Einval);
        }

        let credit_charge = read_le_u16(hdr, 6)?;
        let status = read_le_u32(hdr, 8)?;
        let command = read_le_u16(hdr, 12)?;
        let credits = read_le_u16(hdr, 14)?;
        let flags = read_le_u32(hdr, 16)?;
        let next_command = read_le_u32(hdr, 20)?;
        let message_id = read_le_u64(hdr, 24)?;
        let tree_id = read_le_u32(hdr, 36)?;
        let session_id = read_le_u64(hdr, 40)?;

        let sig_slice = hdr.get(48..64).ok_or(Errno::Einval)?;
        let mut signature = [0u8; 16];
        signature.copy_from_slice(sig_slice);

        let body = buf.get(SMB2_HEADER_LEN..).ok_or(Errno::Einval)?;
        Ok((
            Self {
                credit_charge,
                status,
                command,
                credits,
                flags,
                next_command,
                message_id,
                tree_id,
                session_id,
                signature,
            },
            body,
        ))
    }

    /// Encodes this 64-byte SMB2/3 synchronous header into `out`.
    ///
    /// Returns `Errno::Enomem` if `out.len() < 64`.
    pub fn encode_header(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.len() < SMB2_HEADER_LEN {
            return Err(Errno::Enomem);
        }

        write_slice(out, 0, &SMB2_PROTOCOL_ID)?;
        write_slice(out, 4, &64u16.to_le_bytes())?;
        write_slice(out, 6, &self.credit_charge.to_le_bytes())?;
        write_slice(out, 8, &self.status.to_le_bytes())?;
        write_slice(out, 12, &self.command.to_le_bytes())?;
        write_slice(out, 14, &self.credits.to_le_bytes())?;
        write_slice(out, 16, &self.flags.to_le_bytes())?;
        write_slice(out, 20, &self.next_command.to_le_bytes())?;
        write_slice(out, 24, &self.message_id.to_le_bytes())?;
        write_slice(out, 32, &0u32.to_le_bytes())?;
        write_slice(out, 36, &self.tree_id.to_le_bytes())?;
        write_slice(out, 40, &self.session_id.to_le_bytes())?;
        write_slice(out, 48, &self.signature)?;

        Ok(SMB2_HEADER_LEN)
    }
}
