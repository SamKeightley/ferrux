//! Deterministic, zero-allocation DCE/RPC (MS-RPCE) connection-oriented
//! common PDU 16-byte header codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed length of the DCE/RPC connection-oriented common PDU header (`16`).
pub const DCERPC_HEADER_LEN: usize = 16;
/// DCE/RPC major protocol version (`5`).
pub const DCERPC_VERSION_MAJOR: u8 = 5;

/// Request PDU type (`0`).
pub const PDU_REQUEST: u8 = 0;
/// Response PDU type (`2`).
pub const PDU_RESPONSE: u8 = 2;
/// Bind PDU type (`11`).
pub const PDU_BIND: u8 = 11;
/// Bind Ack PDU type (`12`).
pub const PDU_BIND_ACK: u8 = 12;

/// First fragment flag (`0x01`).
pub const PFC_FIRST_FRAG: u8 = 0x01;
/// Last fragment flag (`0x02`).
pub const PFC_LAST_FRAG: u8 = 0x02;

/// Parsed 16-byte DCE/RPC connection-oriented common PDU header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DceRpcHeader {
    /// Major protocol version (must be [`DCERPC_VERSION_MAJOR`]).
    pub rpc_vers: u8,
    /// Minor protocol version.
    pub rpc_vers_minor: u8,
    /// PDU type (e.g. [`PDU_REQUEST`], [`PDU_RESPONSE`], [`PDU_BIND`]).
    pub ptype: u8,
    /// Packet flags (e.g. [`PFC_FIRST_FRAG`], [`PFC_LAST_FRAG`]).
    pub pfc_flags: u8,
    /// NDR data representation label (byte 0 high nibble indicates endianness).
    pub data_rep: [u8; 4],
    /// Total fragment length in bytes, including the 16-byte header.
    pub frag_length: u16,
    /// Authentication verifier length in bytes.
    pub auth_length: u16,
    /// Call identifier.
    pub call_id: u32,
}

/// Returns `true` if `data_rep` specifies little-endian integer encoding.
pub const fn is_little_endian(data_rep: [u8; 4]) -> bool {
    (data_rep[0] >> 4) == 1
}

/// Parses a 16-byte DCE/RPC common PDU header and slices its body and remainder.
///
/// Requires `buf.len() >= 16`, `rpc_vers == 5`, `frag_length >= 16`,
/// `frag_length <= buf.len()`, and `auth_length <= frag_length - 16`.
pub fn parse_pdu(buf: &[u8]) -> Result<(DceRpcHeader, &[u8], &[u8]), Errno> {
    let hdr = buf.get(..DCERPC_HEADER_LEN).ok_or(Errno::Einval)?;
    let rpc_vers = hdr.first().copied().ok_or(Errno::Einval)?;
    if rpc_vers != DCERPC_VERSION_MAJOR {
        return Err(Errno::Einval);
    }
    let rpc_vers_minor = hdr.get(1).copied().ok_or(Errno::Einval)?;
    let ptype = hdr.get(2).copied().ok_or(Errno::Einval)?;
    let pfc_flags = hdr.get(3).copied().ok_or(Errno::Einval)?;

    let rep_slice = hdr.get(4..8).ok_or(Errno::Einval)?;
    let mut data_rep = [0u8; 4];
    data_rep.copy_from_slice(rep_slice);
    let le = is_little_endian(data_rep);

    let frag_length = read_u16(hdr, 8, le)?;
    let auth_length = read_u16(hdr, 10, le)?;
    let call_id = read_u32(hdr, 12, le)?;

    let frag_len = usize::from(frag_length);
    if frag_len < DCERPC_HEADER_LEN || frag_len > buf.len() {
        return Err(Errno::Einval);
    }
    let body_cap = frag_len
        .checked_sub(DCERPC_HEADER_LEN)
        .ok_or(Errno::Einval)?;
    if usize::from(auth_length) > body_cap {
        return Err(Errno::Einval);
    }

    let body = buf.get(DCERPC_HEADER_LEN..frag_len).ok_or(Errno::Einval)?;
    let remainder = buf.get(frag_len..).ok_or(Errno::Einval)?;
    Ok((
        DceRpcHeader {
            rpc_vers,
            rpc_vers_minor,
            ptype,
            pfc_flags,
            data_rep,
            frag_length,
            auth_length,
            call_id,
        },
        body,
        remainder,
    ))
}

/// Encodes `hdr` and `body` into `out` using the byte order in `hdr.data_rep`.
///
/// Validates `hdr.rpc_vers == 5`, `total <= u16::MAX`, and
/// `hdr.auth_length <= body.len()` (`Errno::Einval`), and returns
/// [`Errno::Enomem`] if `out` is too short.
pub fn encode_pdu(hdr: &DceRpcHeader, body: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if hdr.rpc_vers != DCERPC_VERSION_MAJOR {
        return Err(Errno::Einval);
    }
    if usize::from(hdr.auth_length) > body.len() {
        return Err(Errno::Einval);
    }
    let total = DCERPC_HEADER_LEN
        .checked_add(body.len())
        .ok_or(Errno::Einval)?;
    let frag_length = u16::try_from(total).map_err(|_| Errno::Einval)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(b) = dst.first_mut() {
        *b = hdr.rpc_vers;
    }
    if let Some(b) = dst.get_mut(1) {
        *b = hdr.rpc_vers_minor;
    }
    if let Some(b) = dst.get_mut(2) {
        *b = hdr.ptype;
    }
    if let Some(b) = dst.get_mut(3) {
        *b = hdr.pfc_flags;
    }
    if let Some(rep_dst) = dst.get_mut(4..8) {
        rep_dst.copy_from_slice(&hdr.data_rep);
    }

    let le = is_little_endian(hdr.data_rep);
    write_u16(dst, 8, frag_length, le)?;
    write_u16(dst, 10, hdr.auth_length, le)?;
    write_u32(dst, 12, hdr.call_id, le)?;

    if let Some(body_dst) = dst.get_mut(DCERPC_HEADER_LEN..total) {
        body_dst.copy_from_slice(body);
    }
    Ok(total)
}

fn read_u16(buf: &[u8], offset: usize, le: bool) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let mut b = [0u8; 2];
    b.copy_from_slice(s);
    Ok(if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    })
}

fn read_u32(buf: &[u8], offset: usize, le: bool) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let mut b = [0u8; 4];
    b.copy_from_slice(s);
    Ok(if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

fn write_u16(out: &mut [u8], offset: usize, val: u16, le: bool) -> Result<(), Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let s = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    let bytes = if le {
        val.to_le_bytes()
    } else {
        val.to_be_bytes()
    };
    s.copy_from_slice(&bytes);
    Ok(())
}

fn write_u32(out: &mut [u8], offset: usize, val: u32, le: bool) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = out.get_mut(offset..end).ok_or(Errno::Enomem)?;
    let bytes = if le {
        val.to_le_bytes()
    } else {
        val.to_be_bytes()
    };
    s.copy_from_slice(&bytes);
    Ok(())
}
