//! Deterministic, zero-allocation RFC 7348 VXLAN (Virtual eXtensible Local
//! Area Network) header codec (big-endian 8-byte header).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed size of the RFC 7348 VXLAN header in bytes.
pub const VXLAN_HEADER_LEN: usize = 8;
/// Default IANA UDP destination port for VXLAN.
pub const VXLAN_DEFAULT_PORT: u16 = 4789;
/// VNI valid flag bit (`I` flag, bit 3).
pub const FLAG_I: u8 = 0x08;
/// Maximum 24-bit VXLAN Network Identifier.
pub const MAX_VNI: u32 = 0x00FF_FFFF;

/// Parsed RFC 7348 VXLAN 8-byte header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VxlanHeader {
    /// Flags byte (`FLAG_I` must be set for valid VXLAN frames).
    pub flags: u8,
    /// 24-bit VXLAN Network Identifier (`0..=0x00FF_FFFF`).
    pub vni: u32,
}

/// Parses an 8-byte RFC 7348 VXLAN header from `packet`.
///
/// Validates `packet.len() >= 8`, `(flags & FLAG_I) != 0`, and that reserved
/// bytes `[1..4]` and `[7]` are zero. Returns `(header, inner_frame)` on success.
pub fn parse(packet: &[u8]) -> Result<(VxlanHeader, &[u8]), Errno> {
    if packet.len() < VXLAN_HEADER_LEN {
        return Err(Errno::Einval);
    }
    let flags = packet.first().copied().ok_or(Errno::Einval)?;
    if (flags & FLAG_I) == 0 {
        return Err(Errno::Einval);
    }
    if packet.get(1..4) != Some(&[0, 0, 0]) || packet.get(7).copied() != Some(0) {
        return Err(Errno::Einval);
    }
    let vni_bytes = packet.get(4..7).ok_or(Errno::Einval)?;
    let b0 = vni_bytes.first().copied().ok_or(Errno::Einval)?;
    let b1 = vni_bytes.get(1).copied().ok_or(Errno::Einval)?;
    let b2 = vni_bytes.get(2).copied().ok_or(Errno::Einval)?;
    let vni = u32::from_be_bytes([0, b0, b1, b2]);
    let inner_frame = packet.get(VXLAN_HEADER_LEN..).ok_or(Errno::Einval)?;

    Ok((VxlanHeader { flags, vni }, inner_frame))
}

/// Encodes an 8-byte RFC 7348 VXLAN header followed by `inner_frame` into `out`,
/// returning total bytes written.
///
/// Rejects `hdr.vni > MAX_VNI` with [`Errno::Einval`] and returns
/// [`Errno::Enomem`] if `out` is too small. Ensures [`FLAG_I`] is set in the
/// encoded flags byte and zeroes all reserved bytes.
pub fn encode(hdr: &VxlanHeader, inner_frame: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if hdr.vni > MAX_VNI {
        return Err(Errno::Einval);
    }
    let total = VXLAN_HEADER_LEN
        .checked_add(inner_frame.len())
        .ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    let vni_be = hdr.vni.to_be_bytes();
    if let Some(b) = dst.first_mut() {
        *b = hdr.flags | FLAG_I;
    }
    if let Some(res1) = dst.get_mut(1..4) {
        res1.copy_from_slice(&[0, 0, 0]);
    }
    if let Some(vni_dst) = dst.get_mut(4..7)
        && let Some(src) = vni_be.get(1..4)
    {
        vni_dst.copy_from_slice(src);
    }
    if let Some(res2) = dst.get_mut(7) {
        *res2 = 0;
    }
    if let Some(body_dst) = dst.get_mut(VXLAN_HEADER_LEN..total) {
        body_dst.copy_from_slice(inner_frame);
    }
    Ok(total)
}
