//! Deterministic, zero-allocation VRRPv3 (RFC 5798) advertisement packet header
//! and pseudo-header Internet ones'-complement checksum codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// VRRP protocol version 3 (RFC 5798).
pub const VRRP_VERSION_V3: u8 = 3;
/// VRRP Advertisement packet type (RFC 5798 §5.2.2).
pub const VRRP_TYPE_ADVERTISEMENT: u8 = 1;
/// Fixed length of a VRRPv3 header in bytes.
pub const VRRP_HEADER_LEN: usize = 8;
/// IP protocol number assigned to VRRP (RFC 5798 §5.1.1).
pub const VRRP_IP_PROTO: u8 = 112;
/// Maximum 12-bit advertisement interval in centiseconds.
const MAX_ADVER_INT_MASK: u16 = 0x0FFF;

/// Parsed VRRPv3 Advertisement header (RFC 5798 §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VrrpHeader {
    /// VRRP version (must be [`VRRP_VERSION_V3`]).
    pub version: u8,
    /// Packet type (must be [`VRRP_TYPE_ADVERTISEMENT`]).
    pub packet_type: u8,
    /// Virtual Router Identifier (`1..=255`).
    pub vrid: u8,
    /// Priority of the sending VRRP router (`0..=255`).
    pub priority: u8,
    /// Number of IPvX addresses contained in the advertisement (`1..=255`).
    pub count_ip_addrs: u8,
    /// Maximum advertisement interval in centiseconds (12-bit, `<= 0x0FFF`).
    pub max_adver_int_cs: u16,
    /// RFC 5798 pseudo-header Internet ones'-complement checksum.
    pub checksum: u16,
}

impl VrrpHeader {
    /// Validate header field constraints for VRRPv3 advertisement packets.
    fn validate(&self) -> Result<(), Errno> {
        if self.version != VRRP_VERSION_V3
            || self.packet_type != VRRP_TYPE_ADVERTISEMENT
            || self.vrid == 0
            || self.count_ip_addrs == 0
            || self.max_adver_int_cs > MAX_ADVER_INT_MASK
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Parse an 8-byte big-endian VRRPv3 advertisement header from `buf`,
    /// returning the header and the borrowed trailing IP address slice.
    pub fn parse_vrrp(buf: &[u8]) -> Result<(VrrpHeader, &[u8]), Errno> {
        let header_bytes = buf.get(..VRRP_HEADER_LEN).ok_or(Errno::Einval)?;
        let rest = buf.get(VRRP_HEADER_LEN..).ok_or(Errno::Einval)?;

        let [b0, vrid, priority, count_ip_addrs, b4, b5, b6, b7] = *header_bytes else {
            return Err(Errno::Einval);
        };

        let version = b0 >> 4;
        let packet_type = b0 & 0x0F;
        // RFC 5798 §5.2.6: Rsvd (upper 4 bits) must be ignored on receipt.
        let max_adver_int_cs = u16::from_be_bytes([b4, b5]) & MAX_ADVER_INT_MASK;
        let checksum = u16::from_be_bytes([b6, b7]);

        let hdr = VrrpHeader {
            version,
            packet_type,
            vrid,
            priority,
            count_ip_addrs,
            max_adver_int_cs,
            checksum,
        };
        hdr.validate()?;
        Ok((hdr, rest))
    }

    /// Encode this VRRPv3 advertisement header into the first 8 bytes of `out`.
    ///
    /// Returns [`Errno::Enomem`] if `out` is shorter than [`VRRP_HEADER_LEN`],
    /// and [`Errno::Einval`] if any header field is out of range.
    pub fn encode_vrrp(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let dst = out.get_mut(..VRRP_HEADER_LEN).ok_or(Errno::Enomem)?;

        let [b4, b5] = (self.max_adver_int_cs & MAX_ADVER_INT_MASK).to_be_bytes();
        let [b6, b7] = self.checksum.to_be_bytes();
        let b0 = (self.version << 4) | (self.packet_type & 0x0F);

        dst.copy_from_slice(&[
            b0,
            self.vrid,
            self.priority,
            self.count_ip_addrs,
            b4,
            b5,
            b6,
            b7,
        ]);
        Ok(VRRP_HEADER_LEN)
    }
}

/// Add big-endian 16-bit words from `bytes` into `acc` (padding a trailing odd byte with zero).
fn sum_bytes(mut acc: u32, bytes: &[u8]) -> u32 {
    let (pairs, rem) = bytes.as_chunks::<2>();
    for &[hi, lo] in pairs {
        acc = acc.wrapping_add(u32::from(u16::from_be_bytes([hi, lo])));
    }
    if let [hi] = *rem {
        acc = acc.wrapping_add(u32::from(u16::from_be_bytes([hi, 0])));
    }
    acc
}

/// Fold 32-bit carries into 16 bits and return the ones' complement.
fn finalize_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xFFFF).wrapping_add(acc >> 16);
    }
    let folded = (acc & 0xFFFF) as u16;
    !folded
}

/// Sum `vrrp_pkt` while skipping the checksum field at byte offsets `6..8`.
fn sum_vrrp_skip_checksum(mut acc: u32, vrrp_pkt: &[u8]) -> u32 {
    let (pairs, rem) = vrrp_pkt.as_chunks::<2>();
    for (idx, &[hi, lo]) in pairs.iter().enumerate() {
        // Pair index 3 corresponds to bytes 6..8 (the checksum field).
        if idx == 3 {
            continue;
        }
        acc = acc.wrapping_add(u32::from(u16::from_be_bytes([hi, lo])));
    }
    if let [hi] = *rem {
        // Only possible if len is odd; if len == 7, byte 6 is part of checksum field.
        if vrrp_pkt.len() != 7 {
            acc = acc.wrapping_add(u32::from(u16::from_be_bytes([hi, 0])));
        }
    }
    acc
}

/// Compute the RFC 5798 VRRPv3 IPv4 pseudo-header Internet ones'-complement checksum,
/// skipping checksum bytes `6..8` of `vrrp_pkt`.
pub fn vrrp_checksum_v4(src_ip: [u8; 4], dst_ip: [u8; 4], vrrp_pkt: &[u8]) -> u16 {
    let pkt_len = u16::try_from(vrrp_pkt.len()).unwrap_or(u16::MAX);
    let [len_hi, len_lo] = pkt_len.to_be_bytes();
    let pseudo = [
        src_ip[0],
        src_ip[1],
        src_ip[2],
        src_ip[3],
        dst_ip[0],
        dst_ip[1],
        dst_ip[2],
        dst_ip[3],
        0,
        VRRP_IP_PROTO,
        len_hi,
        len_lo,
    ];
    let acc = sum_bytes(0, &pseudo);
    let acc = sum_vrrp_skip_checksum(acc, vrrp_pkt);
    finalize_checksum(acc)
}

/// Compute the RFC 5798 VRRPv3 IPv6 pseudo-header Internet ones'-complement checksum,
/// skipping checksum bytes `6..8` of `vrrp_pkt`.
pub fn vrrp_checksum_v6(src_ip: [u8; 16], dst_ip: [u8; 16], vrrp_pkt: &[u8]) -> u16 {
    let pkt_len = u32::try_from(vrrp_pkt.len()).unwrap_or(u32::MAX);
    let [l0, l1, l2, l3] = pkt_len.to_be_bytes();
    let mut acc = sum_bytes(0, &src_ip);
    acc = sum_bytes(acc, &dst_ip);
    let tail = [l0, l1, l2, l3, 0, 0, 0, VRRP_IP_PROTO];
    acc = sum_bytes(acc, &tail);
    let acc = sum_vrrp_skip_checksum(acc, vrrp_pkt);
    finalize_checksum(acc)
}
