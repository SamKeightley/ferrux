#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Minimal deterministic `#![no_std]`, `#![forbid(unsafe_code)]` TCP/IP protocol stack core.
//!
//! Provides bounded, zero-heap, Sans-IO protocol primitives for:
//! - Ethernet II header parsing and encoding
//! - ARP packet framing and fixed-capacity deterministic cache
//! - IPv4 header parsing, encoding, and RFC 1071 checksums
//! - ICMP Echo request/reply handling
//! - UDP datagram framing with pseudo-header checksums
//! - Minimal TCP header framing and handshake/data/close state machine
//! - Deterministic `hash_state` and `verify_invariants` hooks

mod eth_arp;
mod icmp;
mod ipv4;
mod stack;
mod tcp;
mod udp;

use ferrux::checksum::{csum_fold, csum_partial, ip_compute_csum};
use ferrux_types::Errno;

pub use eth_arp::{
    ARP_HLEN_ETHERNET, ARP_HTYPE_ETHERNET, ARP_OP_REPLY, ARP_OP_REQUEST, ARP_PACKET_LEN,
    ARP_PLEN_IPV4, ARP_PTYPE_IPV4, ArpCache, ArpEntry, ArpPacket, ETH_HDR_LEN, ETH_TYPE_ARP,
    ETH_TYPE_IPV4, EthHeader,
};
pub use icmp::{ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_HDR_LEN, IcmpEcho};
pub use ipv4::{
    IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, IPV4_FLAG_MF, IPV4_FRAG_OFFSET_MASK,
    IPV4_MIN_HDR_LEN, IPV4_VERSION, Ipv4Header,
};
pub use stack::{StackStats, TcpIpStack};
pub use tcp::{
    TCP_ACK, TCP_FIN, TCP_MIN_HDR_LEN, TCP_PSH, TCP_RST, TCP_SYN, TcpEndpoint, TcpHeader, TcpState,
};
pub use udp::{UDP_HDR_LEN, UdpHeader};

/// Errors returned by protocol parsing, encoding, and state-machine operations.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum TcpIpError {
    /// Input buffer is shorter than the required header or declared length.
    Truncated,
    /// Output buffer is too small for the encoded packet.
    BufferTooSmall,
    /// Unsupported or unexpected EtherType.
    InvalidEtherType,
    /// Unsupported IP version (expected IPv4).
    InvalidVersion,
    /// Invalid IPv4 IHL or TCP data offset.
    InvalidHeaderLength,
    /// Declared packet length is inconsistent with header or buffer bounds.
    InvalidLength,
    /// Header or payload checksum verification failed.
    InvalidChecksum,
    /// Unsupported ARP hardware/protocol type or operation.
    UnsupportedArp,
    /// Unsupported ICMP type.
    UnsupportedIcmp,
    /// Unsupported IP protocol number.
    InvalidProtocol,
    /// TCP state transition is not permitted in the current state.
    InvalidState,
    /// Receive buffer does not have enough capacity for the payload.
    BufferFull,
    /// Arithmetic overflow or invalid numeric conversion.
    Overflow,
}

impl From<TcpIpError> for Errno {
    fn from(err: TcpIpError) -> Self {
        match err {
            TcpIpError::BufferTooSmall | TcpIpError::BufferFull => Self::Enospc,
            TcpIpError::Overflow => Self::Eoverflow,
            TcpIpError::InvalidState => Self::Eagain,
            TcpIpError::Truncated
            | TcpIpError::InvalidEtherType
            | TcpIpError::InvalidVersion
            | TcpIpError::InvalidHeaderLength
            | TcpIpError::InvalidLength
            | TcpIpError::InvalidChecksum
            | TcpIpError::UnsupportedArp
            | TcpIpError::UnsupportedIcmp
            | TcpIpError::InvalidProtocol => Self::Einval,
        }
    }
}

/// 48-bit IEEE 802 MAC address.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// All-zero MAC address (`00:00:00:00:00:00`).
    pub const ZERO: Self = Self([0; 6]);
    /// Broadcast MAC address (`ff:ff:ff:ff:ff:ff`).
    pub const BROADCAST: Self = Self([0xff; 6]);

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    #[must_use]
    pub fn is_broadcast(self) -> bool {
        self == Self::BROADCAST
    }

    #[must_use]
    pub fn is_zero(self) -> bool {
        self == Self::ZERO
    }

    #[must_use]
    pub const fn is_multicast(self) -> bool {
        (self.0[0] & 0x01) != 0
    }
}

/// 32-bit IPv4 address stored in network byte order octets.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ipv4Addr(pub [u8; 4]);

impl Ipv4Addr {
    /// Unspecified address (`0.0.0.0`).
    pub const UNSPECIFIED: Self = Self([0; 4]);
    /// Limited broadcast address (`255.255.255.255`).
    pub const BROADCAST: Self = Self([255; 4]);
    /// Loopback address (`127.0.0.1`).
    pub const LOOPBACK: Self = Self([127, 0, 0, 1]);

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 4] {
        &self.0
    }

    #[must_use]
    pub const fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    #[must_use]
    pub const fn from_u32(val: u32) -> Self {
        Self(val.to_be_bytes())
    }

    #[must_use]
    pub fn is_broadcast(self) -> bool {
        self == Self::BROADCAST
    }

    #[must_use]
    pub const fn is_multicast(self) -> bool {
        (self.0[0] & 0xf0) == 0xe0
    }
}

// ---------------------------------------------------------------------------
// Slice helpers (zero indexing/slicing panics)
// ---------------------------------------------------------------------------

pub(crate) fn read_u16_be(buf: &[u8], offset: usize) -> Result<u16, TcpIpError> {
    let end = offset.checked_add(2).ok_or(TcpIpError::Overflow)?;
    let slice = buf.get(offset..end).ok_or(TcpIpError::Truncated)?;
    let b0 = *slice.first().ok_or(TcpIpError::Truncated)?;
    let b1 = *slice.get(1).ok_or(TcpIpError::Truncated)?;
    Ok(u16::from_be_bytes([b0, b1]))
}

pub(crate) fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, TcpIpError> {
    let end = offset.checked_add(4).ok_or(TcpIpError::Overflow)?;
    let slice = buf.get(offset..end).ok_or(TcpIpError::Truncated)?;
    let b0 = *slice.first().ok_or(TcpIpError::Truncated)?;
    let b1 = *slice.get(1).ok_or(TcpIpError::Truncated)?;
    let b2 = *slice.get(2).ok_or(TcpIpError::Truncated)?;
    let b3 = *slice.get(3).ok_or(TcpIpError::Truncated)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

pub(crate) fn read_mac(buf: &[u8], offset: usize) -> Result<MacAddr, TcpIpError> {
    let end = offset.checked_add(6).ok_or(TcpIpError::Overflow)?;
    let slice = buf.get(offset..end).ok_or(TcpIpError::Truncated)?;
    let mut out = [0u8; 6];
    out.copy_from_slice(slice);
    Ok(MacAddr(out))
}

pub(crate) fn read_ipv4(buf: &[u8], offset: usize) -> Result<Ipv4Addr, TcpIpError> {
    let end = offset.checked_add(4).ok_or(TcpIpError::Overflow)?;
    let slice = buf.get(offset..end).ok_or(TcpIpError::Truncated)?;
    let mut out = [0u8; 4];
    out.copy_from_slice(slice);
    Ok(Ipv4Addr(out))
}

pub(crate) fn write_bytes(out: &mut [u8], offset: usize, src: &[u8]) -> Result<(), TcpIpError> {
    let end = offset.checked_add(src.len()).ok_or(TcpIpError::Overflow)?;
    let dst = out.get_mut(offset..end).ok_or(TcpIpError::BufferTooSmall)?;
    dst.copy_from_slice(src);
    Ok(())
}

// ---------------------------------------------------------------------------
// RFC 1071 Internet Checksum (backed by `ferrux::checksum`)
// ---------------------------------------------------------------------------

/// Computes the RFC 1071 one's-complement internet checksum over `data` using [`ferrux::checksum`].
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    u16::from_be_bytes(ip_compute_csum(data).to_le_bytes())
}

/// Computes the transport-layer checksum with an IPv4 pseudo-header (UDP/TCP) using [`ferrux::checksum`].
#[must_use]
pub fn pseudo_header_checksum(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    segment_len: u16,
    segment: &[u8],
) -> u16 {
    let [s0, s1, s2, s3] = *src.as_bytes();
    let [d0, d1, d2, d3] = *dst.as_bytes();
    let [l0, l1] = segment_len.to_be_bytes();
    let pseudo = [s0, s1, s2, s3, d0, d1, d2, d3, 0, proto, l0, l1];
    let sum = csum_partial(segment, csum_partial(&pseudo, 0));
    u16::from_be_bytes(csum_fold(sum).to_le_bytes())
}

#[cfg(kani)]
mod kani_proofs {
    use ferrux_types::LogicalTick;

    use super::*;

    #[kani::proof]
    fn proof_eth_header_parse_encode_roundtrip() {
        let buf: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let Some(slice) = buf.get(..len) else {
            return;
        };

        let res = EthHeader::parse(slice);
        if len < ETH_HDR_LEN {
            kani::assert(
                res == Err(TcpIpError::Truncated),
                "short Ethernet frame must return Truncated",
            );
            return;
        }
        if let Ok((hdr, payload)) = res {
            kani::assert(
                payload.len() == len.saturating_sub(ETH_HDR_LEN),
                "payload length must equal input length minus ETH_HDR_LEN",
            );
            let mut out = [0u8; ETH_HDR_LEN];
            let enc_res = hdr.encode(&mut out);
            kani::assert(
                enc_res == Ok(ETH_HDR_LEN),
                "encode must write ETH_HDR_LEN bytes",
            );
            let reparsed = EthHeader::parse(&out);
            kani::assert(
                reparsed == Ok((hdr, [].as_slice())),
                "re-parsing encoded Ethernet header must round-trip",
            );
        } else {
            kani::assert(false, "full-length Ethernet frame must parse");
        }
    }

    #[kani::proof]
    fn proof_ipv4_header_parse_bounds_and_checksum() {
        let buf: [u8; 32] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let Some(slice) = buf.get(..len) else {
            return;
        };

        let res = Ipv4Header::parse(slice);
        if len < IPV4_MIN_HDR_LEN {
            kani::assert(
                res == Err(TcpIpError::Truncated),
                "short IPv4 buffer must return Truncated",
            );
            return;
        }
        if let Ok((hdr, payload)) = res {
            let hlen = hdr.header_len();
            let total = usize::from(hdr.total_len);
            kani::assert(hdr.version == IPV4_VERSION, "parsed version must be IPv4");
            kani::assert(hlen >= IPV4_MIN_HDR_LEN, "header len must be >= 20");
            kani::assert(total <= len, "total_len must not exceed buffer length");
            kani::assert(
                hlen.saturating_add(payload.len()) == total,
                "header + payload length must equal total_len",
            );
            if let Some(hdr_bytes) = slice.get(..hlen) {
                kani::assert(
                    internet_checksum(hdr_bytes) == 0,
                    "parsed IPv4 header must have valid RFC 1071 checksum",
                );
            }
        }
    }

    #[kani::proof]
    fn proof_arp_cache_insert_remove_invariants() {
        let mut cache: ArpCache<3> = ArpCache::new();
        let ips: [u8; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
        let ops: [u8; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
        let ticks: [u64; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
        let mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);

        let mut i = 0usize;
        while i < 4 {
            let (Some(&ip_b), Some(&op), Some(&tick)) = (ips.get(i), ops.get(i), ticks.get(i))
            else {
                break;
            };
            let ip = Ipv4Addr([10, 0, 0, ip_b & 3]);
            match op % 3 {
                0 => {
                    let _ = cache.insert(ip, mac, LogicalTick(tick));
                }
                1 => {
                    let _ = cache.remove(ip);
                }
                _ => {
                    let _ = cache.prune_older_than(LogicalTick(tick));
                }
            }
            kani::assert(
                cache.len() <= cache.capacity(),
                "cache len must not exceed capacity",
            );
            kani::assert(
                cache.verify_invariants().is_ok(),
                "cache invariants must hold after every operation",
            );
            i = i.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod kani_invariant_tests {
    use ferrux_types::LogicalTick;

    use super::*;

    #[test]
    fn eth_header_parse_encode_roundtrip() {
        let short = [0u8; 13];
        assert_eq!(EthHeader::parse(&short), Err(TcpIpError::Truncated));

        let hdr = EthHeader {
            dst: MacAddr([0xff; 6]),
            src: MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            ethertype: ETH_TYPE_IPV4,
        };
        let mut frame = [0u8; 20];
        assert_eq!(hdr.encode(&mut frame), Ok(ETH_HDR_LEN));
        let res = EthHeader::parse(&frame);
        assert!(res.is_ok());
        if let Ok((parsed, payload)) = res {
            assert_eq!(parsed, hdr);
            assert_eq!(payload.len(), 6);
        }
    }

    #[test]
    fn ipv4_header_parse_bounds_and_checksum() {
        let short = [0u8; 19];
        assert_eq!(Ipv4Header::parse(&short), Err(TcpIpError::Truncated));

        let Ok(hdr) = Ipv4Header::new(
            Ipv4Addr([10, 0, 0, 1]),
            Ipv4Addr([10, 0, 0, 2]),
            IP_PROTO_UDP,
            8,
            42,
            64,
        ) else {
            return;
        };
        let mut pkt = [0u8; 28];
        assert_eq!(hdr.encode(&mut pkt), Ok(IPV4_MIN_HDR_LEN));
        if let Ok((parsed, payload)) = Ipv4Header::parse(&pkt) {
            assert_eq!(parsed.version, IPV4_VERSION);
            assert_eq!(parsed.header_len(), IPV4_MIN_HDR_LEN);
            assert_eq!(payload.len(), 8);
            if let Some(hdr_bytes) = pkt.get(..IPV4_MIN_HDR_LEN) {
                assert_eq!(internet_checksum(hdr_bytes), 0);
            }
        }
        // Corrupt checksum byte
        if let Some(b) = pkt.get_mut(10) {
            *b ^= 0xff;
        }
        assert_eq!(Ipv4Header::parse(&pkt), Err(TcpIpError::InvalidChecksum));
    }

    #[test]
    fn arp_cache_eviction_and_invariants() {
        let mut cache: ArpCache<3> = ArpCache::new();
        let mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        for i in 0u8..5 {
            let ip = Ipv4Addr([10, 0, 0, i]);
            assert!(cache.insert(ip, mac, LogicalTick(u64::from(i))).is_ok());
            assert!(cache.len() <= cache.capacity());
            assert_eq!(cache.verify_invariants(), Ok(()));
        }
        assert_eq!(cache.prune_older_than(LogicalTick(4)), 2);
        assert_eq!(cache.verify_invariants(), Ok(()));
        let _ = cache.remove(Ipv4Addr([10, 0, 0, 4]));
        assert_eq!(cache.verify_invariants(), Ok(()));
    }
}
