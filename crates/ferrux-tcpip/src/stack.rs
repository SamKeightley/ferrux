//! Top-level deterministic Sans-IO TCP/IP stack core.

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

use crate::{
    ARP_OP_REPLY, ARP_OP_REQUEST, ArpCache, ArpPacket, ETH_HDR_LEN, ETH_TYPE_ARP, ETH_TYPE_IPV4,
    EthHeader, ICMP_ECHO_REQUEST, ICMP_HDR_LEN, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP,
    IPV4_MIN_HDR_LEN, IcmpEcho, Ipv4Addr, Ipv4Header, MacAddr, TCP_MIN_HDR_LEN, TcpEndpoint,
    TcpHeader, TcpIpError, UdpHeader,
};

/// Deterministic packet processing counters.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct StackStats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub arp_handled: u64,
    pub icmp_replies: u64,
    pub udp_rx: u64,
    pub tcp_rx: u64,
    pub dropped: u64,
}

/// Minimal Sans-IO TCP/IP stack core tying Ethernet II, ARP, IPv4, ICMP, UDP, and TCP together.
#[derive(Debug, Clone)]
pub struct TcpIpStack<const ARP_CAP: usize, const RX_CAP: usize> {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    next_ip_id: u16,
    pub arp: ArpCache<ARP_CAP>,
    pub tcp: TcpEndpoint<RX_CAP>,
    pub stats: StackStats,
}

impl<const ARP_CAP: usize, const RX_CAP: usize> TcpIpStack<ARP_CAP, RX_CAP> {
    #[must_use]
    pub const fn new(mac: MacAddr, ip: Ipv4Addr, tcp_iss: u32) -> Self {
        Self {
            mac,
            ip,
            next_ip_id: 1,
            arp: ArpCache::new(),
            tcp: TcpEndpoint::new(ip, tcp_iss),
            stats: StackStats {
                rx_frames: 0,
                tx_frames: 0,
                arp_handled: 0,
                icmp_replies: 0,
                udp_rx: 0,
                tcp_rx: 0,
                dropped: 0,
            },
        }
    }

    fn alloc_ip_id(&mut self) -> u16 {
        let id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        id
    }

    /// Processes a single incoming Ethernet II frame.
    /// Returns `Ok(Some(len))` when a reply frame was written into `tx_buf`.
    pub fn process_frame(
        &mut self,
        frame: &[u8],
        now: LogicalTick,
        tx_buf: &mut [u8],
    ) -> Result<Option<usize>, TcpIpError> {
        self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);
        let (eth, payload) = match EthHeader::parse(frame) {
            Ok(v) => v,
            Err(e) => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                return Err(e);
            }
        };
        if eth.dst != self.mac && !eth.dst.is_broadcast() {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(None);
        }
        match eth.ethertype {
            ETH_TYPE_ARP => self.handle_arp(eth, payload, now, tx_buf),
            ETH_TYPE_IPV4 => self.handle_ipv4(eth, payload, now, tx_buf),
            _ => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                Err(TcpIpError::InvalidEtherType)
            }
        }
    }

    fn handle_arp(
        &mut self,
        eth: EthHeader,
        payload: &[u8],
        now: LogicalTick,
        tx_buf: &mut [u8],
    ) -> Result<Option<usize>, TcpIpError> {
        let arp = match ArpPacket::parse(payload) {
            Ok(pkt) => pkt,
            Err(e) => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                return Err(e);
            }
        };
        if arp.sender_ip == self.ip {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(None);
        }
        self.arp.insert(arp.sender_ip, arp.sender_mac, now)?;
        self.stats.arp_handled = self.stats.arp_handled.saturating_add(1);

        if arp.operation == ARP_OP_REQUEST && arp.target_ip == self.ip {
            let reply_eth = EthHeader {
                dst: eth.src,
                src: self.mac,
                ethertype: ETH_TYPE_ARP,
            };
            let reply_arp = ArpPacket {
                operation: ARP_OP_REPLY,
                sender_mac: self.mac,
                sender_ip: self.ip,
                target_mac: arp.sender_mac,
                target_ip: arp.sender_ip,
            };
            let eth_len = reply_eth.encode(tx_buf)?;
            let arp_out = tx_buf
                .get_mut(eth_len..)
                .ok_or(TcpIpError::BufferTooSmall)?;
            let arp_len = reply_arp.encode(arp_out)?;
            self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
            return Ok(Some(eth_len.saturating_add(arp_len)));
        }
        Ok(None)
    }

    fn handle_ipv4(
        &mut self,
        eth: EthHeader,
        payload: &[u8],
        now: LogicalTick,
        tx_buf: &mut [u8],
    ) -> Result<Option<usize>, TcpIpError> {
        let (ip_hdr, l4_payload) = Ipv4Header::parse(payload)?;
        if ip_hdr.is_fragmented() {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(None);
        }
        if ip_hdr.dst != self.ip && !ip_hdr.dst.is_broadcast() {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(None);
        }
        match ip_hdr.protocol {
            IP_PROTO_ICMP => {
                let (icmp, echo_data) = IcmpEcho::parse(l4_payload)?;
                if icmp.msg_type != ICMP_ECHO_REQUEST {
                    return Ok(None);
                }
                if ip_hdr.dst.is_broadcast()
                    || eth.dst.is_broadcast()
                    || ip_hdr.dst.is_multicast()
                    || ip_hdr.src == Ipv4Addr::UNSPECIFIED
                    || ip_hdr.src.is_broadcast()
                    || ip_hdr.src.is_multicast()
                {
                    self.stats.dropped = self.stats.dropped.saturating_add(1);
                    return Ok(None);
                }
                let reply_icmp = icmp.reply_for_request()?;
                let reply_len = ICMP_HDR_LEN
                    .checked_add(echo_data.len())
                    .ok_or(TcpIpError::Overflow)?;
                let total_len = ETH_HDR_LEN
                    .checked_add(IPV4_MIN_HDR_LEN)
                    .and_then(|v| v.checked_add(reply_len))
                    .ok_or(TcpIpError::Overflow)?;
                if tx_buf.len() < total_len {
                    return Err(TcpIpError::BufferTooSmall);
                }
                let reply_eth = EthHeader {
                    dst: eth.src,
                    src: self.mac,
                    ethertype: ETH_TYPE_IPV4,
                };
                let ip_id = self.alloc_ip_id();
                let reply_ip =
                    Ipv4Header::new(self.ip, ip_hdr.src, IP_PROTO_ICMP, reply_len, ip_id, 64)?;
                let off0 = reply_eth.encode(tx_buf)?;
                let off1 =
                    reply_ip.encode(tx_buf.get_mut(off0..).ok_or(TcpIpError::BufferTooSmall)?)?;
                let l4_out = tx_buf
                    .get_mut(off0.saturating_add(off1)..)
                    .ok_or(TcpIpError::BufferTooSmall)?;
                let off2 = reply_icmp.encode(echo_data, l4_out)?;
                self.stats.icmp_replies = self.stats.icmp_replies.saturating_add(1);
                self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
                Ok(Some(off0.saturating_add(off1).saturating_add(off2)))
            }
            IP_PROTO_UDP => {
                let _ = UdpHeader::parse(ip_hdr.src, ip_hdr.dst, l4_payload)?;
                self.stats.udp_rx = self.stats.udp_rx.saturating_add(1);
                Ok(None)
            }
            IP_PROTO_TCP => {
                let (tcp_hdr, tcp_data) = TcpHeader::parse(ip_hdr.src, ip_hdr.dst, l4_payload)?;
                self.stats.tcp_rx = self.stats.tcp_rx.saturating_add(1);
                if let Some(reply_tcp) = self.tcp.on_segment(ip_hdr.src, &tcp_hdr, tcp_data, now)? {
                    let reply_eth = EthHeader {
                        dst: eth.src,
                        src: self.mac,
                        ethertype: ETH_TYPE_IPV4,
                    };
                    let ip_id = self.alloc_ip_id();
                    let reply_ip = Ipv4Header::new(
                        self.ip,
                        ip_hdr.src,
                        IP_PROTO_TCP,
                        TCP_MIN_HDR_LEN,
                        ip_id,
                        64,
                    )?;
                    let off0 = reply_eth.encode(tx_buf)?;
                    let off1 = reply_ip
                        .encode(tx_buf.get_mut(off0..).ok_or(TcpIpError::BufferTooSmall)?)?;
                    let l4_out = tx_buf
                        .get_mut(off0.saturating_add(off1)..)
                        .ok_or(TcpIpError::BufferTooSmall)?;
                    let off2 = reply_tcp.encode(self.ip, ip_hdr.src, &[], l4_out)?;
                    self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
                    return Ok(Some(off0.saturating_add(off1).saturating_add(off2)));
                }
                Ok(None)
            }
            _ => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                Err(TcpIpError::InvalidProtocol)
            }
        }
    }

    /// Verifies invariants across all stack subcomponents.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.arp.verify_invariants()?;
        self.tcp.verify_invariants()?;
        if self.tcp.local_ip != self.ip {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the complete canonical stack state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(self.mac.as_bytes());
        hasher.write_bytes(self.ip.as_bytes());
        hasher.write_u32(u32::from(self.next_ip_id));
        self.arp.hash_state(hasher);
        self.tcp.hash_state(hasher);
        hasher.write_u64(self.stats.rx_frames);
        hasher.write_u64(self.stats.tx_frames);
        hasher.write_u64(self.stats.arp_handled);
        hasher.write_u64(self.stats.icmp_replies);
        hasher.write_u64(self.stats.udp_rx);
        hasher.write_u64(self.stats.tcp_rx);
        hasher.write_u64(self.stats.dropped);
    }
}
