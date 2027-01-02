// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_tcpip::{
    ARP_OP_REQUEST, ARP_PACKET_LEN, ArpPacket, ETH_HDR_LEN, ETH_TYPE_ARP, ETH_TYPE_IPV4, EthHeader,
    ICMP_ECHO_REQUEST, ICMP_HDR_LEN, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, IPV4_MIN_HDR_LEN,
    IcmpEcho, Ipv4Addr, Ipv4Header, MacAddr, TCP_ACK, TCP_MIN_HDR_LEN, TCP_RST, TCP_SYN, TcpHeader,
    TcpIpStack, UDP_HDR_LEN, UdpHeader,
};
use ferrux_types::LogicalTick;

const CASES: usize = 500;
const LOCAL_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
const PEER_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
const LOCAL_IP: Ipv4Addr = Ipv4Addr([10, 0, 0, 1]);
const PEER_IP: Ipv4Addr = Ipv4Addr([10, 0, 0, 2]);

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        let val = self.next_u64();
        let b = u64::try_from(bound).unwrap_or(u64::MAX);
        let rem = val.checked_rem(b).unwrap_or(0);
        usize::try_from(rem).unwrap_or(0)
    }

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }
}

fn build_seed_frames() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();

    // 1. Valid ARP request
    let mut arp = vec![0u8; ETH_HDR_LEN.saturating_add(ARP_PACKET_LEN)];
    let _ = EthHeader {
        dst: MacAddr::BROADCAST,
        src: PEER_MAC,
        ethertype: ETH_TYPE_ARP,
    }
    .encode(&mut arp);
    if let Some(body) = arp.get_mut(ETH_HDR_LEN..) {
        let _ = ArpPacket {
            operation: ARP_OP_REQUEST,
            sender_mac: PEER_MAC,
            sender_ip: PEER_IP,
            target_mac: MacAddr::ZERO,
            target_ip: LOCAL_IP,
        }
        .encode(body);
    }
    seeds.push(arp);

    // 2. Valid ICMP Echo Request
    let payload = b"adversarial-ping";
    let mut icmp = vec![
        0u8;
        ETH_HDR_LEN
            .saturating_add(IPV4_MIN_HDR_LEN)
            .saturating_add(ICMP_HDR_LEN)
            .saturating_add(payload.len())
    ];
    let _ = EthHeader {
        dst: LOCAL_MAC,
        src: PEER_MAC,
        ethertype: ETH_TYPE_IPV4,
    }
    .encode(&mut icmp);
    if let Ok(ip) = Ipv4Header::new(
        PEER_IP,
        LOCAL_IP,
        IP_PROTO_ICMP,
        ICMP_HDR_LEN.saturating_add(payload.len()),
        1,
        64,
    ) && let Some(s) = icmp.get_mut(ETH_HDR_LEN..)
    {
        let _ = ip.encode(s);
    }
    if let Some(s) = icmp.get_mut(ETH_HDR_LEN.saturating_add(IPV4_MIN_HDR_LEN)..) {
        let _ = IcmpEcho {
            msg_type: ICMP_ECHO_REQUEST,
            code: 0,
            checksum: 0,
            id: 0x040B,
            seq: 1,
        }
        .encode(payload, s);
    }
    seeds.push(icmp);

    // 3. Valid UDP datagram
    let udp_data = b"udp-fuzz-seed";
    let mut udp = vec![
        0u8;
        ETH_HDR_LEN
            .saturating_add(IPV4_MIN_HDR_LEN)
            .saturating_add(UDP_HDR_LEN)
            .saturating_add(udp_data.len())
    ];
    let _ = EthHeader {
        dst: LOCAL_MAC,
        src: PEER_MAC,
        ethertype: ETH_TYPE_IPV4,
    }
    .encode(&mut udp);
    if let Ok(ip) = Ipv4Header::new(
        PEER_IP,
        LOCAL_IP,
        IP_PROTO_UDP,
        UDP_HDR_LEN.saturating_add(udp_data.len()),
        2,
        64,
    ) && let Some(s) = udp.get_mut(ETH_HDR_LEN..)
    {
        let _ = ip.encode(s);
    }
    if let Some(s) = udp.get_mut(ETH_HDR_LEN.saturating_add(IPV4_MIN_HDR_LEN)..) {
        let _ = UdpHeader::encode(PEER_IP, LOCAL_IP, 12345, 8080, udp_data, s);
    }
    seeds.push(udp);

    // 4. Valid TCP SYN and RST/ACK frames
    for flags in [TCP_SYN, TCP_ACK, TCP_RST] {
        let mut tcp = vec![
            0u8;
            ETH_HDR_LEN
                .saturating_add(IPV4_MIN_HDR_LEN)
                .saturating_add(TCP_MIN_HDR_LEN)
        ];
        let _ = EthHeader {
            dst: LOCAL_MAC,
            src: PEER_MAC,
            ethertype: ETH_TYPE_IPV4,
        }
        .encode(&mut tcp);
        if let Ok(ip) = Ipv4Header::new(PEER_IP, LOCAL_IP, IP_PROTO_TCP, TCP_MIN_HDR_LEN, 3, 64)
            && let Some(s) = tcp.get_mut(ETH_HDR_LEN..)
        {
            let _ = ip.encode(s);
        }
        let hdr = TcpHeader::new(40000, 8080, 1000, 0, flags, 256);
        if let Some(s) = tcp.get_mut(ETH_HDR_LEN.saturating_add(IPV4_MIN_HDR_LEN)..) {
            let _ = hdr.encode(PEER_IP, LOCAL_IP, &[], s);
        }
        seeds.push(tcp);
    }

    seeds
}

#[test]
fn adversarial_malformed_frames_preserve_tcpip_stack_invariants() {
    let seeds = build_seed_frames();
    let mut stack: TcpIpStack<8, 256> = TcpIpStack::new(LOCAL_MAC, LOCAL_IP, 5000);
    assert!(stack.tcp.listen(8080, LogicalTick(1)).is_ok());

    let mut rng = XorShift64::new(0x7C91_9000_0000_4B03);
    let mut tx_buf = [0u8; 512];

    for case in 0..CASES {
        let mut frame = if (case & 7) == 7 {
            let len = rng.next_usize(256);
            let mut raw = Vec::with_capacity(len);
            for _ in 0..len {
                raw.push(rng.next_byte());
            }
            raw
        } else {
            let idx = rng.next_usize(seeds.len());
            let mut v = seeds.get(idx).cloned().unwrap_or_default();
            match case & 3 {
                0 => {
                    // Mutate 1..=6 bytes (sometimes keeping Eth dst intact so L3/L4 is reached).
                    let flips = rng.next_usize(6).saturating_add(1);
                    for _ in 0..flips {
                        if v.is_empty() {
                            break;
                        }
                        let off = if (rng.next_u64() & 1) == 0 && v.len() > ETH_HDR_LEN {
                            ETH_HDR_LEN
                                .saturating_add(rng.next_usize(v.len().saturating_sub(ETH_HDR_LEN)))
                        } else {
                            rng.next_usize(v.len())
                        };
                        if let Some(slot) = v.get_mut(off) {
                            *slot ^= rng.next_byte();
                        }
                    }
                }
                1 => {
                    // Truncate at arbitrary boundary.
                    let cut = rng.next_usize(v.len().saturating_add(1));
                    v.truncate(cut);
                }
                2 => {
                    // Append trailing bytes.
                    let extra = rng.next_usize(64).saturating_add(1);
                    for _ in 0..extra {
                        v.push(rng.next_byte());
                    }
                }
                _ => {
                    // Inject 0x00 / 0xFF boundary values into header fields.
                    let flips = rng.next_usize(4).saturating_add(1);
                    for _ in 0..flips {
                        if v.is_empty() {
                            break;
                        }
                        let off = rng.next_usize(v.len());
                        if let Some(slot) = v.get_mut(off) {
                            *slot = if (rng.next_u64() & 1) == 0 {
                                0x00
                            } else {
                                0xFF
                            };
                        }
                    }
                }
            }
            v
        };

        let tick = LogicalTick(u64::try_from(case).unwrap_or(0).saturating_add(10));
        // Exercise stack ingress with both normal and tiny tx buffers.
        if (case & 31) == 0 {
            let mut tiny_tx = [0u8; 8];
            let _ = stack.process_frame(&frame, tick, &mut tiny_tx);
        } else {
            let _ = stack.process_frame(&frame, tick, &mut tx_buf);
        }

        // Also fuzz individual protocol layer parsers directly.
        let _ = EthHeader::parse(&frame);
        let _ = ArpPacket::parse(&frame);
        let _ = Ipv4Header::parse(&frame);
        let _ = IcmpEcho::parse(&frame);
        let _ = UdpHeader::parse(PEER_IP, LOCAL_IP, &frame);
        let _ = TcpHeader::parse(PEER_IP, LOCAL_IP, &frame);

        if (case & 31) == 31 {
            assert_eq!(stack.verify_invariants(), Ok(()));
        }
        frame.clear();
    }

    assert_eq!(stack.verify_invariants(), Ok(()));
}
