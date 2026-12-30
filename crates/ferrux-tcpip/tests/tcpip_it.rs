use ferrux_tcpip::{
    ARP_OP_REPLY, ARP_OP_REQUEST, ARP_PACKET_LEN, ArpCache, ArpPacket, ETH_HDR_LEN, ETH_TYPE_ARP,
    ETH_TYPE_IPV4, EthHeader, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_HDR_LEN, IP_PROTO_ICMP,
    IP_PROTO_TCP, IP_PROTO_UDP, IPV4_MIN_HDR_LEN, IcmpEcho, Ipv4Addr, Ipv4Header, MacAddr,
    TCP_ACK, TCP_FIN, TCP_MIN_HDR_LEN, TCP_SYN, TcpEndpoint, TcpHeader, TcpIpError, TcpIpStack,
    TcpState, UDP_HDR_LEN, UdpHeader, internet_checksum,
};
use ferrux_types::{DeterministicHasher, LogicalTick};

const MAC_A: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
const MAC_B: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
const IP_A: Ipv4Addr = Ipv4Addr([10, 0, 0, 1]);
const IP_B: Ipv4Addr = Ipv4Addr([10, 0, 0, 2]);

#[test]
fn ethernet_roundtrip_and_truncation() {
    let hdr = EthHeader {
        dst: MAC_A,
        src: MAC_B,
        ethertype: ETH_TYPE_IPV4,
    };
    let mut buf = [0u8; 32];
    let n = hdr.encode(&mut buf).expect("encode eth");
    assert_eq!(n, ETH_HDR_LEN);
    let (parsed, rest) = EthHeader::parse(&buf).expect("parse eth");
    assert_eq!(parsed, hdr);
    assert_eq!(rest.len(), 32usize.saturating_sub(ETH_HDR_LEN));
    assert_eq!(
        EthHeader::parse(buf.get(..4).expect("short")),
        Err(TcpIpError::Truncated)
    );
}

#[test]
fn rfc1071_checksum_known_vector_and_odd_len() {
    let hdr = [
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00,
        0x01, 0xc0, 0xa8, 0x00, 0xc7,
    ];
    let csum = internet_checksum(&hdr);
    assert_eq!(csum, 0xb861);

    let mut verify = hdr;
    let bytes = csum.to_be_bytes();
    if let Some(dst) = verify.get_mut(10..12) {
        dst.copy_from_slice(&bytes);
    }
    assert_eq!(internet_checksum(&verify), 0);

    let odd = [0x12, 0x34, 0x56];
    let _ = internet_checksum(&odd);
}

#[test]
fn arp_cache_update_evict_and_prune() {
    let mut cache: ArpCache<2> = ArpCache::new();
    cache.insert(IP_A, MAC_A, LogicalTick(10)).expect("ins A");
    cache.insert(IP_B, MAC_B, LogicalTick(20)).expect("ins B");
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.lookup(IP_A), Some(MAC_A));
    assert_eq!(cache.verify_invariants(), Ok(()));

    let ip_c = Ipv4Addr([10, 0, 0, 3]);
    let mac_c = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);
    cache.insert(ip_c, mac_c, LogicalTick(30)).expect("ins C");
    assert_eq!(cache.lookup(IP_A), None);
    assert_eq!(cache.lookup(IP_B), Some(MAC_B));
    assert_eq!(cache.lookup(ip_c), Some(mac_c));
    assert_eq!(cache.verify_invariants(), Ok(()));

    let pruned = cache.prune_older_than(LogicalTick(25));
    assert_eq!(pruned, 1);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.verify_invariants(), Ok(()));
}

#[test]
fn arp_request_generates_reply_and_learns_sender() {
    let mut stack: TcpIpStack<4, 256> = TcpIpStack::new(MAC_A, IP_A, 1000);
    let mut rx = [0u8; ETH_HDR_LEN + ARP_PACKET_LEN];
    EthHeader {
        dst: MacAddr::BROADCAST,
        src: MAC_B,
        ethertype: ETH_TYPE_ARP,
    }
    .encode(&mut rx)
    .expect("eth");
    ArpPacket {
        operation: ARP_OP_REQUEST,
        sender_mac: MAC_B,
        sender_ip: IP_B,
        target_mac: MacAddr::ZERO,
        target_ip: IP_A,
    }
    .encode(rx.get_mut(ETH_HDR_LEN..).expect("arp slice"))
    .expect("arp");

    let mut tx = [0u8; 128];
    let reply_len = stack
        .process_frame(&rx, LogicalTick(5), &mut tx)
        .expect("process")
        .expect("reply");
    assert_eq!(reply_len, ETH_HDR_LEN.saturating_add(ARP_PACKET_LEN));

    let (eth, rest) = EthHeader::parse(tx.get(..reply_len).expect("tx")).expect("parse eth");
    assert_eq!(eth.dst, MAC_B);
    assert_eq!(eth.src, MAC_A);
    assert_eq!(eth.ethertype, ETH_TYPE_ARP);

    let arp = ArpPacket::parse(rest).expect("parse arp");
    assert_eq!(arp.operation, ARP_OP_REPLY);
    assert_eq!(arp.sender_mac, MAC_A);
    assert_eq!(arp.sender_ip, IP_A);
    assert_eq!(arp.target_mac, MAC_B);
    assert_eq!(arp.target_ip, IP_B);
    assert_eq!(stack.arp.lookup(IP_B), Some(MAC_B));
    assert_eq!(stack.verify_invariants(), Ok(()));
}

#[test]
fn icmp_echo_request_produces_valid_reply() {
    let mut stack: TcpIpStack<4, 256> = TcpIpStack::new(MAC_A, IP_A, 2000);
    let payload = b"ferrux-ping";
    let mut rx = [0u8; ETH_HDR_LEN + IPV4_MIN_HDR_LEN + ICMP_HDR_LEN + 11];
    EthHeader {
        dst: MAC_A,
        src: MAC_B,
        ethertype: ETH_TYPE_IPV4,
    }
    .encode(&mut rx)
    .expect("eth");
    Ipv4Header::new(
        IP_B,
        IP_A,
        IP_PROTO_ICMP,
        ICMP_HDR_LEN.saturating_add(payload.len()),
        7,
        64,
    )
    .expect("ip")
    .encode(rx.get_mut(ETH_HDR_LEN..).expect("ip slice"))
    .expect("enc ip");
    IcmpEcho {
        msg_type: ICMP_ECHO_REQUEST,
        code: 0,
        checksum: 0,
        id: 0x1234,
        seq: 1,
    }
    .encode(
        payload,
        rx.get_mut(ETH_HDR_LEN.saturating_add(IPV4_MIN_HDR_LEN)..)
            .expect("icmp slice"),
    )
    .expect("enc icmp");

    let mut tx = [0u8; 256];
    let reply_len = stack
        .process_frame(&rx, LogicalTick(10), &mut tx)
        .expect("process")
        .expect("reply");

    let (eth, ip_slice) = EthHeader::parse(tx.get(..reply_len).expect("tx")).expect("eth");
    assert_eq!(eth.dst, MAC_B);
    let (ip, icmp_slice) = Ipv4Header::parse(ip_slice).expect("ip");
    assert_eq!(ip.src, IP_A);
    assert_eq!(ip.dst, IP_B);
    let (icmp, echo_data) = IcmpEcho::parse(icmp_slice).expect("icmp");
    assert_eq!(icmp.msg_type, ICMP_ECHO_REPLY);
    assert_eq!(icmp.id, 0x1234);
    assert_eq!(icmp.seq, 1);
    assert_eq!(echo_data, payload);
    assert_eq!(stack.stats.icmp_replies, 1);
}

#[test]
fn udp_roundtrip_and_bad_checksum_rejected() {
    let payload = b"hello-udp";
    let mut buf = [0u8; 64];
    let n = UdpHeader::encode(IP_A, IP_B, 5000, 5001, payload, &mut buf).expect("enc udp");
    let (hdr, data) = UdpHeader::parse(IP_A, IP_B, buf.get(..n).expect("udp")).expect("parse udp");
    assert_eq!(hdr.src_port, 5000);
    assert_eq!(hdr.dst_port, 5001);
    assert_eq!(data, payload);

    let last = buf.get_mut(n.saturating_sub(1)).expect("last byte");
    *last ^= 0x01;
    assert_eq!(
        UdpHeader::parse(IP_A, IP_B, buf.get(..n).expect("udp")),
        Err(TcpIpError::InvalidChecksum)
    );
}

#[test]
fn tcp_handshake_data_and_close_via_stack() {
    let mut server: TcpIpStack<4, 128> = TcpIpStack::new(MAC_A, IP_A, 5000);
    server.tcp.listen(8080, LogicalTick(1)).expect("listen");

    let mut client: TcpEndpoint<128> = TcpEndpoint::new(IP_B, 1000);
    let syn = client
        .connect(40000, IP_A, 8080, LogicalTick(2))
        .expect("connect");

    let build_tcp_frame = |src_mac, dst_mac, src_ip, dst_ip, hdr: &TcpHeader, data: &[u8]| {
        let total = ETH_HDR_LEN
            .saturating_add(IPV4_MIN_HDR_LEN)
            .saturating_add(TCP_MIN_HDR_LEN)
            .saturating_add(data.len());
        let mut frame = vec![0u8; total];
        EthHeader {
            dst: dst_mac,
            src: src_mac,
            ethertype: ETH_TYPE_IPV4,
        }
        .encode(&mut frame)
        .expect("eth");
        Ipv4Header::new(
            src_ip,
            dst_ip,
            IP_PROTO_TCP,
            TCP_MIN_HDR_LEN.saturating_add(data.len()),
            1,
            64,
        )
        .expect("ip")
        .encode(frame.get_mut(ETH_HDR_LEN..).expect("ip slice"))
        .expect("enc ip");
        hdr.encode(
            src_ip,
            dst_ip,
            data,
            frame
                .get_mut(ETH_HDR_LEN.saturating_add(IPV4_MIN_HDR_LEN)..)
                .expect("tcp slice"),
        )
        .expect("enc tcp");
        frame
    };

    // 1. Client SYN -> Server replies SYN|ACK.
    let mut tx = [0u8; 256];
    let syn_frame = build_tcp_frame(MAC_B, MAC_A, IP_B, IP_A, &syn, &[]);
    let n = server
        .process_frame(&syn_frame, LogicalTick(3), &mut tx)
        .expect("syn")
        .expect("syn-ack");
    let (_, ip_s) = EthHeader::parse(tx.get(..n).expect("tx")).expect("eth");
    let (_, tcp_s) = Ipv4Header::parse(ip_s).expect("ip");
    let (syn_ack, _) = TcpHeader::parse(IP_A, IP_B, tcp_s).expect("tcp");
    assert!(syn_ack.has_flag(TCP_SYN) && syn_ack.has_flag(TCP_ACK));
    assert_eq!(server.tcp.state, TcpState::SynReceived);

    // 2. Client receives SYN|ACK -> replies ACK.
    let ack = client
        .on_segment(IP_A, &syn_ack, &[], LogicalTick(4))
        .expect("syn_ack")
        .expect("ack");
    assert_eq!(client.state, TcpState::Established);
    let ack_frame = build_tcp_frame(MAC_B, MAC_A, IP_B, IP_A, &ack, &[]);
    assert!(
        server
            .process_frame(&ack_frame, LogicalTick(5), &mut tx)
            .expect("ack")
            .is_none()
    );
    assert_eq!(server.tcp.state, TcpState::Established);

    // 3. Client sends data -> Server buffers and ACKs.
    let msg = b"hello tcp";
    let data_hdr = client.build_data_segment(msg).expect("data hdr");
    let data_frame = build_tcp_frame(MAC_B, MAC_A, IP_B, IP_A, &data_hdr, msg);
    let n = server
        .process_frame(&data_frame, LogicalTick(6), &mut tx)
        .expect("data")
        .expect("data ack");
    let (_, ip_s) = EthHeader::parse(tx.get(..n).expect("tx")).expect("eth");
    let (_, tcp_s) = Ipv4Header::parse(ip_s).expect("ip");
    let (data_ack, _) = TcpHeader::parse(IP_A, IP_B, tcp_s).expect("tcp");
    assert!(data_ack.has_flag(TCP_ACK));
    client
        .on_segment(IP_A, &data_ack, &[], LogicalTick(7))
        .expect("client data ack");

    let mut read_buf = [0u8; 32];
    let got = server.tcp.read_rx(&mut read_buf);
    assert_eq!(read_buf.get(..got).expect("rx"), msg);

    // 4. Client active close -> FIN -> Server CloseWait + ACK -> Server FIN -> Client TimeWait -> LastAck -> Closed.
    let fin = client
        .close(LogicalTick(8))
        .expect("client close")
        .expect("fin");
    assert_eq!(client.state, TcpState::FinWait1);
    let fin_frame = build_tcp_frame(MAC_B, MAC_A, IP_B, IP_A, &fin, &[]);
    let n = server
        .process_frame(&fin_frame, LogicalTick(9), &mut tx)
        .expect("fin")
        .expect("fin ack");
    assert_eq!(server.tcp.state, TcpState::CloseWait);
    let (_, ip_s) = EthHeader::parse(tx.get(..n).expect("tx")).expect("eth");
    let (_, tcp_s) = Ipv4Header::parse(ip_s).expect("ip");
    let (fin_ack, _) = TcpHeader::parse(IP_A, IP_B, tcp_s).expect("tcp");
    assert!(fin_ack.has_flag(TCP_ACK));
    client
        .on_segment(IP_A, &fin_ack, &[], LogicalTick(10))
        .expect("fin ack on client");
    assert_eq!(client.state, TcpState::FinWait2);

    let srv_fin = server
        .tcp
        .close(LogicalTick(11))
        .expect("server close")
        .expect("srv fin");
    assert_eq!(server.tcp.state, TcpState::LastAck);
    assert!(srv_fin.has_flag(TCP_FIN));
    let last_ack = client
        .on_segment(IP_A, &srv_fin, &[], LogicalTick(12))
        .expect("srv fin on client")
        .expect("last ack");
    assert_eq!(client.state, TcpState::TimeWait);
    assert!(client.poll_time_wait(LogicalTick(112), 100));
    assert_eq!(client.state, TcpState::Closed);

    let last_ack_frame = build_tcp_frame(MAC_B, MAC_A, IP_B, IP_A, &last_ack, &[]);
    assert!(
        server
            .process_frame(&last_ack_frame, LogicalTick(13), &mut tx)
            .expect("last ack")
            .is_none()
    );
    assert_eq!(server.tcp.state, TcpState::Closed);
    assert_eq!(server.verify_invariants(), Ok(()));
    assert_eq!(client.verify_invariants(), Ok(()));
}

#[test]
fn deterministic_state_hash_matches_across_replays() {
    let run = || {
        let mut s: TcpIpStack<4, 128> = TcpIpStack::new(MAC_A, IP_A, 99);
        let mut rx = [0u8; ETH_HDR_LEN + IPV4_MIN_HDR_LEN + UDP_HDR_LEN + 4];
        EthHeader {
            dst: MAC_A,
            src: MAC_B,
            ethertype: ETH_TYPE_IPV4,
        }
        .encode(&mut rx)
        .expect("eth");
        Ipv4Header::new(
            IP_B,
            IP_A,
            IP_PROTO_UDP,
            UDP_HDR_LEN.saturating_add(4),
            1,
            64,
        )
        .expect("ip")
        .encode(rx.get_mut(ETH_HDR_LEN..).expect("ip slice"))
        .expect("enc ip");
        UdpHeader::encode(
            IP_B,
            IP_A,
            1234,
            5678,
            b"ping",
            rx.get_mut(ETH_HDR_LEN.saturating_add(IPV4_MIN_HDR_LEN)..)
                .expect("udp slice"),
        )
        .expect("enc udp");
        let mut tx = [0u8; 64];
        let _ = s.process_frame(&rx, LogicalTick(42), &mut tx).expect("udp");
        let mut h = DeterministicHasher::new();
        s.hash_state(&mut h);
        h.finish()
    };
    assert_eq!(run(), run());
}
