use ferrux_types::Errno;
use ferrux_vrrp::{
    VRRP_HEADER_LEN, VRRP_IP_PROTO, VRRP_TYPE_ADVERTISEMENT, VRRP_VERSION_V3, VrrpHeader,
    vrrp_checksum_v4, vrrp_checksum_v6,
};

#[test]
fn vrrp_v4_header_round_trip_and_checksum() {
    let src_ip = [192, 0, 2, 1];
    let dst_ip = [224, 0, 0, 18]; // All-VRRP-Routers IPv4 multicast
    let virt_ips = [192, 0, 2, 10, 192, 0, 2, 11];

    let mut pkt = [0u8; VRRP_HEADER_LEN + 8];
    let hdr = VrrpHeader {
        version: VRRP_VERSION_V3,
        packet_type: VRRP_TYPE_ADVERTISEMENT,
        vrid: 42,
        priority: 100,
        count_ip_addrs: 2,
        max_adver_int_cs: 100, // 1.00 second
        checksum: 0,
    };

    let written = hdr.encode_vrrp(&mut pkt).ok();
    assert_eq!(written, Some(VRRP_HEADER_LEN));
    if let Some(tail) = pkt.get_mut(VRRP_HEADER_LEN..) {
        tail.copy_from_slice(&virt_ips);
    }

    let csum = vrrp_checksum_v4(src_ip, dst_ip, &pkt);
    assert_ne!(csum, 0);

    // Re-encode header with computed checksum and verify recomputation matches.
    let hdr_with_csum = VrrpHeader {
        checksum: csum,
        ..hdr
    };
    let written2 = hdr_with_csum.encode_vrrp(&mut pkt).ok();
    assert_eq!(written2, Some(VRRP_HEADER_LEN));
    assert_eq!(vrrp_checksum_v4(src_ip, dst_ip, &pkt), csum);

    // Full pseudo-header + packet checksum including the stored checksum must fold to 0.
    let (parsed, rest) = match VrrpHeader::parse_vrrp(&pkt) {
        Ok(v) => v,
        Err(_) => unreachable!("valid VRRPv3 IPv4 packet must parse"),
    };
    assert_eq!(parsed, hdr_with_csum);
    assert_eq!(rest, &virt_ips);

    // Verify RFC 5798 ones'-complement check: sum over pseudo-header + full packet (with checksum) == 0xFFFF.
    let mut sum = 0u32;
    let pkt_len = (pkt.len() as u16).to_be_bytes();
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
        pkt_len[0],
        pkt_len[1],
    ];
    for &[hi, lo] in pseudo.as_chunks::<2>().0 {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([hi, lo])));
    }
    for &[hi, lo] in pkt.as_chunks::<2>().0 {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([hi, lo])));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF).wrapping_add(sum >> 16);
    }
    assert_eq!((sum & 0xFFFF) as u16, 0xFFFF);
}

#[test]
fn vrrp_v6_header_round_trip_and_checksum() {
    let src_ip: [u8; 16] = [
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ];
    let dst_ip: [u8; 16] = [
        0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x12,
    ];
    let virt_ip6: [u8; 16] = [
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0a,
    ];

    let mut pkt = [0u8; VRRP_HEADER_LEN + 16];
    let hdr = VrrpHeader {
        version: VRRP_VERSION_V3,
        packet_type: VRRP_TYPE_ADVERTISEMENT,
        vrid: 1,
        priority: 255,
        count_ip_addrs: 1,
        max_adver_int_cs: 0x0FFF,
        checksum: 0,
    };

    assert_eq!(hdr.encode_vrrp(&mut pkt), Ok(VRRP_HEADER_LEN));
    if let Some(tail) = pkt.get_mut(VRRP_HEADER_LEN..) {
        tail.copy_from_slice(&virt_ip6);
    }

    let csum = vrrp_checksum_v6(src_ip, dst_ip, &pkt);
    let hdr_with_csum = VrrpHeader {
        checksum: csum,
        ..hdr
    };
    assert_eq!(hdr_with_csum.encode_vrrp(&mut pkt), Ok(VRRP_HEADER_LEN));
    assert_eq!(vrrp_checksum_v6(src_ip, dst_ip, &pkt), csum);

    // Reserved upper 4 bits of bytes 4..6 are ignored on parse.
    if let Some(b4) = pkt.get_mut(4) {
        *b4 |= 0xF0;
    }
    let (parsed, rest) = match VrrpHeader::parse_vrrp(&pkt) {
        Ok(v) => v,
        Err(_) => unreachable!("valid VRRPv3 IPv6 packet must parse"),
    };
    assert_eq!(parsed, hdr_with_csum);
    assert_eq!(rest, &virt_ip6);
}

#[test]
fn validation_and_short_buffer_errors() {
    let base = VrrpHeader {
        version: VRRP_VERSION_V3,
        packet_type: VRRP_TYPE_ADVERTISEMENT,
        vrid: 10,
        priority: 120,
        count_ip_addrs: 1,
        max_adver_int_cs: 50,
        checksum: 0,
    };

    let mut short = [0u8; VRRP_HEADER_LEN - 1];
    assert_eq!(base.encode_vrrp(&mut short), Err(Errno::Enomem));
    assert_eq!(VrrpHeader::parse_vrrp(&short), Err(Errno::Einval));

    let mut out = [0u8; VRRP_HEADER_LEN];
    let bad_version = VrrpHeader { version: 2, ..base };
    assert_eq!(bad_version.encode_vrrp(&mut out), Err(Errno::Einval));

    let bad_type = VrrpHeader {
        packet_type: 2,
        ..base
    };
    assert_eq!(bad_type.encode_vrrp(&mut out), Err(Errno::Einval));

    let bad_vrid = VrrpHeader { vrid: 0, ..base };
    assert_eq!(bad_vrid.encode_vrrp(&mut out), Err(Errno::Einval));

    let bad_count = VrrpHeader {
        count_ip_addrs: 0,
        ..base
    };
    assert_eq!(bad_count.encode_vrrp(&mut out), Err(Errno::Einval));

    let bad_interval = VrrpHeader {
        max_adver_int_cs: 0x1000,
        ..base
    };
    assert_eq!(bad_interval.encode_vrrp(&mut out), Err(Errno::Einval));

    // Invalid wire headers rejected by parse_vrrp.
    let mut raw = [0u8; VRRP_HEADER_LEN];
    assert_eq!(base.encode_vrrp(&mut raw), Ok(VRRP_HEADER_LEN));
    raw[0] = (2 << 4) | 1; // wrong version
    assert_eq!(VrrpHeader::parse_vrrp(&raw), Err(Errno::Einval));
    raw[0] = (3 << 4) | 2; // wrong type
    assert_eq!(VrrpHeader::parse_vrrp(&raw), Err(Errno::Einval));
    raw[0] = (3 << 4) | 1;
    raw[1] = 0; // vrid == 0
    assert_eq!(VrrpHeader::parse_vrrp(&raw), Err(Errno::Einval));
    raw[1] = 10;
    raw[3] = 0; // count_ip_addrs == 0
    assert_eq!(VrrpHeader::parse_vrrp(&raw), Err(Errno::Einval));
}
