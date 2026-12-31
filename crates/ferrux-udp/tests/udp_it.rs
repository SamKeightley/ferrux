use ferrux_types::Errno;
use ferrux_udp::{UdpHeader, checksum_ipv4, checksum_ipv6, encode_ipv4, parse, verify_ipv4};

#[test]
fn ipv4_encode_parse_verify_even_and_odd() {
    let src = [192, 0, 2, 1];
    let dst = [198, 51, 100, 2];
    let mut buf = [0_u8; 64];

    for payload in [b"hello!".as_slice(), b"odd".as_slice(), b"".as_slice()] {
        let len = encode_ipv4(src, dst, 12345, 53, payload, &mut buf)
            .ok()
            .unwrap_or(0);
        assert_eq!(len, 8 + payload.len());
        let pkt = buf.get(..len).unwrap_or(&[]);
        assert!(verify_ipv4(src, dst, pkt));

        let parsed = parse(pkt);
        assert!(parsed.is_ok());
        if let Ok((hdr, body)) = parsed {
            assert_eq!(
                hdr,
                UdpHeader {
                    src_port: 12345,
                    dst_port: 53,
                    length: u16::try_from(len).unwrap_or(0),
                    checksum: hdr.checksum,
                }
            );
            assert_ne!(hdr.checksum, 0);
            assert_eq!(body, payload);
        }
    }
}

#[test]
fn rfc768_zero_becomes_ffff_and_disabled_checksum() {
    // Construct a minimal UDP header whose raw ones'-complement sum equals 0xFFFF
    // so the complemented checksum is 0x0000 -> must be returned as 0xFFFF.
    let src = [0, 0, 0, 0];
    let dst = [0, 0, 0, 0];
    // Pseudo-header (0x0011 + 0x0008) + UDP header length (0x0008) = 0x0021.
    // Set src_port = 0xFFDE so total sum is 0xFFFF -> complement is 0x0000 -> 0xFFFF.
    let pkt = [0xFF, 0xDE, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00];
    assert_eq!(checksum_ipv4(src, dst, &pkt), 0xFFFF);

    // Checksum 0xFFFF in packet verifies cleanly.
    let pkt_ffff = [0xFF, 0xDE, 0x00, 0x00, 0x00, 0x08, 0xFF, 0xFF];
    assert!(verify_ipv4(src, dst, &pkt_ffff));

    // Checksum 0x0000 is treated as disabled per RFC 768.
    assert!(verify_ipv4([10, 0, 0, 1], [10, 0, 0, 2], &pkt));
}

#[test]
fn ipv6_checksum_and_error_cases() {
    let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let mut pkt = [0x04, 0xD2, 0x00, 0x50, 0x00, 0x0A, 0x00, 0x00, b'h', b'i'];
    let csum = checksum_ipv6(src, dst, &pkt);
    assert_ne!(csum, 0);
    if let Some(slot) = pkt.get_mut(6..8) {
        slot.copy_from_slice(&csum.to_be_bytes());
    }
    // Checksum of packet with valid checksum field becomes 0xFFFF (since raw 0 -> 0xFFFF).
    assert_eq!(checksum_ipv6(src, dst, &pkt), 0xFFFF);

    // Corrupted IPv4 checksum rejected.
    let ip_s = [1, 2, 3, 4];
    let ip_d = [5, 6, 7, 8];
    let mut buf = [0_u8; 32];
    let n = encode_ipv4(ip_s, ip_d, 1, 2, b"test", &mut buf)
        .ok()
        .unwrap_or(0);
    if let Some(last) = buf.get_mut(n.saturating_sub(1)) {
        *last ^= 0x01;
    }
    assert!(!verify_ipv4(ip_s, ip_d, buf.get(..n).unwrap_or(&[])));

    // Truncated / invalid header lengths.
    assert_eq!(parse(&[0, 1, 2, 3]), Err(Errno::Einval));
    assert_eq!(parse(&[0, 1, 0, 2, 0, 4, 0, 0]), Err(Errno::Einval));
    assert_eq!(parse(&[0, 1, 0, 2, 0, 20, 0, 0]), Err(Errno::Einval));

    // Buffer too small.
    let mut tiny = [0_u8; 7];
    assert_eq!(
        encode_ipv4(ip_s, ip_d, 1, 2, b"x", &mut tiny),
        Err(Errno::Enomem)
    );
}
