use ferrux_icmp::{
    ICMPV4_ECHO_REPLY, ICMPV4_ECHO_REQUEST, IcmpV4Header, icmpv6_checksum, internet_checksum,
    verify_checksum,
};
use ferrux_types::Errno;

#[test]
fn rfc1071_checksum_even_and_odd() {
    // RFC 1071 Section 3 example: 00 01 f2 03 f4 f5 f6 f7 -> sum 0xddf2, complement 0x220d.
    let even = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    let csum = internet_checksum(&even);
    assert_eq!(csum, 0x220d);

    let mut with_csum = [0_u8; 10];
    if let Some(prefix) = with_csum.get_mut(..8) {
        prefix.copy_from_slice(&even);
    }
    if let Some(tail) = with_csum.get_mut(8..10) {
        tail.copy_from_slice(&csum.to_be_bytes());
    }
    assert!(verify_checksum(&with_csum));

    // Odd-length slice.
    let odd = [0x45, 0x00, 0x00];
    let odd_csum = internet_checksum(&odd);
    assert_eq!(odd_csum, !(0x4500_u16));
}

#[test]
fn icmpv4_echo_round_trip_and_errors() {
    let payload = b"ferrux-ping";
    let mut buf = [0_u8; 32];

    let req_len = IcmpV4Header::encode_echo_request(0x1234, 7, payload, &mut buf)
        .ok()
        .unwrap_or(0);
    assert_eq!(req_len, 8 + payload.len());
    let req_slice = buf.get(..req_len).unwrap_or(&[]);
    assert!(verify_checksum(req_slice));

    let parsed = IcmpV4Header::parse(req_slice);
    assert!(parsed.is_ok());
    if let Ok((hdr, body)) = parsed {
        assert_eq!(hdr.icmp_type, ICMPV4_ECHO_REQUEST);
        assert_eq!(hdr.code, 0);
        assert_eq!(hdr.echo_fields(), (0x1234, 7));
        assert_eq!(body, payload);
    }

    // Echo reply round-trip.
    let rep_len = IcmpV4Header::encode_echo_reply(0x1234, 7, payload, &mut buf)
        .ok()
        .unwrap_or(0);
    let rep_slice = buf.get(..rep_len).unwrap_or(&[]);
    let parsed_rep = IcmpV4Header::parse(rep_slice);
    assert!(parsed_rep.is_ok());
    if let Ok((hdr, body)) = parsed_rep {
        assert_eq!(hdr.icmp_type, ICMPV4_ECHO_REPLY);
        assert_eq!(hdr.echo_fields(), (0x1234, 7));
        assert_eq!(body, payload);
    }

    // Corrupted checksum rejected.
    if let Some(last) = buf.get_mut(req_len.saturating_sub(1)) {
        *last ^= 0xFF;
    }
    assert_eq!(
        IcmpV4Header::parse(buf.get(..req_len).unwrap_or(&[])),
        Err(Errno::Einval)
    );

    // Truncated packet rejected.
    assert_eq!(IcmpV4Header::parse(&[8, 0, 0, 0]), Err(Errno::Einval));

    // Buffer too small.
    let mut small = [0_u8; 10];
    assert_eq!(
        IcmpV4Header::encode_echo_request(1, 1, payload, &mut small),
        Err(Errno::Enomem)
    );
}

#[test]
fn icmpv6_pseudo_header_checksum_verifies() {
    let src: [u8; 16] = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];
    let dst: [u8; 16] = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    ];
    let mut pkt = [128_u8, 0, 0, 0, 0x00, 0x01, 0x00, 0x02, b'o', b'k'];
    let csum = icmpv6_checksum(&src, &dst, &pkt);
    assert_ne!(csum, 0);
    if let Some(slot) = pkt.get_mut(2..4) {
        slot.copy_from_slice(&csum.to_be_bytes());
    }
    assert_eq!(icmpv6_checksum(&src, &dst, &pkt), 0);

    // Changing destination invalidates the pseudo-header checksum.
    let mut other_dst = dst;
    other_dst[15] = 3;
    assert_ne!(icmpv6_checksum(&src, &other_dst, &pkt), 0);
}
