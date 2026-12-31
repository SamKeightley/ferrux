use ferrux_icmp6::{
    ICMPV6_HEADER_LEN, NdpNeighborSolicit, TYPE_ECHO_REPLY, TYPE_ECHO_REQUEST,
    TYPE_NEIGHBOR_SOLICIT, encode, parse, parse_neighbor_solicit, verify,
};
use ferrux_types::Errno;

#[test]
fn echo_request_and_reply_round_trip_and_verify() {
    let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let body = b"\x00\x01\x00\x02ping!"; // odd length (9 bytes)

    let mut buf = [0u8; 32];
    let n = match encode(src, dst, TYPE_ECHO_REQUEST, 0, body, &mut buf) {
        Ok(n) => n,
        Err(_) => panic!("encode echo request"),
    };
    assert_eq!(n, ICMPV6_HEADER_LEN + body.len());

    let msg = match buf.get(..n) {
        Some(s) => s,
        None => panic!("slice"),
    };
    assert!(verify(src, dst, msg));
    let wrong_dst = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];
    assert!(!verify(src, wrong_dst, msg));

    let (hdr, parsed_body) = match parse(msg) {
        Ok(v) => v,
        Err(_) => panic!("parse"),
    };
    assert_eq!(hdr.msg_type, TYPE_ECHO_REQUEST);
    assert_eq!(hdr.code, 0);
    assert_eq!(parsed_body, body);

    // Corrupted byte fails verify
    let mut bad = buf;
    if let Some(b) = bad.get_mut(5) {
        *b ^= 0x01;
    }
    assert!(!verify(src, dst, bad.get(..n).unwrap_or(&[])));

    // Echo Reply round-trip
    let n2 = match encode(dst, src, TYPE_ECHO_REPLY, 0, body, &mut buf) {
        Ok(n) => n,
        Err(_) => panic!("encode echo reply"),
    };
    let reply = match buf.get(..n2) {
        Some(s) => s,
        None => panic!("slice"),
    };
    assert!(verify(dst, src, reply));
    let (rhdr, rbody) = match parse(reply) {
        Ok(v) => v,
        Err(_) => panic!("parse reply"),
    };
    assert_eq!(rhdr.msg_type, TYPE_ECHO_REPLY);
    assert_eq!(rbody, body);
}

#[test]
fn short_buffer_and_enomem() {
    let src = [0u8; 16];
    let dst = [0u8; 16];
    assert_eq!(parse(&[128, 0, 0]), Err(Errno::Einval));
    assert!(!verify(src, dst, &[128, 0, 0]));

    let mut tiny = [0u8; 5];
    assert_eq!(
        encode(src, dst, TYPE_ECHO_REQUEST, 0, b"ab", &mut tiny),
        Err(Errno::Enomem)
    );
}

#[test]
fn ndp_neighbor_solicit_target_and_options() {
    let target = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42];
    let slla_opt = [0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01]; // Source Link-Layer Address

    let mut body = [0u8; 28];
    if let Some(s) = body.get_mut(4..20) {
        s.copy_from_slice(&target);
    }
    if let Some(s) = body.get_mut(20..28) {
        s.copy_from_slice(&slla_opt);
    }

    let mut buf = [0u8; 32];
    let n = match encode(
        [0u8; 16],
        [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        TYPE_NEIGHBOR_SOLICIT,
        0,
        &body,
        &mut buf,
    ) {
        Ok(n) => n,
        Err(_) => panic!("encode NS"),
    };
    let msg = match buf.get(..n) {
        Some(s) => s,
        None => panic!("slice"),
    };
    let (hdr, parsed_body) = match parse(msg) {
        Ok(v) => v,
        Err(_) => panic!("parse NS"),
    };
    assert_eq!(hdr.msg_type, TYPE_NEIGHBOR_SOLICIT);
    assert_eq!(
        parse_neighbor_solicit(parsed_body),
        Ok(NdpNeighborSolicit {
            target,
            options: &slla_opt
        })
    );

    // Truncated body rejected
    assert_eq!(parse_neighbor_solicit(&[0u8; 19]), Err(Errno::Einval));
}
