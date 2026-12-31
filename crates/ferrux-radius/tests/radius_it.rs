use ferrux_radius::{
    AttrIter, RADIUS_AUTHENTICATOR_LEN, RADIUS_HEADER_LEN, RADIUS_MAX_LEN, RADIUS_MIN_LEN,
    RadiusAttr, RadiusCode, RadiusHeader, encode_attr, parse_packet,
};
use ferrux_types::Errno;

#[test]
fn header_and_attr_round_trip() {
    assert_eq!(RADIUS_HEADER_LEN, 20);
    assert_eq!(RADIUS_AUTHENTICATOR_LEN, 16);
    assert_eq!(RADIUS_MIN_LEN, 20);
    assert_eq!(RADIUS_MAX_LEN, 4096);

    let mut pkt = [0u8; 64];
    let mut off = RADIUS_HEADER_LEN;

    // Attr 1: User-Name (type 1) = "alice"
    let Some(dst1) = pkt.get_mut(off..) else {
        return;
    };
    let n1 = encode_attr(1, b"alice", dst1);
    assert_eq!(n1, Ok(7));
    if let Ok(w) = n1 {
        off += w;
    }

    // Attr 2: NAS-Port (type 5) = 0x0000_0001
    let Some(dst2) = pkt.get_mut(off..) else {
        return;
    };
    let n2 = encode_attr(5, &[0, 0, 0, 1], dst2);
    assert_eq!(n2, Ok(6));
    if let Ok(w) = n2 {
        off += w;
    }

    let hdr = RadiusHeader {
        code: RadiusCode::AccessRequest,
        identifier: 42,
        length: off as u16,
        authenticator: [0xAB; 16],
    };
    assert_eq!(hdr.encode_header(&mut pkt), Ok(RADIUS_HEADER_LEN));

    let Some(wire) = pkt.get(..off) else {
        return;
    };
    let parsed = parse_packet(wire);
    assert!(parsed.is_ok());
    let Ok((got_hdr, attrs)) = parsed else {
        return;
    };
    assert_eq!(got_hdr, hdr);

    let mut iter = AttrIter::new(attrs);
    assert_eq!(
        iter.next(),
        Some(Ok(RadiusAttr {
            attr_type: 1,
            value: b"alice",
        }))
    );
    assert_eq!(
        iter.next(),
        Some(Ok(RadiusAttr {
            attr_type: 5,
            value: &[0, 0, 0, 1],
        }))
    );
    assert_eq!(iter.next(), None);

    // Check RadiusCode::from_u8 mappings.
    for (v, expected) in [
        (1, RadiusCode::AccessRequest),
        (2, RadiusCode::AccessAccept),
        (3, RadiusCode::AccessReject),
        (4, RadiusCode::AccountingRequest),
        (5, RadiusCode::AccountingResponse),
        (11, RadiusCode::AccessChallenge),
        (12, RadiusCode::StatusServer),
        (13, RadiusCode::StatusClient),
    ] {
        assert_eq!(RadiusCode::from_u8(v), Ok(expected));
    }
    assert_eq!(RadiusCode::from_u8(0), Err(Errno::Einval));
    assert_eq!(RadiusCode::from_u8(6), Err(Errno::Einval));
}

#[test]
fn validation_and_error_cases() {
    // Short packet.
    assert_eq!(parse_packet(&[0u8; 19]), Err(Errno::Einval));

    // Invalid code.
    let mut bad = [0u8; 20];
    if let Some(c) = bad.first_mut() {
        *c = 99;
    }
    if let Some(l) = bad.get_mut(3) {
        *l = 20;
    }
    assert_eq!(parse_packet(&bad), Err(Errno::Einval));

    // Invalid length (< 20, > 4096, or > buf.len()).
    let mut len_low = [0u8; 20];
    if let Some(c) = len_low.first_mut() {
        *c = 2;
    }
    if let Some(l) = len_low.get_mut(3) {
        *l = 19;
    }
    assert_eq!(parse_packet(&len_low), Err(Errno::Einval));

    let mut len_high = [0u8; 20];
    if let Some(c) = len_high.first_mut() {
        *c = 2;
    }
    if let Some(l) = len_high.get_mut(2..4) {
        l.copy_from_slice(&4097u16.to_be_bytes());
    }
    assert_eq!(parse_packet(&len_high), Err(Errno::Einval));

    let mut len_trunc = [0u8; 20];
    if let Some(c) = len_trunc.first_mut() {
        *c = 2;
    }
    if let Some(l) = len_trunc.get_mut(3) {
        *l = 25;
    }
    assert_eq!(parse_packet(&len_trunc), Err(Errno::Einval));

    // AttrIter errors: truncated header, len < 2, len > remaining.
    let mut it1 = AttrIter::new(&[1]);
    assert_eq!(it1.next(), Some(Err(Errno::Einval)));
    assert_eq!(it1.next(), None);

    let mut it2 = AttrIter::new(&[1, 1]);
    assert_eq!(it2.next(), Some(Err(Errno::Einval)));
    assert_eq!(it2.next(), None);

    let mut it3 = AttrIter::new(&[1, 5, 0xAA, 0xBB]);
    assert_eq!(it3.next(), Some(Err(Errno::Einval)));
    assert_eq!(it3.next(), None);

    // encode_attr oversized (> 253 value bytes) and buffer too small.
    let mut buf = [0u8; 300];
    assert_eq!(encode_attr(1, &[0u8; 254], &mut buf), Err(Errno::Einval));
    let mut tiny_attr = [0u8; 3];
    assert_eq!(encode_attr(1, b"ab", &mut tiny_attr), Err(Errno::Enomem));

    // encode_header invalid length and short buffer.
    let bad_hdr = RadiusHeader {
        code: RadiusCode::AccessAccept,
        identifier: 1,
        length: 19,
        authenticator: [0; 16],
    };
    assert_eq!(bad_hdr.encode_header(&mut buf), Err(Errno::Einval));

    let ok_hdr = RadiusHeader {
        code: RadiusCode::AccessAccept,
        identifier: 1,
        length: 20,
        authenticator: [0; 16],
    };
    let mut tiny_hdr = [0u8; RADIUS_HEADER_LEN - 1];
    assert_eq!(ok_hdr.encode_header(&mut tiny_hdr), Err(Errno::Enomem));
}
