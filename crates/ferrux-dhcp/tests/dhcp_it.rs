use ferrux_dhcp::{
    DHCP_HEADER_LEN, DhcpHeader, DhcpOption, OPT_DNS, OPT_END, OPT_LEASE_TIME, OPT_MSG_TYPE,
    OPT_PAD, OPT_ROUTER, OPT_SERVER_ID, OPT_SUBNET_MASK, OptionIter, encode_header, message_type,
    parse_header,
};
use ferrux_types::Errno;

#[test]
fn header_encode_decode_round_trip() {
    let hdr = DhcpHeader {
        op: 1,
        htype: 1,
        hlen: 6,
        hops: 0,
        xid: 0x3903_f326,
        secs: 12,
        flags: 0x8000,
        ciaddr: [0, 0, 0, 0],
        yiaddr: [192, 168, 1, 50],
        siaddr: [192, 168, 1, 1],
        giaddr: [0, 0, 0, 0],
        chaddr: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    };

    let mut pkt = [0u8; 256];
    let written = match encode_header(&hdr, &mut pkt) {
        Ok(n) => n,
        Err(_) => panic!("encode_header"),
    };
    assert_eq!(written, DHCP_HEADER_LEN);

    let (parsed, opts) = match parse_header(&pkt) {
        Ok(v) => v,
        Err(_) => panic!("parse_header"),
    };
    assert_eq!(parsed, hdr);
    assert_eq!(opts.len(), 16);
}

#[test]
fn option_iter_pad_end_and_message_type() {
    let options = [
        OPT_PAD,
        OPT_PAD,
        OPT_MSG_TYPE,
        1,
        2, // DHCPOFFER
        OPT_SUBNET_MASK,
        4,
        255,
        255,
        255,
        0,
        OPT_ROUTER,
        4,
        192,
        168,
        1,
        1,
        OPT_DNS,
        4,
        1,
        1,
        1,
        1,
        OPT_LEASE_TIME,
        4,
        0,
        0,
        14,
        16,
        OPT_SERVER_ID,
        4,
        192,
        168,
        1,
        1,
        OPT_END,
        99, // trailing byte after OPT_END must be ignored
    ];

    assert_eq!(message_type(&options), Ok(Some(2)));

    let mut iter = OptionIter::new(&options);
    assert_eq!(
        iter.next(),
        Some(Ok(DhcpOption {
            code: OPT_MSG_TYPE,
            data: &[2]
        }))
    );
    assert_eq!(
        iter.next(),
        Some(Ok(DhcpOption {
            code: OPT_SUBNET_MASK,
            data: &[255, 255, 255, 0]
        }))
    );
    assert_eq!(
        iter.next(),
        Some(Ok(DhcpOption {
            code: OPT_ROUTER,
            data: &[192, 168, 1, 1]
        }))
    );
    assert_eq!(
        iter.next(),
        Some(Ok(DhcpOption {
            code: OPT_DNS,
            data: &[1, 1, 1, 1]
        }))
    );
    assert_eq!(
        iter.next(),
        Some(Ok(DhcpOption {
            code: OPT_LEASE_TIME,
            data: &[0, 0, 14, 16]
        }))
    );
    assert_eq!(
        iter.next(),
        Some(Ok(DhcpOption {
            code: OPT_SERVER_ID,
            data: &[192, 168, 1, 1]
        }))
    );
    assert_eq!(iter.next(), None);
}

#[test]
fn error_cases_header_and_options() {
    let hdr = DhcpHeader {
        hlen: 17,
        ..DhcpHeader::default()
    };
    let mut buf = [0u8; 240];
    assert_eq!(encode_header(&hdr, &mut buf), Err(Errno::Einval));

    let mut short = [0u8; 239];
    assert_eq!(
        encode_header(&DhcpHeader::default(), &mut short),
        Err(Errno::Enomem)
    );
    assert_eq!(parse_header(&short), Err(Errno::Einval));

    // Bad magic cookie
    let _ = encode_header(&DhcpHeader::default(), &mut buf);
    if let Some(b) = buf.get_mut(236) {
        *b = 0;
    }
    assert_eq!(parse_header(&buf), Err(Errno::Einval));

    // Invalid hlen > 16 on parse
    let _ = encode_header(&DhcpHeader::default(), &mut buf);
    if let Some(b) = buf.get_mut(2) {
        *b = 17;
    }
    assert_eq!(parse_header(&buf), Err(Errno::Einval));

    // Truncated option header and payload
    let mut iter_no_len = OptionIter::new(&[OPT_MSG_TYPE]);
    assert_eq!(iter_no_len.next(), Some(Err(Errno::Einval)));
    assert_eq!(iter_no_len.next(), None);

    let mut iter_short = OptionIter::new(&[OPT_ROUTER, 4, 192, 168]);
    assert_eq!(iter_short.next(), Some(Err(Errno::Einval)));
    assert_eq!(iter_short.next(), None);

    // Option 53 with wrong length
    assert_eq!(message_type(&[OPT_MSG_TYPE, 2, 1, 2]), Err(Errno::Einval));
    assert_eq!(message_type(&[OPT_PAD, OPT_END]), Ok(None));
}
