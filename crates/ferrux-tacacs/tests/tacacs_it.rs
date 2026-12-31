use ferrux_tacacs::{
    TACACS_FLAG_SINGLE_CONNECT, TACACS_FLAG_UNENCRYPTED, TACACS_HEADER_LEN, TACACS_MAJOR_VERSION,
    TACACS_TCP_PORT, TACACS_TYPE_ACCT, TACACS_TYPE_AUTHEN, TACACS_TYPE_AUTHOR, TacacsHeader,
    TacacsType,
};
use ferrux_types::Errno;

#[test]
fn tacacs_header_round_trips_and_flags() {
    assert_eq!(TACACS_HEADER_LEN, 12);
    assert_eq!(TACACS_TCP_PORT, 49);
    assert_eq!(TACACS_MAJOR_VERSION, 0xC);
    assert_eq!(TACACS_TYPE_AUTHEN, 0x01);
    assert_eq!(TACACS_TYPE_AUTHOR, 0x02);
    assert_eq!(TACACS_TYPE_ACCT, 0x03);
    assert_eq!(TACACS_FLAG_UNENCRYPTED, 0x01);
    assert_eq!(TACACS_FLAG_SINGLE_CONNECT, 0x04);

    let body = [0xDE, 0xAD, 0xBE, 0xEF];
    let cases = [
        (TacacsType::Authen, 0u8, 1u8, TACACS_FLAG_UNENCRYPTED, true, false),
        (TacacsType::Author, 1u8, 2u8, TACACS_FLAG_SINGLE_CONNECT, false, true),
        (
            TacacsType::Acct,
            0u8,
            3u8,
            TACACS_FLAG_UNENCRYPTED | TACACS_FLAG_SINGLE_CONNECT,
            true,
            true,
        ),
    ];

    let mut buf = [0u8; 32];
    for (pkt_type, minor_version, seq_no, flags, exp_unenc, exp_single) in cases {
        let hdr = TacacsHeader {
            major_version: TACACS_MAJOR_VERSION,
            minor_version,
            pkt_type,
            seq_no,
            flags,
            session_id: 0x1234_5678,
            length: 4,
        };
        assert_eq!(hdr.is_unencrypted(), exp_unenc);
        assert_eq!(hdr.is_single_connect(), exp_single);

        let n = match hdr.encode_header(&mut buf) {
            Ok(n) => n,
            Err(_) => panic!("encode header"),
        };
        assert_eq!(n, TACACS_HEADER_LEN);
        if let Some(dst) = buf.get_mut(TACACS_HEADER_LEN..TACACS_HEADER_LEN + body.len()) {
            dst.copy_from_slice(&body);
        }

        let (parsed, parsed_body) = match TacacsHeader::parse_packet(&buf) {
            Ok(v) => v,
            Err(_) => panic!("parse packet"),
        };
        assert_eq!(parsed, hdr);
        assert_eq!(parsed_body, &body);
    }
}

#[test]
fn tacacs_rejections_and_enomem() {
    assert_eq!(TacacsType::from_u8(0x00), Err(Errno::Einval));
    assert_eq!(TacacsType::from_u8(0x04), Err(Errno::Einval));

    // Short header
    assert_eq!(TacacsHeader::parse_packet(&[0u8; 11]), Err(Errno::Einval));

    let valid = TacacsHeader {
        major_version: TACACS_MAJOR_VERSION,
        minor_version: 0,
        pkt_type: TacacsType::Authen,
        seq_no: 1,
        flags: 0,
        session_id: 1,
        length: 0,
    };
    let mut wire = [0u8; TACACS_HEADER_LEN];
    assert_eq!(valid.encode_header(&mut wire), Ok(TACACS_HEADER_LEN));

    // Bad major version
    let mut bad = wire;
    if let Some(b) = bad.get_mut(0) {
        *b = 0xB0;
    }
    assert_eq!(TacacsHeader::parse_packet(&bad), Err(Errno::Einval));

    // Bad packet type
    bad = wire;
    if let Some(b) = bad.get_mut(1) {
        *b = 0x09;
    }
    assert_eq!(TacacsHeader::parse_packet(&bad), Err(Errno::Einval));

    // seq_no == 0
    bad = wire;
    if let Some(b) = bad.get_mut(2) {
        *b = 0;
    }
    assert_eq!(TacacsHeader::parse_packet(&bad), Err(Errno::Einval));

    // Truncated body
    bad = wire;
    if let Some(s) = bad.get_mut(8..12) {
        s.copy_from_slice(&4u32.to_be_bytes());
    }
    assert_eq!(TacacsHeader::parse_packet(&bad), Err(Errno::Einval));

    // Encode invalid major_version, minor_version, seq_no
    let mut bmaj = valid;
    bmaj.major_version = 0xD;
    assert_eq!(bmaj.encode_header(&mut wire), Err(Errno::Einval));

    let mut bmin = valid;
    bmin.minor_version = 0x10;
    assert_eq!(bmin.encode_header(&mut wire), Err(Errno::Einval));

    let mut bseq = valid;
    bseq.seq_no = 0;
    assert_eq!(bseq.encode_header(&mut wire), Err(Errno::Einval));

    // Short output buffer
    let mut tiny = [0u8; 11];
    assert_eq!(valid.encode_header(&mut tiny), Err(Errno::Enomem));
}
