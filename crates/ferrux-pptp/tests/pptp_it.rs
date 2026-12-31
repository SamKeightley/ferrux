use ferrux_pptp::{
    ControlMsgType, PPTP_HEADER_LEN, PPTP_MAGIC_COOKIE, PPTP_MSG_CONTROL, PPTP_MSG_MANAGEMENT,
    PptpHeader,
};
use ferrux_types::Errno;

#[test]
fn control_header_round_trips() {
    let cases = [
        (ControlMsgType::StartCtrlConnReq, PPTP_MSG_CONTROL, b"start".as_slice()),
        (ControlMsgType::EchoReq, PPTP_MSG_CONTROL, b"ping".as_slice()),
        (ControlMsgType::EchoReply, PPTP_MSG_MANAGEMENT, b"pong!".as_slice()),
    ];

    for (control_type, msg_type, payload) in cases {
        let total = PPTP_HEADER_LEN + payload.len();
        let hdr = PptpHeader {
            length: total as u16,
            msg_type,
            magic_cookie: PPTP_MAGIC_COOKIE,
            control_type,
        };
        let mut buf = [0u8; 32];
        assert_eq!(hdr.encode_header(&mut buf), Ok(PPTP_HEADER_LEN));
        if let Some(p) = buf.get_mut(PPTP_HEADER_LEN..total) {
            p.copy_from_slice(payload);
        }
        let slice = match buf.get(..total) {
            Some(s) => s,
            None => unreachable!("buffer fits message"),
        };
        let (parsed, rest) = match PptpHeader::parse_packet(slice) {
            Ok(v) => v,
            Err(_) => unreachable!("valid PPTP packet must parse"),
        };
        assert_eq!(parsed, hdr);
        assert_eq!(rest, payload);
    }

    assert_eq!(ControlMsgType::from_u16(0), Err(Errno::Einval));
    assert_eq!(ControlMsgType::from_u16(16), Err(Errno::Einval));
    assert_eq!(ControlMsgType::from_u16(15), Ok(ControlMsgType::SetLinkInfo));
}

#[test]
fn validation_and_short_buffer_errors() {
    let base = PptpHeader {
        length: PPTP_HEADER_LEN as u16,
        msg_type: PPTP_MSG_CONTROL,
        magic_cookie: PPTP_MAGIC_COOKIE,
        control_type: ControlMsgType::EchoReq,
    };

    let mut short = [0u8; PPTP_HEADER_LEN - 1];
    assert_eq!(base.encode_header(&mut short), Err(Errno::Enomem));
    assert_eq!(PptpHeader::parse_packet(&short), Err(Errno::Einval));

    let mut out = [0u8; PPTP_HEADER_LEN];
    // Invalid magic cookie
    let bad_magic = PptpHeader {
        magic_cookie: 0xDEAD_BEEF,
        ..base
    };
    assert_eq!(bad_magic.encode_header(&mut out), Err(Errno::Einval));

    // Invalid msg_type
    let bad_msg = PptpHeader {
        msg_type: 3,
        ..base
    };
    assert_eq!(bad_msg.encode_header(&mut out), Err(Errno::Einval));

    // Length < 12
    let short_len = PptpHeader { length: 11, ..base };
    assert_eq!(short_len.encode_header(&mut out), Err(Errno::Einval));

    // Valid wire header mutated for parse failures
    assert_eq!(base.encode_header(&mut out), Ok(PPTP_HEADER_LEN));
    out[4] = 0xFF; // bad magic
    assert_eq!(PptpHeader::parse_packet(&out), Err(Errno::Einval));

    assert_eq!(base.encode_header(&mut out), Ok(PPTP_HEADER_LEN));
    out[3] = 9; // bad msg_type
    assert_eq!(PptpHeader::parse_packet(&out), Err(Errno::Einval));

    assert_eq!(base.encode_header(&mut out), Ok(PPTP_HEADER_LEN));
    out[9] = 99; // bad control_type
    assert_eq!(PptpHeader::parse_packet(&out), Err(Errno::Einval));

    assert_eq!(base.encode_header(&mut out), Ok(PPTP_HEADER_LEN));
    out[1] = 16; // length > buf.len()
    assert_eq!(PptpHeader::parse_packet(&out), Err(Errno::Einval));
}
