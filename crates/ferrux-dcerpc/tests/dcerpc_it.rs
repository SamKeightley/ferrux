use ferrux_dcerpc::{
    DCERPC_HEADER_LEN, DCERPC_VERSION_MAJOR, DceRpcHeader, PDU_BIND, PDU_BIND_ACK, PDU_REQUEST,
    PDU_RESPONSE, PFC_FIRST_FRAG, PFC_LAST_FRAG, encode_pdu, is_little_endian, parse_pdu,
};
use ferrux_types::Errno;

#[test]
fn dcerpc_le_be_round_trips_and_stream_remainder() {
    assert_eq!(DCERPC_HEADER_LEN, 16);
    assert_eq!(DCERPC_VERSION_MAJOR, 5);
    assert_eq!(PDU_REQUEST, 0);
    assert_eq!(PDU_RESPONSE, 2);
    assert_eq!(PDU_BIND, 11);
    assert_eq!(PDU_BIND_ACK, 12);
    assert_eq!(PFC_FIRST_FRAG, 0x01);
    assert_eq!(PFC_LAST_FRAG, 0x02);

    let le_rep = [0x10, 0x00, 0x00, 0x00];
    let be_rep = [0x00, 0x00, 0x00, 0x00];
    assert!(is_little_endian(le_rep));
    assert!(!is_little_endian(be_rep));

    let cases: [(DceRpcHeader, &[u8]); 3] = [
        (
            DceRpcHeader {
                rpc_vers: 5,
                rpc_vers_minor: 0,
                ptype: PDU_BIND,
                pfc_flags: PFC_FIRST_FRAG | PFC_LAST_FRAG,
                data_rep: le_rep,
                frag_length: 20,
                auth_length: 0,
                call_id: 1,
            },
            b"bind",
        ),
        (
            DceRpcHeader {
                rpc_vers: 5,
                rpc_vers_minor: 0,
                ptype: PDU_REQUEST,
                pfc_flags: PFC_FIRST_FRAG,
                data_rep: be_rep,
                frag_length: 23,
                auth_length: 2,
                call_id: 0x0102_0304,
            },
            b"request",
        ),
        (
            DceRpcHeader {
                rpc_vers: 5,
                rpc_vers_minor: 0,
                ptype: PDU_RESPONSE,
                pfc_flags: PFC_LAST_FRAG,
                data_rep: le_rep,
                frag_length: 19,
                auth_length: 0,
                call_id: 0xDEAD_BEEF,
            },
            b"rsp",
        ),
    ];

    let mut stream = [0u8; 128];
    let mut off = 0usize;
    for (hdr, body) in &cases {
        let dst = stream.get_mut(off..).unwrap_or(&mut []);
        let n = match encode_pdu(hdr, body, dst) {
            Ok(n) => n,
            Err(_) => panic!("encode_pdu failed"),
        };
        assert_eq!(usize::from(hdr.frag_length), n);
        off = off.saturating_add(n);
    }

    let mut rem = stream.get(..off).unwrap_or(&[]);
    for (expected_hdr, expected_body) in &cases {
        let (hdr, body, next) = match parse_pdu(rem) {
            Ok(v) => v,
            Err(_) => panic!("parse_pdu failed"),
        };
        assert_eq!(&hdr, expected_hdr);
        assert_eq!(&body, expected_body);
        rem = next;
    }
    assert!(rem.is_empty());
}

#[test]
fn dcerpc_rejections_and_enomem() {
    // Truncated header
    assert_eq!(parse_pdu(&[5u8; 15]), Err(Errno::Einval));

    // Wrong version
    let mut bad_ver = [0u8; 16];
    bad_ver[0] = 4;
    bad_ver[4] = 0x10;
    bad_ver[8] = 16;
    assert_eq!(parse_pdu(&bad_ver), Err(Errno::Einval));

    // frag_length < 16
    let mut short_frag = [0u8; 16];
    short_frag[0] = 5;
    short_frag[4] = 0x10;
    short_frag[8] = 12;
    assert_eq!(parse_pdu(&short_frag), Err(Errno::Einval));

    // frag_length > buf.len()
    let mut trunc_body = [0u8; 18];
    trunc_body[0] = 5;
    trunc_body[4] = 0x10;
    trunc_body[8] = 24;
    assert_eq!(parse_pdu(&trunc_body), Err(Errno::Einval));

    // auth_length > frag_length - 16
    let mut bad_auth = [0u8; 20];
    bad_auth[0] = 5;
    bad_auth[4] = 0x10;
    bad_auth[8] = 20;
    bad_auth[10] = 5;
    assert_eq!(parse_pdu(&bad_auth), Err(Errno::Einval));

    // Short output buffer on encode
    let hdr = DceRpcHeader {
        rpc_vers: 5,
        rpc_vers_minor: 0,
        ptype: PDU_REQUEST,
        pfc_flags: PFC_FIRST_FRAG | PFC_LAST_FRAG,
        data_rep: [0x10, 0, 0, 0],
        frag_length: 0,
        auth_length: 0,
        call_id: 1,
    };
    let mut tiny = [0u8; 18];
    assert_eq!(encode_pdu(&hdr, b"abcd", &mut tiny), Err(Errno::Enomem));
}
