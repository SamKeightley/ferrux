use ferrux_tlsrec::{
    CT_APPLICATION_DATA, CT_HANDSHAKE, HS_CLIENT_HELLO, MAX_CIPHERTEXT_LEN, MAX_PLAINTEXT_LEN,
    RECORD_HEADER_LEN, VERSION_TLS_1_0, VERSION_TLS_1_2, encode_record, parse_handshake,
    parse_record,
};
use ferrux_types::Errno;

#[test]
fn tlsrec_stream_encode_parse_and_handshake_header() {
    assert_eq!(MAX_PLAINTEXT_LEN, 16384);
    assert_eq!(MAX_CIPHERTEXT_LEN, 16640);

    // Build a ClientHello handshake message inside record 1
    let ch_body = b"client-hello-payload";
    let mut hs_buf = [0u8; 64];
    if let Some(b) = hs_buf.first_mut() {
        *b = HS_CLIENT_HELLO;
    }
    let ch_len = (ch_body.len() as u32).to_be_bytes();
    if let Some(s) = hs_buf.get_mut(1..4) {
        s.copy_from_slice(ch_len.get(1..4).unwrap_or(&[]));
    }
    let hs_end = 4 + ch_body.len();
    if let Some(s) = hs_buf.get_mut(4..hs_end) {
        s.copy_from_slice(ch_body);
    }
    let hs_slice = hs_buf.get(..hs_end).unwrap_or(&[]);

    // Encode two back-to-back records into one stream buffer
    let mut stream = [0u8; 128];
    let n1 = match encode_record(CT_HANDSHAKE, VERSION_TLS_1_0, hs_slice, &mut stream) {
        Ok(n) => n,
        Err(_) => panic!("encode record 1"),
    };
    assert_eq!(n1, RECORD_HEADER_LEN + hs_slice.len());

    let app_data = b"encrypted-app-data";
    let n2 = match encode_record(
        CT_APPLICATION_DATA,
        VERSION_TLS_1_2,
        app_data,
        stream.get_mut(n1..).unwrap_or(&mut []),
    ) {
        Ok(n) => n,
        Err(_) => panic!("encode record 2"),
    };
    let total = n1 + n2;

    // Parse record 1
    let (r1, rest) = match parse_record(stream.get(..total).unwrap_or(&[])) {
        Ok(v) => v,
        Err(_) => panic!("parse record 1"),
    };
    assert_eq!(r1.content_type, CT_HANDSHAKE);
    assert_eq!(r1.legacy_version, VERSION_TLS_1_0);
    assert_eq!(r1.fragment, hs_slice);

    let (hs, hs_rest) = match parse_handshake(r1.fragment) {
        Ok(v) => v,
        Err(_) => panic!("parse handshake"),
    };
    assert_eq!(hs.msg_type, HS_CLIENT_HELLO);
    assert_eq!(hs.body, ch_body);
    assert!(hs_rest.is_empty());

    // Parse record 2
    let (r2, rest2) = match parse_record(rest) {
        Ok(v) => v,
        Err(_) => panic!("parse record 2"),
    };
    assert_eq!(r2.content_type, CT_APPLICATION_DATA);
    assert_eq!(r2.legacy_version, VERSION_TLS_1_2);
    assert_eq!(r2.fragment, app_data);
    assert!(rest2.is_empty());
}

#[test]
fn tlsrec_rejections_and_enomem() {
    // Short record header
    assert_eq!(parse_record(&[CT_HANDSHAKE, 0x03, 0x01, 0x00]), Err(Errno::Einval));

    // Invalid content type (19 and 24)
    assert_eq!(parse_record(&[19, 0x03, 0x03, 0x00, 0x00]), Err(Errno::Einval));
    assert_eq!(parse_record(&[24, 0x03, 0x03, 0x00, 0x00]), Err(Errno::Einval));

    // Invalid legacy version major byte
    assert_eq!(
        parse_record(&[CT_HANDSHAKE, 0x02, 0x03, 0x00, 0x00]),
        Err(Errno::Einval)
    );

    // Oversized record length (> MAX_CIPHERTEXT_LEN)
    let over_len = (MAX_CIPHERTEXT_LEN as u16 + 1).to_be_bytes();
    assert_eq!(
        parse_record(&[
            CT_APPLICATION_DATA,
            0x03,
            0x03,
            over_len[0],
            over_len[1]
        ]),
        Err(Errno::Einval)
    );

    // Truncated record fragment
    assert_eq!(
        parse_record(&[CT_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x04, 1, 2]),
        Err(Errno::Einval)
    );

    // Encode oversized fragment
    let oversized = [0u8; MAX_CIPHERTEXT_LEN + 1];
    let mut big = [0u8; 8];
    assert_eq!(
        encode_record(CT_APPLICATION_DATA, VERSION_TLS_1_2, &oversized, &mut big),
        Err(Errno::Einval)
    );

    // Output buffer too small
    let mut tiny = [0u8; 4];
    assert_eq!(
        encode_record(CT_HANDSHAKE, VERSION_TLS_1_2, b"", &mut tiny),
        Err(Errno::Enomem)
    );

    // Truncated handshake header and body
    assert_eq!(parse_handshake(&[HS_CLIENT_HELLO, 0x00, 0x00]), Err(Errno::Einval));
    assert_eq!(
        parse_handshake(&[HS_CLIENT_HELLO, 0x00, 0x00, 0x04, 1, 2]),
        Err(Errno::Einval)
    );
}
