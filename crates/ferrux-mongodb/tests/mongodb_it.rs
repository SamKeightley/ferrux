use ferrux_mongodb::{
    MONGODB_PORT, MSG_HEADER_LEN, MsgHeader, OP_COMPRESSED, OP_MSG, encode_header, parse_header,
};
use ferrux_types::Errno;

#[test]
fn mongodb_round_trips_and_stream_remainder() {
    assert_eq!(MONGODB_PORT, 27017);
    assert_eq!(MSG_HEADER_LEN, 16);
    assert_eq!(OP_COMPRESSED, 2012);
    assert_eq!(OP_MSG, 2013);

    let mut buf = [0u8; 128];
    let body1 = b"\x00\x00\x00\x00\x00hello";
    let body2 = b"\xdd\x07\x00\x00compressed";

    let n1 = match encode_header(1, 0, OP_MSG, body1, &mut buf) {
        Ok(n) => n,
        Err(_) => panic!("encode op_msg"),
    };
    let rest_out = match buf.get_mut(n1..) {
        Some(s) => s,
        None => panic!("slice out"),
    };
    let n2 = match encode_header(2, 1, OP_COMPRESSED, body2, rest_out) {
        Ok(n) => n,
        Err(_) => panic!("encode op_compressed"),
    };

    let stream = buf.get(..n1.saturating_add(n2)).unwrap_or(&[]);
    let (h1, b1, rem1) = match parse_header(stream) {
        Ok(v) => v,
        Err(_) => panic!("parse h1"),
    };
    assert_eq!(
        h1,
        MsgHeader {
            message_length: u32::try_from(MSG_HEADER_LEN + body1.len()).unwrap_or(0),
            request_id: 1,
            response_to: 0,
            op_code: OP_MSG,
        }
    );
    assert_eq!(b1, body1);

    let (h2, b2, rem2) = match parse_header(rem1) {
        Ok(v) => v,
        Err(_) => panic!("parse h2"),
    };
    assert_eq!(
        h2,
        MsgHeader {
            message_length: u32::try_from(MSG_HEADER_LEN + body2.len()).unwrap_or(0),
            request_id: 2,
            response_to: 1,
            op_code: OP_COMPRESSED,
        }
    );
    assert_eq!(b2, body2);
    assert!(rem2.is_empty());
}

#[test]
fn mongodb_rejections_and_enomem() {
    // Truncated header
    assert_eq!(parse_header(&[0u8; 15]), Err(Errno::Einval));

    // message_length < 16
    let mut short_len = [0u8; 16];
    short_len[0] = 15;
    assert_eq!(parse_header(&short_len), Err(Errno::Einval));

    // message_length > buf.len()
    let mut over_len = [0u8; 16];
    over_len[0] = 32;
    assert_eq!(parse_header(&over_len), Err(Errno::Einval));

    // Short output buffer on encode
    let mut tiny = [0u8; 18];
    assert_eq!(encode_header(1, 0, OP_MSG, b"abcd", &mut tiny), Err(Errno::Enomem));
}
