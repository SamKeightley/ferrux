use ferrux_resp::{
    RespFrame, encode_array_header, encode_bulk_string, encode_integer, encode_simple_string,
    parse_frame,
};
use ferrux_types::Errno;

#[test]
fn resp_round_trips_and_streaming() {
    let mut buf = [0u8; 64];

    // SimpleString
    let n = encode_simple_string(b"OK", &mut buf).unwrap_or(0);
    assert_eq!(parse_frame(buf.get(..n).unwrap_or(&[])), Ok((RespFrame::SimpleString(b"OK"), b"".as_slice())));

    // Error
    assert_eq!(
        parse_frame(b"-ERR unknown\r\nrest"),
        Ok((RespFrame::Error(b"ERR unknown"), b"rest".as_slice()))
    );

    // Integer positive / negative / zero
    for v in [0i64, 42, -1337, i64::MIN, i64::MAX] {
        let n = encode_integer(v, &mut buf).unwrap_or(0);
        assert_eq!(
            parse_frame(buf.get(..n).unwrap_or(&[])),
            Ok((RespFrame::Integer(v), b"".as_slice()))
        );
    }

    // BulkString present / empty / null
    let n = encode_bulk_string(Some(b"hello"), &mut buf).unwrap_or(0);
    assert_eq!(
        parse_frame(buf.get(..n).unwrap_or(&[])),
        Ok((RespFrame::BulkString(Some(b"hello")), b"".as_slice()))
    );
    let n = encode_bulk_string(Some(b""), &mut buf).unwrap_or(0);
    assert_eq!(
        parse_frame(buf.get(..n).unwrap_or(&[])),
        Ok((RespFrame::BulkString(Some(b"")), b"".as_slice()))
    );
    let n = encode_bulk_string(None, &mut buf).unwrap_or(0);
    assert_eq!(
        parse_frame(buf.get(..n).unwrap_or(&[])),
        Ok((RespFrame::BulkString(None), b"".as_slice()))
    );

    // ArrayHeader present / null
    let n = encode_array_header(Some(2), &mut buf).unwrap_or(0);
    assert_eq!(
        parse_frame(buf.get(..n).unwrap_or(&[])),
        Ok((RespFrame::ArrayHeader(Some(2)), b"".as_slice()))
    );
    let n = encode_array_header(None, &mut buf).unwrap_or(0);
    assert_eq!(
        parse_frame(buf.get(..n).unwrap_or(&[])),
        Ok((RespFrame::ArrayHeader(None), b"".as_slice()))
    );

    // Streaming multi-frame parse
    let stream = b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n";
    let (f1, rest) = match parse_frame(stream) {
        Ok(v) => v,
        Err(_) => panic!("f1"),
    };
    let (f2, rest) = match parse_frame(rest) {
        Ok(v) => v,
        Err(_) => panic!("f2"),
    };
    let (f3, rest) = match parse_frame(rest) {
        Ok(v) => v,
        Err(_) => panic!("f3"),
    };
    assert_eq!(f1, RespFrame::ArrayHeader(Some(2)));
    assert_eq!(f2, RespFrame::BulkString(Some(b"GET")));
    assert_eq!(f3, RespFrame::BulkString(Some(b"key")));
    assert!(rest.is_empty());
}

#[test]
fn resp_rejections_and_enomem() {
    let mut buf = [0u8; 32];

    // Embedded CR/LF in simple string
    assert_eq!(encode_simple_string(b"bad\r\nline", &mut buf), Err(Errno::Einval));
    assert_eq!(encode_simple_string(b"bad\nline", &mut buf), Err(Errno::Einval));

    // Missing CRLF / invalid prefix / invalid length
    assert_eq!(parse_frame(b""), Err(Errno::Einval));
    assert_eq!(parse_frame(b"+OK"), Err(Errno::Einval));
    assert_eq!(parse_frame(b"?nope\r\n"), Err(Errno::Einval));
    assert_eq!(parse_frame(b":abc\r\n"), Err(Errno::Einval));
    assert_eq!(parse_frame(b"$-2\r\n"), Err(Errno::Einval));
    assert_eq!(parse_frame(b"*-2\r\n"), Err(Errno::Einval));
    assert_eq!(parse_frame(b"$4\r\nab\r\n"), Err(Errno::Einval));
    assert_eq!(parse_frame(b"$2\r\nabXX"), Err(Errno::Einval));

    // Enomem
    let mut tiny = [0u8; 2];
    assert_eq!(encode_simple_string(b"OK", &mut tiny), Err(Errno::Enomem));
    assert_eq!(encode_integer(123, &mut tiny), Err(Errno::Enomem));
    assert_eq!(encode_bulk_string(None, &mut tiny), Err(Errno::Enomem));
    assert_eq!(encode_array_header(None, &mut tiny), Err(Errno::Enomem));
}
