use ferrux_stomp::{STOMP_DEFAULT_PORT, StompFrame, encode_frame, parse_frame};
use ferrux_types::Errno;

type Header<'a> = (&'a [u8], &'a [u8]);
type Case<'a> = (&'a [u8], &'a [Header<'a>], &'a [u8]);

#[test]
fn stomp_round_trips_and_stream_remainder() {
    assert_eq!(STOMP_DEFAULT_PORT, 61613);

    let mut buf = [0u8; 512];
    let mut total = 0usize;

    let cases: [Case<'_>; 4] = [
        (
            b"CONNECT",
            &[
                (b"accept-version", b"1.2"),
                (b"host", b"broker.example"),
            ],
            b"",
        ),
        (
            b"SUBSCRIBE",
            &[(b"id", b"sub-0"), (b"destination", b"/queue/jobs")],
            b"",
        ),
        (
            b"SEND",
            &[
                (b"destination", b"/queue/jobs"),
                (b"content-type", b"text/plain"),
            ],
            b"hello world",
        ),
        (
            b"MESSAGE",
            &[
                (b"subscription", b"sub-0"),
                (b"message-id", b"m-1"),
                (b"content-length", b"5"),
            ],
            b"a\x00b\x00c",
        ),
    ];

    for (cmd, hdrs, body) in cases {
        let dst = match buf.get_mut(total..) {
            Some(s) => s,
            None => panic!("slice out"),
        };
        let n = match encode_frame(cmd, hdrs, body, dst) {
            Ok(n) => n,
            Err(_) => panic!("encode frame"),
        };
        total = total.saturating_add(n);
    }

    let mut rem = buf.get(..total).unwrap_or(&[]);
    let mut parsed_count = 0usize;
    for (cmd, _, body) in cases {
        let (frame, next) = match parse_frame(rem) {
            Ok(v) => v,
            Err(_) => panic!("parse frame"),
        };
        assert_eq!(frame.command, cmd);
        assert_eq!(frame.body, body);
        rem = next;
        parsed_count = parsed_count.saturating_add(1);
    }
    assert_eq!(parsed_count, 4);
    assert!(rem.is_empty());

    // CRLF line endings
    let crlf = b"SEND\r\ndestination:/q\r\n\r\nhi\0tail";
    let (frame, tail) = match parse_frame(crlf) {
        Ok(v) => v,
        Err(_) => panic!("parse crlf frame"),
    };
    assert_eq!(
        frame,
        StompFrame {
            command: b"SEND",
            headers: b"destination:/q\r\n",
            body: b"hi",
        }
    );
    assert_eq!(tail, b"tail");
}

#[test]
fn stomp_rejections_and_enomem() {
    // Empty command / lowercase command
    assert_eq!(parse_frame(b"\n\n\0"), Err(Errno::Einval));
    assert_eq!(parse_frame(b"send\n\n\0"), Err(Errno::Einval));
    // Missing NUL terminator
    assert_eq!(parse_frame(b"SEND\n\nhello"), Err(Errno::Einval));
    // Missing blank line
    assert_eq!(parse_frame(b"SEND\ndest:/q\0"), Err(Errno::Einval));
    // Content-length mismatch (byte at offset is not NUL)
    assert_eq!(
        parse_frame(b"SEND\ncontent-length:3\n\nabcd\0"),
        Err(Errno::Einval)
    );
    // Invalid header key / value on encode
    let mut out = [0u8; 64];
    assert_eq!(encode_frame(b"send", &[], b"", &mut out), Err(Errno::Einval));
    assert_eq!(encode_frame(b"", &[], b"", &mut out), Err(Errno::Einval));
    assert_eq!(
        encode_frame(b"SEND", &[(b"bad:key", b"v")], b"", &mut out),
        Err(Errno::Einval)
    );
    assert_eq!(
        encode_frame(b"SEND", &[(b"k", b"bad\nval")], b"", &mut out),
        Err(Errno::Einval)
    );
    // Short output buffer
    let mut tiny = [0u8; 5];
    assert_eq!(encode_frame(b"SEND", &[], b"hi", &mut tiny), Err(Errno::Enomem));
}
