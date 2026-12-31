use ferrux_nats::{NATS_PORT, NatsOp, parse_op};
use ferrux_types::Errno;

#[test]
fn nats_parse_all_ops_and_stream_remainder() {
    assert_eq!(NATS_PORT, 4222);

    let stream = concat!(
        "PING\r\n",
        "PONG\r\n",
        "+OK\r\n",
        "-ERR 'Unknown Protocol Operation'\r\n",
        "SUB foo.bar 1\r\n",
        "SUB foo.* workers 2\r\n",
        "UNSUB 1\r\n",
        "UNSUB 2 5\r\n",
        "PUB foo.bar 5\r\nhello\r\n",
        "PUB foo.bar _INBOX.9 3\r\nhey\r\n",
        "MSG foo.bar 1 5\r\nworld\r\n",
        "MSG foo.bar 2 _INBOX.9 2\r\nok\r\n",
    )
    .as_bytes();

    let expected = [
        NatsOp::Ping,
        NatsOp::Pong,
        NatsOp::Ok,
        NatsOp::Err(b"'Unknown Protocol Operation'"),
        NatsOp::Sub {
            subject: b"foo.bar",
            queue: None,
            sid: b"1",
        },
        NatsOp::Sub {
            subject: b"foo.*",
            queue: Some(b"workers"),
            sid: b"2",
        },
        NatsOp::Unsub {
            sid: b"1",
            max_msgs: None,
        },
        NatsOp::Unsub {
            sid: b"2",
            max_msgs: Some(5),
        },
        NatsOp::Pub {
            subject: b"foo.bar",
            reply_to: None,
            payload: b"hello",
        },
        NatsOp::Pub {
            subject: b"foo.bar",
            reply_to: Some(b"_INBOX.9"),
            payload: b"hey",
        },
        NatsOp::Msg {
            subject: b"foo.bar",
            sid: b"1",
            reply_to: None,
            payload: b"world",
        },
        NatsOp::Msg {
            subject: b"foo.bar",
            sid: b"2",
            reply_to: Some(b"_INBOX.9"),
            payload: b"ok",
        },
    ];

    let mut rem = stream;
    for exp in expected {
        let (op, next) = match parse_op(rem) {
            Ok(v) => v,
            Err(_) => panic!("parse_op failed"),
        };
        assert_eq!(op, exp);
        rem = next;
    }
    assert!(rem.is_empty());
}

#[test]
fn nats_rejections() {
    assert_eq!(parse_op(b""), Err(Errno::Einval));
    assert_eq!(parse_op(b"\r\n"), Err(Errno::Einval));
    assert_eq!(parse_op(b"PING\n"), Err(Errno::Einval)); // missing CR
    assert_eq!(parse_op(b"PING"), Err(Errno::Einval)); // missing CRLF
    assert_eq!(parse_op(b"NOPE\r\n"), Err(Errno::Einval)); // unknown op
    assert_eq!(parse_op(b"PUB foo 5\r\nhi\r\n"), Err(Errno::Einval)); // truncated payload
    assert_eq!(parse_op(b"PUB foo 2\r\nhiXX"), Err(Errno::Einval)); // missing trailing CRLF
    assert_eq!(parse_op(b"PUB foo abc\r\n\r\n"), Err(Errno::Einval)); // bad length
    assert_eq!(parse_op(b"MSG foo 1\r\n"), Err(Errno::Einval)); // missing length
    assert_eq!(parse_op(b"UNSUB 1 bad\r\n"), Err(Errno::Einval)); // bad max_msgs
}
