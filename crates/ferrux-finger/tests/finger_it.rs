use ferrux_finger::{FINGER_PORT, FingerQuery, encode_query, parse_query};
use ferrux_types::Errno;

#[test]
fn finger_query_round_trips() {
    assert_eq!(FINGER_PORT, 79);

    let cases = [
        (
            FingerQuery {
                verbose: false,
                user: b"",
                host: None,
            },
            b"\r\n".as_slice(),
        ),
        (
            FingerQuery {
                verbose: true,
                user: b"",
                host: None,
            },
            b"/W\r\n".as_slice(),
        ),
        (
            FingerQuery {
                verbose: false,
                user: b"alice",
                host: None,
            },
            b"alice\r\n".as_slice(),
        ),
        (
            FingerQuery {
                verbose: true,
                user: b"alice",
                host: None,
            },
            b"/W alice\r\n".as_slice(),
        ),
        (
            FingerQuery {
                verbose: false,
                user: b"alice",
                host: Some(b"example.com"),
            },
            b"alice@example.com\r\n".as_slice(),
        ),
        (
            FingerQuery {
                verbose: true,
                user: b"alice",
                host: Some(b"host1@host2"),
            },
            b"/W alice@host1@host2\r\n".as_slice(),
        ),
    ];

    let mut buf = [0u8; 64];
    for (query, expected) in cases {
        let n = match encode_query(&query, &mut buf) {
            Ok(n) => n,
            Err(_) => panic!("encode failed for {query:?}"),
        };
        assert_eq!(buf.get(..n), Some(expected));
        assert_eq!(parse_query(buf.get(..n).unwrap_or(&[])), Ok(query));
    }

    // Multiple spaces after /W
    assert_eq!(
        parse_query(b"/W   bob@host\r\n"),
        Ok(FingerQuery {
            verbose: true,
            user: b"bob",
            host: Some(b"host"),
        })
    );
}

#[test]
fn finger_rejections_and_enomem() {
    assert_eq!(parse_query(b"alice\rbad\r\n"), Err(Errno::Einval));
    assert_eq!(parse_query(b"alice\nbad\r\n"), Err(Errno::Einval));
    assert_eq!(parse_query(b"alice\0bad\r\n"), Err(Errno::Einval));
    assert_eq!(parse_query(b"alice\x07\r\n"), Err(Errno::Einval));
    assert_eq!(parse_query(b"alice\x7F\r\n"), Err(Errno::Einval));

    let mut buf = [0u8; 32];
    assert_eq!(
        encode_query(
            &FingerQuery {
                verbose: false,
                user: b"a\rb",
                host: None,
            },
            &mut buf,
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        encode_query(
            &FingerQuery {
                verbose: false,
                user: b"a",
                host: Some(b"h\0x"),
            },
            &mut buf,
        ),
        Err(Errno::Einval)
    );

    let mut tiny = [0u8; 3];
    assert_eq!(
        encode_query(
            &FingerQuery {
                verbose: true,
                user: b"",
                host: None,
            },
            &mut tiny,
        ),
        Err(Errno::Enomem)
    );
}
