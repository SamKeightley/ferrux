use ferrux_logfmt::{Pair, encode_pair, next_pair};
use ferrux_types::Errno;

#[test]
fn logfmt_scan_stream_bare_unquoted_quoted() {
    let input = b"  \t level=info msg=\"hello world\" path=\"c:\\\\tmp\\\"log\" debug empty=\"\" status=200\r\n  ";
    let mut rest: &[u8] = input;
    let mut pairs = Vec::new();
    while let Some((pair, next)) = next_pair(rest).expect("valid logfmt") {
        pairs.push(pair);
        rest = next;
    }

    assert_eq!(
        pairs,
        vec![
            Pair {
                key: b"level",
                value: Some(b"info"),
            },
            Pair {
                key: b"msg",
                value: Some(b"hello world"),
            },
            Pair {
                key: b"path",
                value: Some(br#"c:\\tmp\"log"#),
            },
            Pair {
                key: b"debug",
                value: None,
            },
            Pair {
                key: b"empty",
                value: Some(b""),
            },
            Pair {
                key: b"status",
                value: Some(b"200"),
            },
        ]
    );
    assert_eq!(next_pair(b"   \t\r\n").expect("ws only"), None);
    assert_eq!(next_pair(b"").expect("empty"), None);
}

#[test]
fn logfmt_encode_roundtrip_and_errors() {
    let mut buf = [0u8; 128];

    // Bare flag round-trip.
    let n = encode_pair(b"dry_run", None, &mut buf).expect("encode flag");
    assert_eq!(buf.get(..n).unwrap_or_default(), b"dry_run");
    assert_eq!(
        next_pair(buf.get(..n).unwrap_or_default()).expect("decode flag"),
        Some((
            Pair {
                key: b"dry_run",
                value: None
            },
            &b""[..]
        ))
    );

    // Unquoted value round-trip.
    let n = encode_pair(b"code", Some(b"200"), &mut buf).expect("encode unquoted");
    assert_eq!(buf.get(..n).unwrap_or_default(), b"code=200");
    assert_eq!(
        next_pair(buf.get(..n).unwrap_or_default()).expect("decode unquoted"),
        Some((
            Pair {
                key: b"code",
                value: Some(b"200")
            },
            &b""[..]
        ))
    );

    // Auto-quoted value with spaces, '=', '"', and '\'.
    let n = encode_pair(b"msg", Some(br#"a=b "c" \d"#), &mut buf).expect("encode quoted");
    assert_eq!(buf.get(..n).unwrap_or_default(), br#"msg="a=b \"c\" \\d""#);
    assert_eq!(
        next_pair(buf.get(..n).unwrap_or_default()).expect("decode quoted"),
        Some((
            Pair {
                key: b"msg",
                value: Some(br#"a=b \"c\" \\d"#)
            },
            &b""[..]
        ))
    );

    // Empty value auto-quoted so it round-trips.
    let n = encode_pair(b"opt", Some(b""), &mut buf).expect("encode empty");
    assert_eq!(buf.get(..n).unwrap_or_default(), br#"opt="""#);
    assert_eq!(
        next_pair(buf.get(..n).unwrap_or_default()).expect("decode empty"),
        Some((
            Pair {
                key: b"opt",
                value: Some(b"")
            },
            &b""[..]
        ))
    );

    // Invalid keys.
    assert_eq!(encode_pair(b"", Some(b"x"), &mut buf), Err(Errno::Einval));
    assert_eq!(encode_pair(b"a=b", None, &mut buf), Err(Errno::Einval));
    assert_eq!(encode_pair(b"a b", None, &mut buf), Err(Errno::Einval));
    assert_eq!(encode_pair(b"a\"b", None, &mut buf), Err(Errno::Einval));

    // Short buffer.
    let mut tiny = [0u8; 4];
    assert_eq!(
        encode_pair(b"level", Some(b"info"), &mut tiny),
        Err(Errno::Enomem)
    );
    assert_eq!(
        encode_pair(b"k", Some(b"hello world"), &mut tiny),
        Err(Errno::Enomem)
    );

    // Scanner rejections.
    assert_eq!(next_pair(b"msg=\"unclosed"), Err(Errno::Einval));
    assert_eq!(next_pair(b"msg=\"bad\\n\""), Err(Errno::Einval));
    assert_eq!(next_pair(b"msg=\"ok\"extra"), Err(Errno::Einval));
    assert_eq!(next_pair(b"key="), Err(Errno::Einval));
    assert_eq!(next_pair(b"key= next=1"), Err(Errno::Einval));
    assert_eq!(next_pair(b"=val"), Err(Errno::Einval));
    assert_eq!(next_pair(b"bad\"key=1"), Err(Errno::Einval));
    assert_eq!(next_pair(b"k=foo\"bar"), Err(Errno::Einval));
}