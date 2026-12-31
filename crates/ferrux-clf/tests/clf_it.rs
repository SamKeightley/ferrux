use ferrux_clf::{ClfEntry, parse_line};
use ferrux_types::Errno;

#[test]
fn clf_parse_valid_numeric_dash_and_crlf() {
    let line = b"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] \"GET /apache_pb.gif HTTP/1.0\" 200 2326\r\n";
    let entry = parse_line(line).expect("valid clf line");
    assert_eq!(
        entry,
        ClfEntry {
            host: b"127.0.0.1",
            ident: b"-",
            authuser: b"frank",
            timestamp: b"10/Oct/2000:13:55:36 -0700",
            request: b"GET /apache_pb.gif HTTP/1.0",
            status: 200,
            bytes: Some(2326),
        }
    );

    let line_dash = b"203.0.113.5 user1 - [30/Dec/2026:12:00:00 +0000] \"HEAD /health HTTP/1.1\" 304 -\n";
    let entry_dash = parse_line(line_dash).expect("valid clf dash bytes");
    assert_eq!(entry_dash.host, b"203.0.113.5");
    assert_eq!(entry_dash.ident, b"user1");
    assert_eq!(entry_dash.authuser, b"-");
    assert_eq!(entry_dash.status, 304);
    assert_eq!(entry_dash.bytes, None);

    let line_no_eol = b"::1 - - [30/Dec/2026:12:00:01 +0000] \"POST /api HTTP/1.1\" 599 0";
    let entry_no_eol = parse_line(line_no_eol).expect("valid clf no eol");
    assert_eq!(entry_no_eol.status, 599);
    assert_eq!(entry_no_eol.bytes, Some(0));
}

#[test]
fn clf_rejections() {
    assert_eq!(parse_line(b""), Err(Errno::Einval));
    assert_eq!(parse_line(b"\r\n"), Err(Errno::Einval));

    // Missing/unclosed bracket.
    assert_eq!(
        parse_line(b"127.0.0.1 - - 10/Oct/2000:13:55:36] \"GET / HTTP/1.0\" 200 10"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line(b"127.0.0.1 - - [10/Oct/2000:13:55:36 \"GET / HTTP/1.0\" 200 10"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line(b"127.0.0.1 - - [] \"GET / HTTP/1.0\" 200 10"),
        Err(Errno::Einval)
    );

    // Missing/unclosed quote or empty request.
    assert_eq!(
        parse_line(b"127.0.0.1 - - [t] GET / HTTP/1.0\" 200 10"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line(b"127.0.0.1 - - [t] \"GET / HTTP/1.0 200 10"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line(b"127.0.0.1 - - [t] \"\" 200 10"), Err(Errno::Einval));

    // Invalid status codes.
    assert_eq!(parse_line(b"127.0.0.1 - - [t] \"GET /\" 099 10"), Err(Errno::Einval));
    assert_eq!(parse_line(b"127.0.0.1 - - [t] \"GET /\" 600 10"), Err(Errno::Einval));
    assert_eq!(parse_line(b"127.0.0.1 - - [t] \"GET /\" 20 10"), Err(Errno::Einval));
    assert_eq!(parse_line(b"127.0.0.1 - - [t] \"GET /\" 2000 10"), Err(Errno::Einval));
    assert_eq!(parse_line(b"127.0.0.1 - - [t] \"GET /\" 20x 10"), Err(Errno::Einval));

    // Invalid bytes field.
    assert_eq!(parse_line(b"127.0.0.1 - - [t] \"GET /\" 200 abc"), Err(Errno::Einval));
    assert_eq!(parse_line(b"127.0.0.1 - - [t] \"GET /\" 200 -1"), Err(Errno::Einval));

    // Trailing extra token / whitespace.
    assert_eq!(
        parse_line(b"127.0.0.1 - - [t] \"GET /\" 200 10 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line(b"127.0.0.1 - - [t] \"GET /\" 200 10 \"ref\" \"ua\""),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line(b"127.0.0.1 - - [t] \"GET /\" 200 10 "), Err(Errno::Einval));
}