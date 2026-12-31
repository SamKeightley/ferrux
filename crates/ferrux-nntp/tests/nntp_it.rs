use ferrux_nntp::{
    NNTP_MAX_CMD_LEN, NNTP_PORT, NNTPS_PORT, NntpCommand, NntpResponse, dot_unstuff_line,
    encode_response, parse_command, parse_response,
};
use ferrux_types::Errno;

#[test]
fn nntp_commands_responses_and_dot_unstuffing() {
    assert_eq!(NNTP_PORT, 119);
    assert_eq!(NNTPS_PORT, 563);
    assert_eq!(NNTP_MAX_CMD_LEN, 512);

    assert_eq!(
        parse_command(b"CAPABILITIES\r\n"),
        Ok(NntpCommand {
            keyword: b"CAPABILITIES",
            args: b"",
        })
    );
    assert_eq!(
        parse_command(b"GROUP comp.lang.rust\r\n"),
        Ok(NntpCommand {
            keyword: b"GROUP",
            args: b"comp.lang.rust",
        })
    );
    assert_eq!(
        parse_command(b"ARTICLE <msg@example.com>\r\n"),
        Ok(NntpCommand {
            keyword: b"ARTICLE",
            args: b"<msg@example.com>",
        })
    );
    assert_eq!(
        parse_command(b"HEAD 42"),
        Ok(NntpCommand {
            keyword: b"HEAD",
            args: b"42",
        })
    );
    assert_eq!(
        parse_command(b"QUIT\r\n"),
        Ok(NntpCommand {
            keyword: b"QUIT",
            args: b"",
        })
    );

    // 200 / 211 / 220 / 430 round-trips
    let mut buf = [0u8; 64];
    for (code, text, expected) in [
        (200, b"server ready".as_slice(), b"200 server ready\r\n".as_slice()),
        (211, b"10 1 10 g".as_slice(), b"211 10 1 10 g\r\n".as_slice()),
        (220, b"42 <a@b>".as_slice(), b"220 42 <a@b>\r\n".as_slice()),
        (430, b"".as_slice(), b"430\r\n".as_slice()),
    ] {
        let n = match encode_response(code, text, &mut buf) {
            Ok(n) => n,
            Err(_) => panic!("encode response"),
        };
        assert_eq!(buf.get(..n), Some(expected));
        assert_eq!(
            parse_response(buf.get(..n).unwrap_or(&[])),
            Ok(NntpResponse { code, text })
        );
    }

    assert_eq!(dot_unstuff_line(b"..line"), b".line");
    assert_eq!(dot_unstuff_line(b".single"), b".single");
    assert_eq!(dot_unstuff_line(b"normal"), b"normal");
    assert_eq!(dot_unstuff_line(b""), b"");
}

#[test]
fn nntp_rejections_and_enomem() {
    assert_eq!(parse_command(b"A\r\n"), Err(Errno::Einval));
    assert_eq!(parse_command(b"GR0UP test\r\n"), Err(Errno::Einval));
    assert_eq!(parse_command(b"GROUP\rfoo\r\n"), Err(Errno::Einval));
    assert_eq!(parse_command(b"GROUP\nfoo\r\n"), Err(Errno::Einval));
    assert_eq!(parse_command(b"GROUP\0foo\r\n"), Err(Errno::Einval));

    assert_eq!(parse_response(b"99 too low\r\n"), Err(Errno::Einval));
    assert_eq!(parse_response(b"600 too high\r\n"), Err(Errno::Einval));
    assert_eq!(parse_response(b"200:bad\r\n"), Err(Errno::Einval));
    assert_eq!(parse_response(b"20\r\n"), Err(Errno::Einval));
    assert_eq!(parse_response(b"200 ok\nextra\r\n"), Err(Errno::Einval));

    let mut buf = [0u8; 32];
    assert_eq!(encode_response(99, b"no", &mut buf), Err(Errno::Einval));
    assert_eq!(encode_response(600, b"no", &mut buf), Err(Errno::Einval));
    assert_eq!(encode_response(200, b"a\rb", &mut buf), Err(Errno::Einval));

    let mut tiny = [0u8; 4];
    assert_eq!(encode_response(430, b"", &mut tiny), Err(Errno::Enomem));
}
