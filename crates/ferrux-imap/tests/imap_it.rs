use ferrux_imap::{
    IMAP_PORT, IMAPS_PORT, ImapCommand, ImapResponse, ImapStatus, parse_command, parse_literal_len,
    parse_response,
};
use ferrux_types::Errno;

#[test]
fn imap_commands_responses_and_literals() {
    assert_eq!(IMAP_PORT, 143);
    assert_eq!(IMAPS_PORT, 993);

    assert_eq!(
        parse_command(b"A001 LOGIN alice secret\r\n"),
        Ok(ImapCommand {
            tag: b"A001",
            command: b"LOGIN",
            args: b"alice secret",
        })
    );
    assert_eq!(
        parse_command(b"A002 SELECT INBOX\r\n"),
        Ok(ImapCommand {
            tag: b"A002",
            command: b"SELECT",
            args: b"INBOX",
        })
    );
    assert_eq!(
        parse_command(b"A003 FETCH 1:* (FLAGS BODY[])\r\n"),
        Ok(ImapCommand {
            tag: b"A003",
            command: b"FETCH",
            args: b"1:* (FLAGS BODY[])",
        })
    );
    assert_eq!(
        parse_command(b"A004 LOGOUT\r\n"),
        Ok(ImapCommand {
            tag: b"A004",
            command: b"LOGOUT",
            args: b"",
        })
    );

    assert_eq!(
        parse_response(b"A001 OK LOGIN completed\r\n"),
        Ok(ImapResponse::Tagged {
            tag: b"A001",
            status: ImapStatus::Ok,
            text: b"LOGIN completed",
        })
    );
    assert_eq!(
        parse_response(b"A002 no Permission denied\r\n"),
        Ok(ImapResponse::Tagged {
            tag: b"A002",
            status: ImapStatus::No,
            text: b"Permission denied",
        })
    );
    assert_eq!(
        parse_response(b"A003 Bad Syntax error\r\n"),
        Ok(ImapResponse::Tagged {
            tag: b"A003",
            status: ImapStatus::Bad,
            text: b"Syntax error",
        })
    );
    assert_eq!(
        parse_response(b"* 172 EXISTS\r\n"),
        Ok(ImapResponse::Untagged {
            rest: b"172 EXISTS",
        })
    );
    assert_eq!(
        parse_response(b"+ Ready for literal data\r\n"),
        Ok(ImapResponse::Continuation {
            text: b"Ready for literal data",
        })
    );

    assert_eq!(ImapStatus::from_bytes(b"preauth"), Some(ImapStatus::Preauth));
    assert_eq!(ImapStatus::from_bytes(b"BYE"), Some(ImapStatus::Bye));
    assert_eq!(ImapStatus::from_bytes(b"UNKNOWN"), None);

    // RFC 9051 §4.3 literal length suffix
    assert_eq!(parse_literal_len(b"A005 APPEND INBOX {310}\r\n"), Some(310));
    assert_eq!(parse_literal_len(b"A006 APPEND INBOX {42+}\r\n"), Some(42));
    assert_eq!(parse_literal_len(b"A007 NOOP\r\n"), None);
    assert_eq!(parse_literal_len(b"{}\r\n"), None);
    assert_eq!(parse_literal_len(b"{abc}\r\n"), None);
    assert_eq!(parse_literal_len(b"{12+3}\r\n"), None);
}

#[test]
fn imap_rejections() {
    assert_eq!(parse_command(b""), Err(Errno::Einval));
    assert_eq!(parse_command(b"A001\r\n"), Err(Errno::Einval));
    assert_eq!(parse_command(b" LOGIN user pass\r\n"), Err(Errno::Einval));
    assert_eq!(parse_command(b"A001 123\r\n"), Err(Errno::Einval));

    assert_eq!(parse_response(b""), Err(Errno::Einval));
    assert_eq!(parse_response(b"A001\r\n"), Err(Errno::Einval));
    assert_eq!(parse_response(b" OK hi\r\n"), Err(Errno::Einval));
    assert_eq!(parse_response(b"A001 MEH unknown\r\n"), Err(Errno::Einval));
}
