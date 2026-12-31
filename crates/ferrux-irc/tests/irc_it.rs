use ferrux_irc::{IRC_MAX_LINE_LEN, IrcMessage, encode_message};
use ferrux_types::Errno;

#[test]
fn privmsg_numeric_and_ping_round_trips() {
    let mut buf = [0u8; IRC_MAX_LINE_LEN];

    // PRIVMSG with IRCv3 tags, prefix, param, and trailing
    let privmsg = IrcMessage {
        tags: Some(b"time=2026-12-30T12:00:00Z;badge=1"),
        prefix: Some(b"alice!a@example.com"),
        command: b"PRIVMSG",
        params: b"#ferrux",
        trailing: Some(b"hello world!"),
    };
    let n1 = match encode_message(&privmsg, &mut buf) {
        Ok(n) => n,
        Err(_) => unreachable!("PRIVMSG encode must succeed"),
    };
    let s1 = match buf.get(..n1) {
        Some(s) => s,
        None => unreachable!("slice fits"),
    };
    assert_eq!(
        s1,
        b"@time=2026-12-30T12:00:00Z;badge=1 :alice!a@example.com PRIVMSG #ferrux :hello world!\r\n"
    );
    assert_eq!(IrcMessage::parse_message(s1), Ok(privmsg));

    // Numeric 001 welcome
    let welcome = IrcMessage {
        tags: None,
        prefix: Some(b"irc.example.com"),
        command: b"001",
        params: b"alice",
        trailing: Some(b"Welcome to the network"),
    };
    let n2 = match encode_message(&welcome, &mut buf) {
        Ok(n) => n,
        Err(_) => unreachable!("001 encode must succeed"),
    };
    let s2 = match buf.get(..n2) {
        Some(s) => s,
        None => unreachable!("slice fits"),
    };
    assert_eq!(IrcMessage::parse_message(s2), Ok(welcome));

    // PING / PONG without prefix
    let ping = IrcMessage {
        tags: None,
        prefix: None,
        command: b"PING",
        params: b"",
        trailing: Some(b"server1"),
    };
    let n3 = match encode_message(&ping, &mut buf) {
        Ok(n) => n,
        Err(_) => unreachable!("PING encode must succeed"),
    };
    let s3 = match buf.get(..n3) {
        Some(s) => s,
        None => unreachable!("slice fits"),
    };
    assert_eq!(s3, b"PING :server1\r\n");
    assert_eq!(IrcMessage::parse_message(s3), Ok(ping));

    let pong = IrcMessage {
        command: b"PONG",
        ..ping
    };
    assert_eq!(IrcMessage::parse_message(b"PONG :server1"), Ok(pong));
}

#[test]
fn validation_and_short_buffer_errors() {
    // Empty, missing command, embedded CR/LF/NUL
    assert_eq!(IrcMessage::parse_message(b""), Err(Errno::Einval));
    assert_eq!(IrcMessage::parse_message(b"\r\n"), Err(Errno::Einval));
    assert_eq!(IrcMessage::parse_message(b":prefix\r\n"), Err(Errno::Einval));
    assert_eq!(IrcMessage::parse_message(b"@tags\r\n"), Err(Errno::Einval));
    assert_eq!(
        IrcMessage::parse_message(b"PRIVMSG #a :hi\r\nthere\r\n"),
        Err(Errno::Einval)
    );
    assert_eq!(
        IrcMessage::parse_message(b"PRIVMSG #a :hi\0there\r\n"),
        Err(Errno::Einval)
    );
    assert_eq!(IrcMessage::parse_message(b"12\r\n"), Err(Errno::Einval));
    assert_eq!(IrcMessage::parse_message(b"1234\r\n"), Err(Errno::Einval));

    // Encode errors: empty command, embedded CRLF/NUL, short buffer
    let mut out = [0u8; 32];
    let bad_cmd = IrcMessage {
        tags: None,
        prefix: None,
        command: b"",
        params: b"",
        trailing: None,
    };
    assert_eq!(encode_message(&bad_cmd, &mut out), Err(Errno::Einval));

    let bad_crlf = IrcMessage {
        command: b"NOTICE",
        trailing: Some(b"a\nb"),
        ..bad_cmd
    };
    assert_eq!(encode_message(&bad_crlf, &mut out), Err(Errno::Einval));

    let ping = IrcMessage {
        command: b"PING",
        trailing: Some(b"token"),
        ..bad_cmd
    };
    let mut short = [0u8; 8];
    assert_eq!(encode_message(&ping, &mut short), Err(Errno::Enomem));
}
