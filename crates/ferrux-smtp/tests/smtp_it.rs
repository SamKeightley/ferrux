use ferrux_smtp::{
    SMTP_PORT, SMTP_SUBMISSION_PORT, SMTPS_PORT, SmtpCommand, SmtpReply, dot_unstuff_line,
    encode_reply, parse_command, parse_reply,
};
use ferrux_types::Errno;

#[test]
fn smtp_commands_replies_and_dot_unstuffing() {
    assert_eq!(SMTP_PORT, 25);
    assert_eq!(SMTP_SUBMISSION_PORT, 587);
    assert_eq!(SMTPS_PORT, 465);

    assert_eq!(
        parse_command(b"EHLO client.example.com\r\n"),
        Ok(SmtpCommand {
            verb: b"EHLO",
            arg: b"client.example.com",
        })
    );
    assert_eq!(
        parse_command(b"MAIL FROM:<alice@example.com>\r\n"),
        Ok(SmtpCommand {
            verb: b"MAIL",
            arg: b"FROM:<alice@example.com>",
        })
    );
    assert_eq!(
        parse_command(b"RCPT TO:<bob@example.com>"),
        Ok(SmtpCommand {
            verb: b"RCPT",
            arg: b"TO:<bob@example.com>",
        })
    );
    assert_eq!(
        parse_command(b"DATA\r\n"),
        Ok(SmtpCommand {
            verb: b"DATA",
            arg: b"",
        })
    );
    assert_eq!(
        parse_command(b"QUIT\r\n"),
        Ok(SmtpCommand {
            verb: b"QUIT",
            arg: b"",
        })
    );

    // Single-line and multi-line reply round-trips
    let mut buf = [0u8; 64];
    let n1 = match encode_reply(250, true, b"mail.example.com", &mut buf) {
        Ok(n) => n,
        Err(_) => panic!("encode multi reply"),
    };
    assert_eq!(buf.get(..n1), Some(b"250-mail.example.com\r\n".as_slice()));
    assert_eq!(
        parse_reply(buf.get(..n1).unwrap_or(&[])),
        Ok(SmtpReply {
            code: 250,
            more: true,
            text: b"mail.example.com",
        })
    );

    let n2 = match encode_reply(250, false, b"OK", &mut buf) {
        Ok(n) => n,
        Err(_) => panic!("encode final reply"),
    };
    assert_eq!(buf.get(..n2), Some(b"250 OK\r\n".as_slice()));
    assert_eq!(
        parse_reply(buf.get(..n2).unwrap_or(&[])),
        Ok(SmtpReply {
            code: 250,
            more: false,
            text: b"OK",
        })
    );

    // Bare 3-digit reply without text
    assert_eq!(
        parse_reply(b"221\r\n"),
        Ok(SmtpReply {
            code: 221,
            more: false,
            text: b"",
        })
    );

    // RFC 5321 §4.5.2 dot-unstuffing
    assert_eq!(dot_unstuff_line(b"..leading"), b".leading");
    assert_eq!(dot_unstuff_line(b"...triple"), b"..triple");
    assert_eq!(dot_unstuff_line(b".single"), b".single");
    assert_eq!(dot_unstuff_line(b"plain"), b"plain");
    assert_eq!(dot_unstuff_line(b""), b"");
}

#[test]
fn smtp_rejections_and_enomem() {
    // Invalid command verbs
    assert_eq!(parse_command(b"HI\r\n"), Err(Errno::Einval));
    assert_eq!(parse_command(b"EHL1 arg\r\n"), Err(Errno::Einval));
    assert_eq!(parse_command(b""), Err(Errno::Einval));

    // Invalid reply codes and separators
    assert_eq!(parse_reply(b"25\r\n"), Err(Errno::Einval));
    assert_eq!(parse_reply(b"199 Too low\r\n"), Err(Errno::Einval));
    assert_eq!(parse_reply(b"600 Too high\r\n"), Err(Errno::Einval));
    assert_eq!(parse_reply(b"25a Bad digit\r\n"), Err(Errno::Einval));
    assert_eq!(parse_reply(b"250:Bad sep\r\n"), Err(Errno::Einval));

    // Encode invalid code & short buffer
    let mut buf = [0u8; 32];
    assert_eq!(encode_reply(199, false, b"no", &mut buf), Err(Errno::Einval));
    assert_eq!(encode_reply(600, false, b"no", &mut buf), Err(Errno::Einval));
    let mut tiny = [0u8; 7];
    assert_eq!(encode_reply(250, false, b"OK", &mut tiny), Err(Errno::Enomem));
}
