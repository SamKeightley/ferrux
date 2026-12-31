use ferrux_telnet::{
    CMD_AO, CMD_AYT, CMD_BRK, CMD_DM, CMD_DO, CMD_DONT, CMD_EC, CMD_EL, CMD_GA, CMD_IAC, CMD_IP,
    CMD_NOP, CMD_SB, CMD_SE, CMD_WILL, CMD_WONT, TELNET_PORT, TelnetEvent, encode_negotiate,
    parse_next,
};
use ferrux_types::Errno;

#[test]
fn telnet_events_and_negotiate_round_trips() {
    assert_eq!(TELNET_PORT, 23);
    assert_eq!(CMD_SE, 240);
    assert_eq!(CMD_NOP, 241);
    assert_eq!(CMD_DM, 242);
    assert_eq!(CMD_BRK, 243);
    assert_eq!(CMD_IP, 244);
    assert_eq!(CMD_AO, 245);
    assert_eq!(CMD_AYT, 246);
    assert_eq!(CMD_EC, 247);
    assert_eq!(CMD_EL, 248);
    assert_eq!(CMD_GA, 249);
    assert_eq!(CMD_SB, 250);
    assert_eq!(CMD_WILL, 251);
    assert_eq!(CMD_WONT, 252);
    assert_eq!(CMD_DO, 253);
    assert_eq!(CMD_DONT, 254);
    assert_eq!(CMD_IAC, 255);

    // Combined stream: Data, EscapedIac, NOP, AYT, Subnegotiation (with escaped IAC), trailing Data
    let stream = [
        b'h', b'i', CMD_IAC, CMD_IAC, CMD_IAC, CMD_NOP, CMD_IAC, CMD_AYT, CMD_IAC, CMD_SB, 31, 0,
        80, CMD_IAC, CMD_IAC, 24, CMD_IAC, CMD_SE, b'!',
    ];

    let (ev, rest) = match parse_next(&stream) {
        Ok(v) => v,
        Err(_) => panic!("parse data"),
    };
    assert_eq!(ev, TelnetEvent::Data(b"hi"));

    let (ev, rest) = match parse_next(rest) {
        Ok(v) => v,
        Err(_) => panic!("parse escaped iac"),
    };
    assert_eq!(ev, TelnetEvent::EscapedIac);

    let (ev, rest) = match parse_next(rest) {
        Ok(v) => v,
        Err(_) => panic!("parse nop"),
    };
    assert_eq!(ev, TelnetEvent::Command(CMD_NOP));

    let (ev, rest) = match parse_next(rest) {
        Ok(v) => v,
        Err(_) => panic!("parse ayt"),
    };
    assert_eq!(ev, TelnetEvent::Command(CMD_AYT));

    let (ev, rest) = match parse_next(rest) {
        Ok(v) => v,
        Err(_) => panic!("parse sb"),
    };
    assert_eq!(
        ev,
        TelnetEvent::Subnegotiation {
            option: 31,
            payload: &[0, 80, CMD_IAC, CMD_IAC, 24],
        }
    );

    let (ev, rest) = match parse_next(rest) {
        Ok(v) => v,
        Err(_) => panic!("parse trailing data"),
    };
    assert_eq!(ev, TelnetEvent::Data(b"!"));
    assert!(rest.is_empty());

    // WILL / WONT / DO / DONT encode + parse round-trips
    let mut buf = [0u8; 8];
    for verb in [CMD_WILL, CMD_WONT, CMD_DO, CMD_DONT] {
        let n = match encode_negotiate(verb, 1, &mut buf) {
            Ok(n) => n,
            Err(_) => panic!("encode negotiate"),
        };
        assert_eq!(n, 3);
        let (ev, rest) = match parse_next(buf.get(..n).unwrap_or(&[])) {
            Ok(v) => v,
            Err(_) => panic!("parse negotiate"),
        };
        assert_eq!(ev, TelnetEvent::Negotiate { verb, option: 1 });
        assert!(rest.is_empty());
    }
}

#[test]
fn telnet_rejections_and_enomem() {
    assert_eq!(parse_next(&[]), Err(Errno::Einval));
    assert_eq!(parse_next(&[CMD_IAC]), Err(Errno::Einval));
    assert_eq!(parse_next(&[CMD_IAC, 10]), Err(Errno::Einval));
    assert_eq!(parse_next(&[CMD_IAC, CMD_SE]), Err(Errno::Einval));
    assert_eq!(parse_next(&[CMD_IAC, CMD_DO]), Err(Errno::Einval));
    assert_eq!(parse_next(&[CMD_IAC, CMD_SB]), Err(Errno::Einval));
    assert_eq!(parse_next(&[CMD_IAC, CMD_SB, 31, 0, 80]), Err(Errno::Einval));
    assert_eq!(parse_next(&[CMD_IAC, CMD_SB, 31, CMD_IAC]), Err(Errno::Einval));
    assert_eq!(
        parse_next(&[CMD_IAC, CMD_SB, 31, CMD_IAC, CMD_NOP]),
        Err(Errno::Einval)
    );

    let mut buf = [0u8; 4];
    assert_eq!(encode_negotiate(CMD_NOP, 1, &mut buf), Err(Errno::Einval));
    let mut tiny = [0u8; 2];
    assert_eq!(encode_negotiate(CMD_DO, 1, &mut tiny), Err(Errno::Enomem));
}
