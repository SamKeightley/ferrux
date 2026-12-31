use ferrux_types::Errno;
use ferrux_xmpp::{
    Jid, StanzaKind, XMPP_CLIENT_PORT, XMPP_SERVER_PORT, classify_stanza, encode_jid, parse_jid,
};

#[test]
fn jid_round_trips_and_constants() {
    assert_eq!(XMPP_CLIENT_PORT, 5222);
    assert_eq!(XMPP_SERVER_PORT, 5269);

    let cases: &[(&[u8], Jid<'_>)] = &[
        (
            b"example.com",
            Jid {
                local: None,
                domain: b"example.com",
                resource: None,
            },
        ),
        (
            b"alice@example.com",
            Jid {
                local: Some(b"alice"),
                domain: b"example.com",
                resource: None,
            },
        ),
        (
            b"example.com/bot",
            Jid {
                local: None,
                domain: b"example.com",
                resource: Some(b"bot"),
            },
        ),
        (
            b"alice@example.com/phone",
            Jid {
                local: Some(b"alice"),
                domain: b"example.com",
                resource: Some(b"phone"),
            },
        ),
        (
            b"alice@example.com/a@b/c",
            Jid {
                local: Some(b"alice"),
                domain: b"example.com",
                resource: Some(b"a@b/c"),
            },
        ),
    ];

    let mut buf = [0u8; 64];
    for &(raw, expected) in cases {
        let parsed = parse_jid(raw);
        assert_eq!(parsed, Ok(expected));

        let written = encode_jid(&expected, &mut buf).unwrap_or(0);
        assert_eq!(buf.get(..written), Some(raw));
    }
}

#[test]
fn stanza_classification() {
    assert_eq!(classify_stanza(b"message"), Some(StanzaKind::Message));
    assert_eq!(classify_stanza(b"presence"), Some(StanzaKind::Presence));
    assert_eq!(classify_stanza(b"iq"), Some(StanzaKind::Iq));
    assert_eq!(classify_stanza(b"MESSAGE"), None);
    assert_eq!(classify_stanza(b"stream"), None);
    assert_eq!(classify_stanza(b""), None);
}

#[test]
fn malformed_jids_and_short_buffer() {
    let bad: &[&[u8]] = &[
        b"",
        b"@example.com",
        b"alice@",
        b"alice@/res",
        b"example.com/",
        b"/res",
        b"a@b@example.com",
        b"a@b@example.com/res",
        b"alice @example.com",
        b"alice@example.com\n",
        b"alice@example.com\x00",
        b"alice@example.com\x7f",
    ];
    for &input in bad {
        assert_eq!(parse_jid(input), Err(Errno::Einval));
    }

    let mut buf = [0u8; 32];
    assert_eq!(
        encode_jid(
            &Jid {
                local: None,
                domain: b"",
                resource: None,
            },
            &mut buf
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        encode_jid(
            &Jid {
                local: Some(b""),
                domain: b"example.com",
                resource: None,
            },
            &mut buf
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        encode_jid(
            &Jid {
                local: Some(b"a@b"),
                domain: b"example.com",
                resource: None,
            },
            &mut buf
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        encode_jid(
            &Jid {
                local: None,
                domain: b"a/b",
                resource: None,
            },
            &mut buf
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        encode_jid(
            &Jid {
                local: None,
                domain: b"example.com",
                resource: Some(b""),
            },
            &mut buf
        ),
        Err(Errno::Einval)
    );

    let mut short = [0u8; 4];
    assert_eq!(
        encode_jid(
            &Jid {
                local: Some(b"alice"),
                domain: b"example.com",
                resource: None,
            },
            &mut short
        ),
        Err(Errno::Enomem)
    );
}
