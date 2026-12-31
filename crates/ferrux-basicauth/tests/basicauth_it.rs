use ferrux_basicauth::{AuthScheme, decode_basic, encode_basic, parse_authorization};
use ferrux_types::Errno;

#[test]
fn basicauth_parse_and_roundtrip() {
    // Case-insensitive Basic and Bearer parsing with OWS trimming.
    assert_eq!(
        parse_authorization(b"  basic   dXNlcjpwYXNz \t"),
        Ok(AuthScheme::Basic(b"dXNlcjpwYXNz"))
    );
    assert_eq!(
        parse_authorization(b"bEaReR tok_123.abc-xyz"),
        Ok(AuthScheme::Bearer(b"tok_123.abc-xyz"))
    );

    // Known RFC 7617 example: Aladdin:open sesame -> QWxhZGRpbjpvcGVuIHNlc2FtZQ==
    let mut enc = [0u8; 128];
    let mut dec = [0u8; 128];
    let n = encode_basic(b"Aladdin", b"open sesame", &mut enc).expect("encode rfc");
    assert_eq!(
        enc.get(..n).unwrap_or_default(),
        b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
    );
    let AuthScheme::Basic(tok) =
        parse_authorization(enc.get(..n).unwrap_or_default()).expect("parse rfc")
    else {
        panic!("expected Basic scheme");
    };
    assert_eq!(
        decode_basic(tok, &mut dec),
        Ok((b"Aladdin".as_slice(), b"open sesame".as_slice()))
    );

    // Colon in password and empty password.
    let n = encode_basic(b"svc", b"p:a:ss", &mut enc).expect("encode colon pass");
    let AuthScheme::Basic(tok) =
        parse_authorization(enc.get(..n).unwrap_or_default()).expect("parse colon pass")
    else {
        panic!("expected Basic scheme");
    };
    assert_eq!(
        decode_basic(tok, &mut dec),
        Ok((b"svc".as_slice(), b"p:a:ss".as_slice()))
    );

    let n = encode_basic(b"user", b"", &mut enc).expect("encode empty pass");
    let AuthScheme::Basic(tok) =
        parse_authorization(enc.get(..n).unwrap_or_default()).expect("parse empty pass")
    else {
        panic!("expected Basic scheme");
    };
    assert_eq!(
        decode_basic(tok, &mut dec),
        Ok((b"user".as_slice(), b"".as_slice()))
    );
}

#[test]
fn basicauth_rejections() {
    let mut enc = [0u8; 64];
    let mut dec = [0u8; 64];

    // Scheme/token errors.
    assert_eq!(parse_authorization(b""), Err(Errno::Einval));
    assert_eq!(parse_authorization(b"Digest abc"), Err(Errno::Einval));
    assert_eq!(parse_authorization(b"Basic"), Err(Errno::Einval));
    assert_eq!(parse_authorization(b"Basic   "), Err(Errno::Einval));
    assert_eq!(parse_authorization(b"Bearer bad token"), Err(Errno::Einval));
    assert_eq!(parse_authorization(b"Bearer tok\r\n"), Err(Errno::Einval));

    // Colon in username.
    assert_eq!(encode_basic(b"a:b", b"pw", &mut enc), Err(Errno::Einval));

    // Invalid Base64 / padding / missing colon.
    assert_eq!(decode_basic(b"", &mut dec), Err(Errno::Einval));
    assert_eq!(decode_basic(b"abc", &mut dec), Err(Errno::Einval));
    assert_eq!(decode_basic(b"@@@@", &mut dec), Err(Errno::Einval));
    assert_eq!(decode_basic(b"====", &mut dec), Err(Errno::Einval));
    assert_eq!(decode_basic(b"AA==AAAA", &mut dec), Err(Errno::Einval));
    // "nocolon" base64 = "bm9jb2xvbg=="
    assert_eq!(decode_basic(b"bm9jb2xvbg==", &mut dec), Err(Errno::Einval));

    // Short buffers.
    let mut tiny = [0u8; 6];
    assert_eq!(encode_basic(b"a", b"b", &mut tiny), Err(Errno::Enomem));
    let mut tiny_dec = [0u8; 2];
    assert_eq!(decode_basic(b"dXNlcjpwYXNz", &mut tiny_dec), Err(Errno::Enomem));
}
