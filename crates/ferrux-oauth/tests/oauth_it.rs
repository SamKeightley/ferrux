use ferrux_oauth::{
    AuthHeader, SCHEME_BASIC, SCHEME_BEARER, encode_bearer, is_b64token, parse_authorization,
};
use ferrux_types::Errno;

#[test]
fn oauth_parse_and_encode_round_trips() {
    assert_eq!(SCHEME_BEARER, b"Bearer");
    assert_eq!(SCHEME_BASIC, b"Basic");

    assert!(is_b64token(b"mF_9.B5f-4.1JqM"));
    assert!(is_b64token(b"abc+def/ghi=="));
    assert!(is_b64token(b"tok~123="));

    let mut out = [0u8; 64];
    let n = match encode_bearer(b"mF_9.B5f-4.1JqM", &mut out) {
        Ok(n) => n,
        Err(_) => panic!("encode_bearer failed"),
    };
    assert_eq!(out.get(..n), Some(b"Bearer mF_9.B5f-4.1JqM".as_slice()));
    assert_eq!(
        parse_authorization(out.get(..n).unwrap_or(&[])),
        Ok(AuthHeader::Bearer(b"mF_9.B5f-4.1JqM"))
    );

    // Case-insensitive schemes
    assert_eq!(
        parse_authorization(b"bearer abc.def-123="),
        Ok(AuthHeader::Bearer(b"abc.def-123="))
    );
    assert_eq!(
        parse_authorization(b"BASIC dXNlcjpwYXNz"),
        Ok(AuthHeader::Basic(b"dXNlcjpwYXNz"))
    );
    assert_eq!(
        parse_authorization(b"Digest username=\"Mufasa\""),
        Ok(AuthHeader::Other {
            scheme: b"Digest",
            params: b"username=\"Mufasa\"",
        })
    );
}

#[test]
fn oauth_rejections_and_enomem() {
    assert!(!is_b64token(b""));
    assert!(!is_b64token(b"=="));
    assert!(!is_b64token(b"abc=def"));
    assert!(!is_b64token(b"abc def"));
    assert!(!is_b64token(b"abc@def"));

    assert_eq!(parse_authorization(b""), Err(Errno::Einval));
    assert_eq!(parse_authorization(b"Bearer"), Err(Errno::Einval)); // missing space
    assert_eq!(parse_authorization(b"Bearer "), Err(Errno::Einval)); // empty token
    assert_eq!(parse_authorization(b"Bearer  tok"), Err(Errno::Einval)); // double space
    assert_eq!(parse_authorization(b"Bearer a=b"), Err(Errno::Einval)); // mid-token '='
    assert_eq!(parse_authorization(b"Basic "), Err(Errno::Einval));
    assert_eq!(parse_authorization(b"Basic a b"), Err(Errno::Einval));

    // Encode errors
    assert_eq!(encode_bearer(b"bad token", &mut [0u8; 32]), Err(Errno::Einval));
    assert_eq!(encode_bearer(b"abc", &mut [0u8; 9]), Err(Errno::Enomem));
}
