use ferrux_json::{JsonLexer, JsonToken, MAX_SUPPORTED_DEPTH, hash_state, validate_json};
use ferrux_types::Errno;

#[test]
fn valid_nested_objects_and_arrays() {
    let sample = br#"
    {
        "name": "ferrux",
        "version": 1,
        "flags": [true, false, null],
        "empty_obj": {},
        "empty_arr": [],
        "nested": { "a": [1, -2.5, 3e+4, 4.0E-2] }
    }
    "#;
    assert_eq!(validate_json(sample, 8), Ok(()));
    assert_eq!(validate_json(br#"42"#, 0), Ok(()));
    assert_eq!(validate_json(br#"  "hi"  "#, 0), Ok(()));
    assert_eq!(validate_json(br#"null"#, 0), Ok(()));
}

#[test]
fn escapes_and_numbers_tokenize_accurately() {
    let input = br#"["a\"b\\c\/d\b\f\n\r\t\u0041\u1fAf", 0, -0, 12.34, -5.6e-7]"#;
    let mut lexer = JsonLexer::new(input);

    assert_eq!(lexer.next(), Some(Ok(JsonToken::LBracket)));
    assert_eq!(
        lexer.next(),
        Some(Ok(JsonToken::String(
            br#"a\"b\\c\/d\b\f\n\r\t\u0041\u1fAf"#
        )))
    );
    assert_eq!(lexer.next(), Some(Ok(JsonToken::Comma)));
    assert_eq!(lexer.next(), Some(Ok(JsonToken::Number(b"0"))));
    assert_eq!(lexer.next(), Some(Ok(JsonToken::Comma)));
    assert_eq!(lexer.next(), Some(Ok(JsonToken::Number(b"-0"))));
    assert_eq!(lexer.next(), Some(Ok(JsonToken::Comma)));
    assert_eq!(lexer.next(), Some(Ok(JsonToken::Number(b"12.34"))));
    assert_eq!(lexer.next(), Some(Ok(JsonToken::Comma)));
    assert_eq!(lexer.next(), Some(Ok(JsonToken::Number(b"-5.6e-7"))));
    assert_eq!(lexer.next(), Some(Ok(JsonToken::RBracket)));
    assert_eq!(lexer.next(), None);
}

#[test]
fn rejects_invalid_syntax_trailing_commas_and_depth_exceeded() {
    let bad_inputs: &[&[u8]] = &[
        b"",
        b"   \t\r\n",
        b"[1,]",
        b"{\"a\": 1,}",
        b"[,1]",
        b"{,\"a\":1}",
        b"{1: 2}",
        b"{\"a\" 1}",
        b"{\"a\":}",
        b"[1, 2",
        b"1 2",
        b"{}[]",
        b"\"unterminated",
        b"\"bad\\xescape\"",
        b"\"short\\u123\"",
        b"\"hex\\u123g\"",
        b"\"ctrl\x07\"",
        b"01",
        b"-",
        b"1.",
        b"1e",
        b"1e+",
        b"tru",
        b"fals",
        b"nul",
        b"{]",
        b"[}",
    ];
    for &bad in bad_inputs {
        assert_eq!(validate_json(bad, 16), Err(Errno::Einval));
    }

    assert_eq!(validate_json(br#"[[]]"#, 1), Err(Errno::Eoverflow));
    assert_eq!(validate_json(br#"[[]]"#, 2), Ok(()));
    assert_eq!(validate_json(br#"{}"#, 0), Err(Errno::Eoverflow));
    assert_eq!(
        validate_json(br#"0"#, MAX_SUPPORTED_DEPTH.saturating_add(1)),
        Err(Errno::E2big)
    );
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let a = br#"{"k": 1, "v": true}"#;
    let b = br#"{  "k" : 1 , "v" : true  }"#;
    let c = br#"{"k": 2, "v": true}"#;

    assert_eq!(hash_state(a), hash_state(b));
    assert_ne!(hash_state(a), hash_state(c));
    assert_eq!(hash_state(br#"{"bad": }"#), hash_state(br#"{"bad": }"#));

    let l1 = JsonLexer::new(a);
    let l2 = JsonLexer::new(a);
    assert_eq!(l1.hash_state(), l2.hash_state());
    assert_ne!(l1.hash_state(), JsonLexer::new(c).hash_state());
}