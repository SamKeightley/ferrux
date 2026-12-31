use ferrux_cors::{
    CorsPolicy, OriginMatch, PreflightDecision, PreflightRequest, evaluate_preflight,
    parse_header_list, validate_policy,
};
use ferrux_types::Errno;

#[test]
fn cors_valid_preflights_and_header_list() {
    let mut hdr_buf: [&[u8]; 4] = [b""; 4];
    let n = parse_header_list(b" Content-Type , \tX-Custom-Token , , Authorization ", &mut hdr_buf)
        .expect("parse header list");
    assert_eq!(n, 3);
    let parsed_hdrs = hdr_buf.get(..n).unwrap_or_default();
    assert_eq!(
        parsed_hdrs,
        &[b"Content-Type".as_slice(), b"X-Custom-Token", b"Authorization"]
    );

    // Empty / whitespace-only header list.
    let mut empty_buf: [&[u8]; 1] = [b""];
    assert_eq!(parse_header_list(b"   ,  ", &mut empty_buf), Ok(0));

    // Exact origin with credentials and case-insensitive header matching.
    let policy_exact = CorsPolicy {
        allowed_origins: OriginMatch::Exact(b"https://app.example"),
        allowed_methods: &[b"GET", b"POST"],
        allowed_headers: &[b"content-type", b"x-custom-token", b"authorization"],
        allow_credentials: true,
        max_age_secs: Some(600),
    };
    let req = PreflightRequest {
        origin: b"https://app.example",
        method: b"POST",
        request_headers: parsed_hdrs,
    };
    assert_eq!(
        evaluate_preflight(&policy_exact, &req),
        Ok(PreflightDecision {
            allow_origin: b"https://app.example",
            allow_credentials: true,
            max_age_secs: Some(600),
        })
    );

    // Wildcard origin without credentials.
    let policy_any = CorsPolicy {
        allowed_origins: OriginMatch::Any,
        allowed_methods: &[b"GET"],
        allowed_headers: &[b"x-api-key"],
        allow_credentials: false,
        max_age_secs: None,
    };
    let req_any = PreflightRequest {
        origin: b"https://other.example",
        method: b"GET",
        request_headers: &[b"X-API-KEY"],
    };
    assert_eq!(
        evaluate_preflight(&policy_any, &req_any),
        Ok(PreflightDecision {
            allow_origin: b"*",
            allow_credentials: false,
            max_age_secs: None,
        })
    );

    // List origin with credentials echoes matched origin.
    let origins = [b"https://a.example".as_slice(), b"https://b.example"];
    let policy_list = CorsPolicy {
        allowed_origins: OriginMatch::List(&origins),
        allowed_methods: &[b"DELETE"],
        allowed_headers: &[],
        allow_credentials: true,
        max_age_secs: Some(120),
    };
    let req_list = PreflightRequest {
        origin: b"https://b.example",
        method: b"DELETE",
        request_headers: &[],
    };
    assert_eq!(
        evaluate_preflight(&policy_list, &req_list),
        Ok(PreflightDecision {
            allow_origin: b"https://b.example",
            allow_credentials: true,
            max_age_secs: Some(120),
        })
    );
}

#[test]
fn cors_rejections_and_crlf_injection() {
    // Wildcard with credentials rejected.
    let bad_cred_any = CorsPolicy {
        allowed_origins: OriginMatch::Any,
        allowed_methods: &[b"GET"],
        allowed_headers: &[],
        allow_credentials: true,
        max_age_secs: None,
    };
    assert_eq!(validate_policy(&bad_cred_any), Err(Errno::Einval));

    // Exact or list wildcard with credentials rejected.
    let bad_cred_exact = CorsPolicy {
        allowed_origins: OriginMatch::Exact(b"*"),
        allowed_methods: &[b"GET"],
        allowed_headers: &[],
        allow_credentials: true,
        max_age_secs: None,
    };
    assert_eq!(validate_policy(&bad_cred_exact), Err(Errno::Einval));

    let bad_origins = [b"https://ok.example".as_slice(), b"*"];
    let bad_cred_list = CorsPolicy {
        allowed_origins: OriginMatch::List(&bad_origins),
        allowed_methods: &[b"GET"],
        allowed_headers: &[],
        allow_credentials: true,
        max_age_secs: None,
    };
    assert_eq!(validate_policy(&bad_cred_list), Err(Errno::Einval));

    // CR/LF in policy fields rejected.
    let bad_crlf_policy = CorsPolicy {
        allowed_origins: OriginMatch::Exact(b"https://a.example\r\nX-Evil: 1"),
        allowed_methods: &[b"GET"],
        allowed_headers: &[],
        allow_credentials: false,
        max_age_secs: None,
    };
    assert_eq!(validate_policy(&bad_crlf_policy), Err(Errno::Einval));

    let bad_method_policy = CorsPolicy {
        allowed_origins: OriginMatch::Any,
        allowed_methods: &[b"GET\n"],
        allowed_headers: &[],
        allow_credentials: false,
        max_age_secs: None,
    };
    assert_eq!(validate_policy(&bad_method_policy), Err(Errno::Einval));

    // Disallowed origin / method / header & request CR/LF injection.
    let policy = CorsPolicy {
        allowed_origins: OriginMatch::Exact(b"https://app.example"),
        allowed_methods: &[b"GET", b"POST"],
        allowed_headers: &[b"X-Allowed"],
        allow_credentials: false,
        max_age_secs: None,
    };
    assert_eq!(
        evaluate_preflight(
            &policy,
            &PreflightRequest {
                origin: b"https://evil.example",
                method: b"GET",
                request_headers: &[],
            }
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        evaluate_preflight(
            &policy,
            &PreflightRequest {
                origin: b"https://app.example",
                method: b"get",
                request_headers: &[],
            }
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        evaluate_preflight(
            &policy,
            &PreflightRequest {
                origin: b"https://app.example",
                method: b"GET",
                request_headers: &[b"X-Denied"],
            }
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        evaluate_preflight(
            &policy,
            &PreflightRequest {
                origin: b"https://app.example",
                method: b"GET",
                request_headers: &[b"X-Allowed\r\n"],
            }
        ),
        Err(Errno::Einval)
    );

    // parse_header_list bounds and CR/LF checks.
    let mut one: [&[u8]; 1] = [b""];
    assert_eq!(parse_header_list(b"A, B", &mut one), Err(Errno::Enomem));
    assert_eq!(parse_header_list(b"A\r\nB", &mut one), Err(Errno::Einval));
}