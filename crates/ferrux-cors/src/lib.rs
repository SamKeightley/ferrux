//! Deterministic, zero-allocation CORS preflight and header policy evaluator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Allowed origin specification for a CORS policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginMatch<'a> {
    Any,
    Exact(&'a [u8]),
    List(&'a [&'a [u8]]),
}

/// CORS policy configuration borrowing all slices from the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorsPolicy<'a> {
    pub allowed_origins: OriginMatch<'a>,
    pub allowed_methods: &'a [&'a [u8]],
    pub allowed_headers: &'a [&'a [u8]],
    pub allow_credentials: bool,
    pub max_age_secs: Option<u32>,
}

/// Incoming CORS preflight request parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreflightRequest<'a> {
    pub origin: &'a [u8],
    pub method: &'a [u8],
    pub request_headers: &'a [&'a [u8]],
}

/// Evaluated CORS preflight response directives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreflightDecision<'a> {
    pub allow_origin: &'a [u8],
    pub allow_credentials: bool,
    pub max_age_secs: Option<u32>,
}

fn has_crlf(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b == b'\r' || b == b'\n')
}

fn is_invalid_token(bytes: &[u8]) -> bool {
    bytes.is_empty() || has_crlf(bytes)
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Validates a CORS policy configuration.
///
/// Rejects wildcard origins when `allow_credentials` is true, empty origin
/// lists, and empty or CR/LF-containing origins, methods, or header names.
pub fn validate_policy(policy: &CorsPolicy<'_>) -> Result<(), Errno> {
    match policy.allowed_origins {
        OriginMatch::Any => {
            if policy.allow_credentials {
                return Err(Errno::Einval);
            }
        }
        OriginMatch::Exact(origin) => {
            if is_invalid_token(origin) || (policy.allow_credentials && origin == b"*") {
                return Err(Errno::Einval);
            }
        }
        OriginMatch::List(list) => {
            if list.is_empty() {
                return Err(Errno::Einval);
            }
            for &origin in list {
                if is_invalid_token(origin) || (policy.allow_credentials && origin == b"*") {
                    return Err(Errno::Einval);
                }
            }
        }
    }

    for &method in policy.allowed_methods {
        if is_invalid_token(method) {
            return Err(Errno::Einval);
        }
    }
    for &header in policy.allowed_headers {
        if is_invalid_token(header) {
            return Err(Errno::Einval);
        }
    }
    Ok(())
}

/// Evaluates an incoming CORS preflight request against `policy`.
///
/// Performs origin validation, exact HTTP method matching, and case-insensitive
/// header name matching. Rejects invalid policies, disallowed origins, methods,
/// or headers, and CR/LF injection attempts with `Errno::Einval`.
pub fn evaluate_preflight<'a>(
    policy: &CorsPolicy<'a>,
    req: &PreflightRequest<'a>,
) -> Result<PreflightDecision<'a>, Errno> {
    validate_policy(policy)?;

    if is_invalid_token(req.origin) || is_invalid_token(req.method) {
        return Err(Errno::Einval);
    }

    let allow_origin = match policy.allowed_origins {
        OriginMatch::Any => b"*",
        OriginMatch::Exact(expected) => {
            if req.origin == expected {
                req.origin
            } else {
                return Err(Errno::Einval);
            }
        }
        OriginMatch::List(list) => {
            if list.contains(&req.origin) {
                req.origin
            } else {
                return Err(Errno::Einval);
            }
        }
    };

    if !policy.allowed_methods.contains(&req.method) {
        return Err(Errno::Einval);
    }

    for &req_hdr in req.request_headers {
        if is_invalid_token(req_hdr) {
            return Err(Errno::Einval);
        }
        let allowed = policy
            .allowed_headers
            .iter()
            .any(|&h| h.eq_ignore_ascii_case(req_hdr));
        if !allowed {
            return Err(Errno::Einval);
        }
    }

    Ok(PreflightDecision {
        allow_origin,
        allow_credentials: policy.allow_credentials,
        max_age_secs: policy.max_age_secs,
    })
}

/// Parses a comma-separated, OWS-trimmed HTTP header token list into `out`.
///
/// Returns the number of tokens written, `Errno::Einval` if `value` contains
/// CR/LF bytes, or `Errno::Enomem` if `out` is too small.
pub fn parse_header_list<'a>(value: &'a [u8], out: &mut [&'a [u8]]) -> Result<usize, Errno> {
    if has_crlf(value) {
        return Err(Errno::Einval);
    }
    let mut count = 0usize;
    for part in value.split(|&b| b == b',') {
        let token = trim_ows(part);
        if token.is_empty() {
            continue;
        }
        let slot = out.get_mut(count).ok_or(Errno::Enomem)?;
        *slot = token;
        count = count.checked_add(1).ok_or(Errno::Enomem)?;
    }
    Ok(count)
}