//! Deterministic, zero-allocation OAuth 2.0 Authorization header and Bearer
//! token codec (RFC 6750).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Canonical `Bearer` authorization scheme name.
pub const SCHEME_BEARER: &[u8] = b"Bearer";
/// Canonical `Basic` authorization scheme name.
pub const SCHEME_BASIC: &[u8] = b"Basic";

/// Parsed HTTP `Authorization` header borrowing slices from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthHeader<'a> {
    /// RFC 6750 Bearer token (`Bearer <b64token>`).
    Bearer(&'a [u8]),
    /// HTTP Basic credentials (`Basic <token>`).
    Basic(&'a [u8]),
    /// Any other authentication scheme and parameter slice.
    Other {
        /// Authentication scheme token.
        scheme: &'a [u8],
        /// Raw parameter bytes following the single space separator.
        params: &'a [u8],
    },
}

/// Returns `true` if `s` is a valid RFC 6750 `b64token`.
///
/// Grammar: `1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`.
pub fn is_b64token(s: &[u8]) -> bool {
    let mut end = s.len();
    while end > 0 {
        let prev = end.saturating_sub(1);
        if s.get(prev) == Some(&b'=') {
            end = prev;
        } else {
            break;
        }
    }
    let body = match s.get(..end) {
        Some(b) => b,
        None => return false,
    };
    !body.is_empty() && body.iter().all(|&b| is_b64_char(b))
}

/// Parses an HTTP `Authorization` header value into an [`AuthHeader`].
///
/// Matches `Bearer` and `Basic` ASCII case-insensitively with a single space
/// separator, validates [`is_b64token`] for `Bearer` and non-empty params for
/// `Basic`/`Other`, and rejects malformed inputs with [`Errno::Einval`].
pub fn parse_authorization(val: &[u8]) -> Result<AuthHeader<'_>, Errno> {
    let space = val.iter().position(|&b| b == b' ').ok_or(Errno::Einval)?;
    let scheme = val.get(..space).ok_or(Errno::Einval)?;
    let params_start = space.checked_add(1).ok_or(Errno::Einval)?;
    let params = val.get(params_start..).ok_or(Errno::Einval)?;

    if scheme.is_empty() || params.is_empty() {
        return Err(Errno::Einval);
    }

    if scheme.eq_ignore_ascii_case(SCHEME_BEARER) {
        if !is_b64token(params) {
            return Err(Errno::Einval);
        }
        Ok(AuthHeader::Bearer(params))
    } else if scheme.eq_ignore_ascii_case(SCHEME_BASIC) {
        if params.iter().any(u8::is_ascii_whitespace) {
            return Err(Errno::Einval);
        }
        Ok(AuthHeader::Basic(params))
    } else {
        Ok(AuthHeader::Other { scheme, params })
    }
}

/// Encodes `Bearer <token>` into `out`.
///
/// Validates [`is_b64token`] (`Errno::Einval`) and returns [`Errno::Enomem`]
/// if `out` is too short.
pub fn encode_bearer(token: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
    if !is_b64token(token) {
        return Err(Errno::Einval);
    }
    let prefix_len = SCHEME_BEARER.len().checked_add(1).ok_or(Errno::Enomem)?;
    let total = prefix_len.checked_add(token.len()).ok_or(Errno::Enomem)?;
    let dst = out.get_mut(..total).ok_or(Errno::Enomem)?;

    if let Some(s) = dst.get_mut(..SCHEME_BEARER.len()) {
        s.copy_from_slice(SCHEME_BEARER);
    }
    if let Some(sp) = dst.get_mut(SCHEME_BEARER.len()) {
        *sp = b' ';
    }
    if let Some(t) = dst.get_mut(prefix_len..total) {
        t.copy_from_slice(token);
    }
    Ok(total)
}

const fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
}
