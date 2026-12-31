//! Deterministic, zero-allocation SemVer 2.0 parser, precedence comparator, and range matcher.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use ferrux_types::Errno;

/// Parsed SemVer 2.0 version borrowing pre-release and build metadata from the input string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version<'a> {
    /// Major version number.
    pub major: u64,
    /// Minor version number.
    pub minor: u64,
    /// Patch version number.
    pub patch: u64,
    /// Optional pre-release identifier string (without leading `-`).
    pub pre: Option<&'a str>,
    /// Optional build metadata string (without leading `+`).
    pub build: Option<&'a str>,
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn parse_numeric_u64(s: &str) -> Result<u64, Errno> {
    if s.is_empty() {
        return Err(Errno::Einval);
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(Errno::Einval);
    }
    let mut acc: u64 = 0;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let digit = u64::from(b.saturating_sub(b'0'));
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(Errno::Einval)?;
    }
    Ok(acc)
}

fn validate_pre(pre: &str) -> Result<(), Errno> {
    if pre.is_empty() {
        return Err(Errno::Einval);
    }
    for ident in pre.split('.') {
        if ident.is_empty() || !ident.bytes().all(is_ident_byte) {
            return Err(Errno::Einval);
        }
        if is_all_digits(ident) && ident.len() > 1 && ident.starts_with('0') {
            return Err(Errno::Einval);
        }
    }
    Ok(())
}

fn validate_build(build: &str) -> Result<(), Errno> {
    if build.is_empty() {
        return Err(Errno::Einval);
    }
    for ident in build.split('.') {
        if ident.is_empty() || !ident.bytes().all(is_ident_byte) {
            return Err(Errno::Einval);
        }
    }
    Ok(())
}

fn cmp_numeric_str(a: &str, b: &str) -> Ordering {
    // Valid SemVer numeric identifiers have no leading zeros, so length orders magnitude.
    match a.len().cmp(&b.len()) {
        Ordering::Equal => a.as_bytes().cmp(b.as_bytes()),
        other => other,
    }
}

fn cmp_pre(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => {
            let mut ia = pa.split('.');
            let mut ib = pb.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(sa), Some(sb)) => {
                        let na = is_all_digits(sa);
                        let nb = is_all_digits(sb);
                        let ord = match (na, nb) {
                            (true, true) => cmp_numeric_str(sa, sb),
                            (true, false) => Ordering::Less,
                            (false, true) => Ordering::Greater,
                            (false, false) => sa.as_bytes().cmp(sb.as_bytes()),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

/// Strictly parse a SemVer 2.0 version string without allocating.
///
/// Rejects missing minor/patch, leading zeros in numeric core or pre-release identifiers,
/// empty identifiers, invalid characters, and `u64` overflow with `Errno::Einval`.
pub fn parse(s: &str) -> Result<Version<'_>, Errno> {
    let (without_build, build) = match s.split_once('+') {
        Some((head, b)) => {
            validate_build(b)?;
            (head, Some(b))
        }
        None => (s, None),
    };

    let (core, pre) = match without_build.split_once('-') {
        Some((head, p)) => {
            validate_pre(p)?;
            (head, Some(p))
        }
        None => (without_build, None),
    };

    let mut parts = core.split('.');
    let major_s = parts.next().ok_or(Errno::Einval)?;
    let minor_s = parts.next().ok_or(Errno::Einval)?;
    let patch_s = parts.next().ok_or(Errno::Einval)?;
    if parts.next().is_some() {
        return Err(Errno::Einval);
    }

    Ok(Version {
        major: parse_numeric_u64(major_s)?,
        minor: parse_numeric_u64(minor_s)?,
        patch: parse_numeric_u64(patch_s)?,
        pre,
        build,
    })
}

impl Version<'_> {
    /// Compare two versions using SemVer 2.0 section 11 precedence rules.
    ///
    /// Build metadata is ignored; release versions outrank pre-releases; numeric
    /// pre-release identifiers compare numerically and sort before alphanumeric ones.
    pub fn cmp_precedence(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| cmp_pre(self.pre, other.pre))
    }

    /// Check caret-style (`^req`) compatibility including `0.x.y` and `0.0.z` rules.
    pub fn is_compatible(&self, req: &Self) -> bool {
        if self.cmp_precedence(req) == Ordering::Less {
            return false;
        }
        if req.major > 0 {
            self.major == req.major
        } else if req.minor > 0 {
            self.major == 0 && self.minor == req.minor
        } else {
            self.major == 0 && self.minor == 0 && self.patch == req.patch
        }
    }
}

/// Return `true` if `version` satisfies the half-open interval `[min, max_exclusive)`.
pub fn matches_range(
    version: &Version<'_>,
    min: Option<&Version<'_>>,
    max_exclusive: Option<&Version<'_>>,
) -> bool {
    if let Some(lo) = min
        && version.cmp_precedence(lo) == Ordering::Less
    {
        return false;
    }
    if let Some(hi) = max_exclusive
        && version.cmp_precedence(hi) != Ordering::Less
    {
        return false;
    }
    true
}