//! Deterministic, zero-allocation RFC 9309 `robots.txt` parser and rule matcher.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single parsed `robots.txt` directive borrowing slices directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule<'a> {
    /// `User-agent:` directive value.
    UserAgent(&'a [u8]),
    /// `Allow:` path pattern.
    Allow(&'a [u8]),
    /// `Disallow:` path pattern.
    Disallow(&'a [u8]),
    /// `Sitemap:` URL value.
    Sitemap(&'a [u8]),
    /// `Crawl-delay:` value in whole seconds.
    CrawlDelay(u64),
}

fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if is_ws(first) {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if is_ws(last) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn split_line(buf: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 0usize;
    while let Some(&b) = buf.get(i) {
        if b == b'\n' {
            let line = buf.get(..i).unwrap_or(buf);
            let next = i.checked_add(1).and_then(|n| buf.get(n..)).unwrap_or(&[]);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            return (line, next);
        }
        i = match i.checked_add(1) {
            Some(n) => n,
            None => break,
        };
    }
    let line = buf.strip_suffix(b"\r").unwrap_or(buf);
    (line, &[])
}

fn strip_comment(line: &[u8]) -> &[u8] {
    match line.iter().position(|&b| b == b'#') {
        Some(idx) => line.get(..idx).unwrap_or(line),
        None => line,
    }
}

fn parse_u64_digits(s: &[u8]) -> Result<u64, Errno> {
    if s.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = u64::from(b.checked_sub(b'0').ok_or(Errno::Einval)?);
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(Errno::Einval)?;
    }
    Ok(acc)
}

/// Scans the next recognized `robots.txt` directive from `buf`.
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comments, strips inline `#` comments,
/// trims ASCII whitespace, matches field names case-insensitively, and ignores unknown
/// directives. Rejects non-digit or overflowing `crawl-delay` values with [`Errno::Einval`].
/// Returns `Ok(None)` at EOF.
pub fn next_rule(buf: &[u8]) -> Result<Option<(Rule<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (raw_line, next) = split_line(rest);
        rest = next;

        let line = trim_ws(strip_comment(raw_line));
        if line.is_empty() {
            continue;
        }

        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let field = trim_ws(line.get(..colon).unwrap_or(&[]));
        let after_colon = match colon.checked_add(1) {
            Some(n) => n,
            None => continue,
        };
        let value = trim_ws(line.get(after_colon..).unwrap_or(&[]));

        if field.eq_ignore_ascii_case(b"user-agent") {
            return Ok(Some((Rule::UserAgent(value), rest)));
        }
        if field.eq_ignore_ascii_case(b"allow") {
            return Ok(Some((Rule::Allow(value), rest)));
        }
        if field.eq_ignore_ascii_case(b"disallow") {
            return Ok(Some((Rule::Disallow(value), rest)));
        }
        if field.eq_ignore_ascii_case(b"sitemap") {
            return Ok(Some((Rule::Sitemap(value), rest)));
        }
        if field.eq_ignore_ascii_case(b"crawl-delay") {
            return Ok(Some((Rule::CrawlDelay(parse_u64_digits(value)?), rest)));
        }
    }
    Ok(None)
}

/// Zero-allocation prefix matcher supporting `*` wildcard and trailing `$` anchor.
fn pattern_matches(pattern: &[u8], path: &[u8]) -> bool {
    let (pat, anchored_end) = match pattern.strip_suffix(b"$") {
        Some(p) => (p, true),
        None => (pattern, false),
    };

    let mut pi = 0usize;
    let mut si = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < path.len() {
        if pi >= pat.len() {
            if !anchored_end {
                return true;
            }
            if let Some(sp) = star_pi {
                pi = match sp.checked_add(1) {
                    Some(n) => n,
                    None => return false,
                };
                star_si = match star_si.checked_add(1) {
                    Some(n) => n,
                    None => return false,
                };
                si = star_si;
                continue;
            }
            return false;
        }

        let pb = pat.get(pi).copied();
        let sb = path.get(si).copied();

        if pb == Some(b'*') {
            star_pi = Some(pi);
            star_si = si;
            pi = match pi.checked_add(1) {
                Some(n) => n,
                None => return false,
            };
        } else if pb == sb {
            pi = match pi.checked_add(1) {
                Some(n) => n,
                None => return false,
            };
            si = match si.checked_add(1) {
                Some(n) => n,
                None => return false,
            };
        } else if let Some(sp) = star_pi {
            pi = match sp.checked_add(1) {
                Some(n) => n,
                None => return false,
            };
            star_si = match star_si.checked_add(1) {
                Some(n) => n,
                None => return false,
            };
            si = star_si;
        } else {
            return false;
        }
    }

    while pat.get(pi).copied() == Some(b'*') {
        pi = match pi.checked_add(1) {
            Some(n) => n,
            None => return false,
        };
    }

    pi == pat.len()
}

fn update_best(best: &mut Option<(usize, bool)>, len: usize, allow: bool) {
    let replace = match *best {
        None => true,
        Some((prev_len, prev_allow)) => (len, allow) > (prev_len, prev_allow),
    };
    if replace {
        *best = Some((len, allow));
    }
}

/// Evaluates whether `user_agent` is allowed to fetch `path` according to `robots`.
///
/// Matches exact user-agent groups case-insensitively, falling back to `*` groups if no exact
/// group exists. Supports `*` wildcards and trailing `$` end-of-path anchors; longest matching
/// pattern wins, with `Allow` winning ties over `Disallow`. Empty `Disallow:` allows all, and
/// unmatched paths default to `true`.
pub fn is_allowed(robots: &[u8], user_agent: &[u8], path: &[u8]) -> Result<bool, Errno> {
    let mut rest = robots;
    let mut in_ua_block = false;
    let mut group_exact = false;
    let mut group_wild = false;
    let mut has_exact_group = false;
    let mut exact_best: Option<(usize, bool)> = None;
    let mut wild_best: Option<(usize, bool)> = None;

    while let Some((rule, next)) = next_rule(rest)? {
        rest = next;
        match rule {
            Rule::UserAgent(ua) => {
                if !in_ua_block {
                    group_exact = false;
                    group_wild = false;
                    in_ua_block = true;
                }
                if ua.eq_ignore_ascii_case(user_agent) {
                    group_exact = true;
                    has_exact_group = true;
                } else if ua == b"*" {
                    group_wild = true;
                }
            }
            Rule::Allow(pat) => {
                in_ua_block = false;
                if pat.is_empty() {
                    continue;
                }
                if pattern_matches(pat, path) {
                    if group_exact {
                        update_best(&mut exact_best, pat.len(), true);
                    }
                    if group_wild {
                        update_best(&mut wild_best, pat.len(), true);
                    }
                }
            }
            Rule::Disallow(pat) => {
                in_ua_block = false;
                if pat.is_empty() {
                    continue;
                }
                if pattern_matches(pat, path) {
                    if group_exact {
                        update_best(&mut exact_best, pat.len(), false);
                    }
                    if group_wild {
                        update_best(&mut wild_best, pat.len(), false);
                    }
                }
            }
            Rule::Sitemap(_) | Rule::CrawlDelay(_) => {
                in_ua_block = false;
            }
        }
    }

    let chosen = if has_exact_group {
        exact_best
    } else {
        wild_best
    };

    Ok(chosen.is_none_or(|(_, allow)| allow))
}
