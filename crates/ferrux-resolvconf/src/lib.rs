//! Deterministic, zero-allocation `/etc/resolv.conf` DNS resolver configuration parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// A single parsed `/etc/resolv.conf` directive borrowing slices directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvDirective<'a> {
    /// `nameserver <addr>`
    Nameserver(&'a [u8]),
    /// `domain <name>`
    Domain(&'a [u8]),
    /// `search <list>`
    Search(&'a [u8]),
    /// `sortlist <list>`
    Sortlist(&'a [u8]),
    /// `options <list>`
    Options(&'a [u8]),
}

/// Summary of parsed resolver `options` values with standard defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvOptions {
    /// Threshold number of dots before an initial absolute query (`ndots:N`, default `1`).
    pub ndots: u8,
    /// Per-query timeout in seconds (`timeout:N`, default `5`).
    pub timeout_secs: u8,
    /// Number of query attempts (`attempts:N`, default `2`).
    pub attempts: u8,
    /// Round-robin selection of nameservers (`rotate`, default `false`).
    pub rotate: bool,
    /// Use TCP virtual circuits for queries (`use-vc`, default `false`).
    pub use_vc: bool,
}

impl Default for ResolvOptions {
    fn default() -> Self {
        Self {
            ndots: 1,
            timeout_secs: 5,
            attempts: 2,
            rotate: false,
            use_vc: false,
        }
    }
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
    match line.iter().position(|&b| b == b'#' || b == b';') {
        Some(idx) => line.get(..idx).unwrap_or(line),
        None => line,
    }
}

fn split_token(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let trimmed = trim_ws(s);
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed
        .iter()
        .position(|&b| is_ws(b))
        .unwrap_or(trimmed.len());
    let tok = trimmed.get(..end)?;
    let rest = trim_ws(trimmed.get(end..).unwrap_or(&[]));
    Some((tok, rest))
}

fn parse_u8_digits(s: &[u8]) -> Result<u8, Errno> {
    if s.is_empty() {
        return Err(Errno::Einval);
    }
    let mut acc = 0u8;
    for &b in s {
        if !b.is_ascii_digit() {
            return Err(Errno::Einval);
        }
        let d = b.checked_sub(b'0').ok_or(Errno::Einval)?;
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(Errno::Einval)?;
    }
    Ok(acc)
}

/// Scans the next `/etc/resolv.conf` directive from `buf`.
///
/// Handles `\r\n` and `\n` endings, skips blank lines and `#`/`;` comments, strips inline
/// `#`/`;` comments, and requires a non-empty argument for every recognized directive.
/// Rejects unknown directives or missing arguments with [`Errno::Einval`]. Returns `Ok(None)`
/// at EOF.
pub fn next_directive(buf: &[u8]) -> Result<Option<(ResolvDirective<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (raw_line, next) = split_line(rest);
        rest = next;

        let line = trim_ws(strip_comment(raw_line));
        if line.is_empty() {
            continue;
        }

        let (kw, arg) = split_token(line).ok_or(Errno::Einval)?;
        if arg.is_empty() {
            return Err(Errno::Einval);
        }

        let directive = match kw {
            b"nameserver" => ResolvDirective::Nameserver(arg),
            b"domain" => ResolvDirective::Domain(arg),
            b"search" => ResolvDirective::Search(arg),
            b"sortlist" => ResolvDirective::Sortlist(arg),
            b"options" => ResolvDirective::Options(arg),
            _ => return Err(Errno::Einval),
        };
        return Ok(Some((directive, rest)));
    }
    Ok(None)
}

/// Iterates the next whitespace-separated token from a `search`, `options`, or `sortlist` slice.
#[must_use]
pub fn next_token(slice: &[u8]) -> Option<(&[u8], &[u8])> {
    split_token(slice)
}

/// Parses all `options` directives in `buf` into a [`ResolvOptions`] summary.
///
/// Starts from standard defaults (`ndots=1`, `timeout_secs=5`, `attempts=2`, `rotate=false`,
/// `use_vc=false`), applies `ndots:N`, `timeout:N`, `attempts:N`, `rotate`, and `use-vc`,
/// and ignores unknown options. Rejects invalid numeric option values with [`Errno::Einval`].
pub fn parse_options_summary(buf: &[u8]) -> Result<ResolvOptions, Errno> {
    let mut opts = ResolvOptions::default();
    let mut rest = buf;

    while let Some((directive, next)) = next_directive(rest)? {
        rest = next;
        if let ResolvDirective::Options(raw) = directive {
            let mut tok_rest = raw;
            while let Some((tok, after_tok)) = next_token(tok_rest) {
                tok_rest = after_tok;
                if let Some(n) = tok.strip_prefix(b"ndots:") {
                    opts.ndots = parse_u8_digits(n)?;
                } else if let Some(n) = tok.strip_prefix(b"timeout:") {
                    opts.timeout_secs = parse_u8_digits(n)?;
                } else if let Some(n) = tok.strip_prefix(b"attempts:") {
                    opts.attempts = parse_u8_digits(n)?;
                } else if tok == b"rotate" {
                    opts.rotate = true;
                } else if tok == b"use-vc" {
                    opts.use_vc = true;
                }
            }
        }
    }

    Ok(opts)
}
