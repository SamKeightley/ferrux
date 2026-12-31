//! Deterministic, zero-allocation YAML line-level event scanner (subset:
//! documents, sequences, mappings, and comments).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Parsed YAML line-level event borrowing slices directly from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YamlEvent<'a> {
    /// Document start marker (`---`).
    DocStart,
    /// Document end marker (`...`).
    DocEnd,
    /// Sequence item (`- value`).
    SeqItem {
        /// Leading space indentation count.
        indent: usize,
        /// Trimmed item value bytes.
        value: &'a [u8],
    },
    /// Mapping entry (`key: value` or `key:`).
    Mapping {
        /// Leading space indentation count.
        indent: usize,
        /// Trimmed mapping key bytes.
        key: &'a [u8],
        /// Trimmed mapping value bytes (empty for nested blocks).
        value: &'a [u8],
    },
}

/// Scans the next YAML event from `buf`.
///
/// Skips blank lines and `#` comment lines, strips trailing `# comment`
/// outside quotes, handles `\r\n` and `\n`, rejects tab indentation or missing
/// `:` on non-sequence lines with [`Errno::Einval`], and returns `Ok(None)` at EOF.
pub fn next_event(mut buf: &[u8]) -> Result<Option<(YamlEvent<'_>, &[u8])>, Errno> {
    while !buf.is_empty() {
        let (raw_line, rest) = take_line(buf);
        buf = rest;

        let indent = count_indent(raw_line)?;
        let content = raw_line.get(indent..).ok_or(Errno::Einval)?;
        let stripped = strip_comment_outside_quotes(content);
        let trimmed = trim_ascii_ws(stripped);
        if trimmed.is_empty() {
            continue;
        }

        if indent == 0 && trimmed == b"---" {
            return Ok(Some((YamlEvent::DocStart, buf)));
        }
        if indent == 0 && trimmed == b"..." {
            return Ok(Some((YamlEvent::DocEnd, buf)));
        }

        if trimmed == b"-" {
            return Ok(Some((
                YamlEvent::SeqItem {
                    indent,
                    value: &[],
                },
                buf,
            )));
        }
        if let Some(item_rest) = trimmed.strip_prefix(b"- ") {
            return Ok(Some((
                YamlEvent::SeqItem {
                    indent,
                    value: trim_ascii_ws(item_rest),
                },
                buf,
            )));
        }

        let colon = find_colon_outside_quotes(trimmed).ok_or(Errno::Einval)?;
        let key = trim_ascii_ws(trimmed.get(..colon).ok_or(Errno::Einval)?);
        let val_start = colon.checked_add(1).ok_or(Errno::Einval)?;
        let value = trim_ascii_ws(trimmed.get(val_start..).ok_or(Errno::Einval)?);
        if key.is_empty() {
            return Err(Errno::Einval);
        }

        return Ok(Some((YamlEvent::Mapping { indent, key, value }, buf)));
    }

    Ok(None)
}

fn take_line(buf: &[u8]) -> (&[u8], &[u8]) {
    match buf.iter().position(|&b| b == b'\n') {
        Some(lf) => {
            let raw = buf.get(..lf).unwrap_or(&[]);
            let line = raw.strip_suffix(b"\r").unwrap_or(raw);
            let next = lf.saturating_add(1);
            let rest = buf.get(next..).unwrap_or(&[]);
            (line, rest)
        }
        None => {
            let line = buf.strip_suffix(b"\r").unwrap_or(buf);
            (line, &[])
        }
    }
}

fn count_indent(line: &[u8]) -> Result<usize, Errno> {
    let mut count: usize = 0;
    for &b in line {
        if b == b' ' {
            count = count.checked_add(1).ok_or(Errno::Einval)?;
        } else if b == b'\t' {
            return Err(Errno::Einval);
        } else {
            break;
        }
    }
    Ok(count)
}

fn strip_comment_outside_quotes(line: &[u8]) -> &[u8] {
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i: usize = 0;
    while let Some(&b) = line.get(i) {
        if escaped {
            escaped = false;
            i = i.saturating_add(1);
            continue;
        }
        if quote == Some(b'"') && b == b'\\' {
            escaped = true;
            i = i.saturating_add(1);
            continue;
        }
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'#' => {
                return line.get(..i).unwrap_or(&[]);
            }
            _ => {}
        }
        i = i.saturating_add(1);
    }
    line
}

fn find_colon_outside_quotes(line: &[u8]) -> Option<usize> {
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i: usize = 0;
    while let Some(&b) = line.get(i) {
        if escaped {
            escaped = false;
            i = i.saturating_add(1);
            continue;
        }
        if quote == Some(b'"') && b == b'\\' {
            escaped = true;
            i = i.saturating_add(1);
            continue;
        }
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b':' => return Some(i),
            _ => {}
        }
        i = i.saturating_add(1);
    }
    None
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = s.get(1..).unwrap_or(&[]);
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            let end = s.len().saturating_sub(1);
            s = s.get(..end).unwrap_or(&[]);
        } else {
            break;
        }
    }
    s
}
