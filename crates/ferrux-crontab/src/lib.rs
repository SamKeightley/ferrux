//! Deterministic, zero-allocation POSIX/Vixie crontab parser.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Vixie cron special schedule keywords (`@...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialSchedule {
    /// `@reboot`
    Reboot,
    /// `@yearly` / `@annually`
    Yearly,
    /// `@monthly`
    Monthly,
    /// `@weekly`
    Weekly,
    /// `@daily` / `@midnight`
    Daily,
    /// `@hourly`
    Hourly,
}

/// A parsed cron schedule borrowing field slices from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CronSchedule<'a> {
    /// Special `@...` schedule keyword.
    Special(SpecialSchedule),
    /// Standard 5-field cron schedule.
    Fields {
        /// Minute field (`0-59`).
        minute: &'a [u8],
        /// Hour field (`0-23`).
        hour: &'a [u8],
        /// Day-of-month field (`1-31`).
        dom: &'a [u8],
        /// Month field (`1-12` or names).
        month: &'a [u8],
        /// Day-of-week field (`0-7` or names).
        dow: &'a [u8],
    },
}

/// A single parsed crontab line item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrontabItem<'a> {
    /// Environment variable assignment (`KEY=VALUE`).
    Env {
        /// Variable name.
        key: &'a [u8],
        /// Variable value (outer matching `"` or `'` stripped if present).
        value: &'a [u8],
    },
    /// Scheduled job entry.
    Job {
        /// Parsed schedule.
        schedule: CronSchedule<'a>,
        /// Optional user field (populated when `has_user_field` is `true`).
        user: Option<&'a [u8]>,
        /// Command string to execute.
        command: &'a [u8],
    },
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

fn is_valid_env_key(key: &[u8]) -> bool {
    let Some((&first, rest)) = key.split_first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    rest.iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn strip_matching_quotes(val: &[u8]) -> &[u8] {
    if val.len() >= 2 {
        if let Some(inner) = val.strip_prefix(b"\"").and_then(|s| s.strip_suffix(b"\"")) {
            return inner;
        }
        if let Some(inner) = val.strip_prefix(b"'").and_then(|s| s.strip_suffix(b"'")) {
            return inner;
        }
    }
    val
}

fn parse_env_line(line: &[u8]) -> Option<CrontabItem<'_>> {
    // Only treat as env assignment if '=' appears before any command token with spaces
    // (allowing optional whitespace around '=').
    let eq = line.iter().position(|&b| b == b'=')?;
    let key = trim_ws(line.get(..eq)?);
    if !is_valid_env_key(key) {
        return None;
    }
    let after_eq = eq.checked_add(1)?;
    let raw_val = trim_ws(line.get(after_eq..)?);
    let value = strip_matching_quotes(raw_val);
    Some(CrontabItem::Env { key, value })
}

fn parse_special(tok: &[u8]) -> Result<SpecialSchedule, Errno> {
    if tok.eq_ignore_ascii_case(b"@reboot") {
        Ok(SpecialSchedule::Reboot)
    } else if tok.eq_ignore_ascii_case(b"@yearly") || tok.eq_ignore_ascii_case(b"@annually") {
        Ok(SpecialSchedule::Yearly)
    } else if tok.eq_ignore_ascii_case(b"@monthly") {
        Ok(SpecialSchedule::Monthly)
    } else if tok.eq_ignore_ascii_case(b"@weekly") {
        Ok(SpecialSchedule::Weekly)
    } else if tok.eq_ignore_ascii_case(b"@daily") || tok.eq_ignore_ascii_case(b"@midnight") {
        Ok(SpecialSchedule::Daily)
    } else if tok.eq_ignore_ascii_case(b"@hourly") {
        Ok(SpecialSchedule::Hourly)
    } else {
        Err(Errno::Einval)
    }
}

/// Scans the next crontab item (environment assignment or job) from `buf`.
///
/// Set `has_user_field` to `true` for system crontabs (`/etc/crontab`, `/etc/cron.d/*`) that
/// include a username column between the schedule and command.
///
/// Handles `\r\n` and `\n`, skips blank lines and `#` comment lines, and returns `Ok(None)` at
/// EOF or [`Errno::Einval`] on malformed lines.
pub fn next_item(
    buf: &[u8],
    has_user_field: bool,
) -> Result<Option<(CrontabItem<'_>, &[u8])>, Errno> {
    let mut rest = buf;
    while !rest.is_empty() {
        let (raw_line, next) = split_line(rest);
        rest = next;

        let line = trim_ws(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }

        if let Some(env) = parse_env_line(line) {
            return Ok(Some((env, rest)));
        }

        let (schedule, after_sched) = if line.starts_with(b"@") {
            let (kw, rem) = split_token(line).ok_or(Errno::Einval)?;
            (CronSchedule::Special(parse_special(kw)?), rem)
        } else {
            let (minute, r1) = split_token(line).ok_or(Errno::Einval)?;
            let (hour, r2) = split_token(r1).ok_or(Errno::Einval)?;
            let (dom, r3) = split_token(r2).ok_or(Errno::Einval)?;
            let (month, r4) = split_token(r3).ok_or(Errno::Einval)?;
            let (dow, r5) = split_token(r4).ok_or(Errno::Einval)?;
            (
                CronSchedule::Fields {
                    minute,
                    hour,
                    dom,
                    month,
                    dow,
                },
                r5,
            )
        };

        let (user, command) = if has_user_field {
            let (u, cmd) = split_token(after_sched).ok_or(Errno::Einval)?;
            (Some(u), cmd)
        } else {
            (None, trim_ws(after_sched))
        };

        if command.is_empty() {
            return Err(Errno::Einval);
        }

        return Ok(Some((
            CrontabItem::Job {
                schedule,
                user,
                command,
            },
            rest,
        )));
    }
    Ok(None)
}
