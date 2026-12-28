// SPDX-License-Identifier: GPL-2.0 OR MIT
//! Shell-style glob matching matching Linux `lib/glob.c`.
//!
//! Metacharacters are `?`, `*`, `[` and `\`. Character classes are
//! complemented by a leading `!`, not `^`. An opening bracket without a
//! matching close is matched literally. `/` and leading `.` are ordinary
//! characters.

fn byte_at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

fn str_byte(s: &[u8], i: usize, limit: Option<usize>) -> u8 {
    if limit.is_some_and(|end| i >= end) {
        return 0;
    }
    byte_at(s, i)
}

fn glob_match_str(pat: &[u8], s: &[u8], limit: Option<usize>) -> bool {
    let mut pat_i = 0usize;
    let mut str_i = 0usize;
    let mut back_pat = None;
    let mut back_str = None;

    loop {
        let c = str_byte(s, str_i, limit);
        let mut d = byte_at(pat, pat_i);
        pat_i += 1;
        str_i += 1;

        let mut literal = false;
        match d {
            b'?' => {
                if c == 0 {
                    return false;
                }
            }
            b'*' => {
                if byte_at(pat, pat_i) == 0 {
                    return true;
                }
                back_pat = Some(pat_i);
                str_i -= 1;
                back_str = Some(str_i);
            }
            b'[' => {
                if c == 0 {
                    return false;
                }
                let inverted = byte_at(pat, pat_i) == b'!';
                let mut class = if inverted { pat_i + 1 } else { pat_i };
                let mut a = byte_at(pat, class);
                class += 1;
                let mut matched = false;
                let mut malformed = false;
                loop {
                    let mut b = a;
                    if a == 0 {
                        malformed = true;
                        break;
                    }
                    if byte_at(pat, class) == b'-' && byte_at(pat, class + 1) != b']' {
                        b = byte_at(pat, class + 1);
                        if b == 0 {
                            malformed = true;
                            break;
                        }
                        class += 2;
                    }
                    if a <= c && c <= b {
                        matched = true;
                    }
                    a = byte_at(pat, class);
                    class += 1;
                    if a == b']' {
                        break;
                    }
                }
                if malformed {
                    literal = true;
                } else if matched == inverted {
                    if !backtrack(c, &mut pat_i, &mut str_i, back_pat, &mut back_str) {
                        return false;
                    }
                } else {
                    pat_i = class;
                }
            }
            b'\\' => {
                d = byte_at(pat, pat_i);
                pat_i += 1;
                literal = true;
            }
            _ => {
                literal = true;
            }
        }

        if literal {
            if c == d {
                if d == 0 {
                    return true;
                }
            } else if !backtrack(c, &mut pat_i, &mut str_i, back_pat, &mut back_str) {
                return false;
            }
        }
    }
}

fn backtrack(
    c: u8,
    pat_i: &mut usize,
    str_i: &mut usize,
    back_pat: Option<usize>,
    back_str: &mut Option<usize>,
) -> bool {
    if c == 0 {
        return false;
    }
    let Some(saved_pat) = back_pat else {
        return false;
    };
    let Some(saved_str) = *back_str else {
        return false;
    };
    *pat_i = saved_pat;
    *back_str = Some(saved_str + 1);
    *str_i = saved_str + 1;
    true
}

/// Linux `glob_match`. The pattern must match the entire string.
#[must_use]
pub fn glob_match(pat: &[u8], s: &[u8]) -> bool {
    glob_match_str(pat, s, None)
}

/// Linux `glob_match_len`. Reads at most `len` bytes of `s`. A NUL still
/// terminates the string.
#[must_use]
pub fn glob_match_len(pat: &[u8], s: &[u8], len: usize) -> bool {
    glob_match_str(pat, s, Some(len.min(s.len())))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: &[(&[u8], &[u8], bool)] = &[
        (b"a", b"a", true),
        (b"a", b"b", false),
        (b"a", b"aa", false),
        (b"a", b"", false),
        (b"", b"", true),
        (b"", b"a", false),
        (b"[a]", b"a", true),
        (b"[a]", b"b", false),
        (b"[!a]", b"a", false),
        (b"[!a]", b"b", true),
        (b"[ab]", b"a", true),
        (b"[ab]", b"b", true),
        (b"[ab]", b"c", false),
        (b"[!ab]", b"c", true),
        (b"[a-c]", b"b", true),
        (b"[a-c]", b"d", false),
        (b"[a-c-e-g]", b"-", true),
        (b"[a-c-e-g]", b"d", false),
        (b"[a-c-e-g]", b"f", true),
        (b"[]a-ceg-ik[]", b"a", true),
        (b"[]a-ceg-ik[]", b"]", true),
        (b"[]a-ceg-ik[]", b"[", true),
        (b"[]a-ceg-ik[]", b"h", true),
        (b"[]a-ceg-ik[]", b"f", false),
        (b"[!]a-ceg-ik[]", b"h", false),
        (b"[!]a-ceg-ik[]", b"]", false),
        (b"[!]a-ceg-ik[]", b"f", true),
        (b"?", b"a", true),
        (b"?", b"aa", false),
        (b"??", b"a", false),
        (b"?x?", b"axb", true),
        (b"?x?", b"abx", false),
        (b"?x?", b"xab", false),
        (b"*??", b"a", false),
        (b"*??", b"ab", true),
        (b"*??", b"abc", true),
        (b"*??", b"abcd", true),
        (b"??*", b"a", false),
        (b"??*", b"ab", true),
        (b"??*", b"abc", true),
        (b"??*", b"abcd", true),
        (b"?*?", b"a", false),
        (b"?*?", b"ab", true),
        (b"?*?", b"abc", true),
        (b"?*?", b"abcd", true),
        (b"*b", b"b", true),
        (b"*b", b"ab", true),
        (b"*b", b"ba", false),
        (b"*b", b"bb", true),
        (b"*b", b"abb", true),
        (b"*b", b"bab", true),
        (b"*bc", b"abbc", true),
        (b"*bc", b"bc", true),
        (b"*bc", b"bbc", true),
        (b"*bc", b"bcbc", true),
        (b"*ac*", b"abacadaeafag", true),
        (b"*ac*ae*ag*", b"abacadaeafag", true),
        (b"*a*b*[bc]*[ef]*g*", b"abacadaeafag", true),
        (b"*a*b*[ef]*[cd]*g*", b"abacadaeafag", false),
        (b"*abcd*", b"abcabcabcabcdefg", true),
        (b"*ab*cd*", b"abcabcabcabcdefg", true),
        (b"*abcd*abcdef*", b"abcabcdabcdeabcdefg", true),
        (b"*abcd*", b"abcabcabcabcefg", false),
        (b"*ab*cd*", b"abcabcabcabcefg", false),
    ];

    #[test]
    fn glob_match_matches_linux_kunit() {
        for &(pat, s, expected) in CASES {
            assert_eq!(glob_match(pat, s), expected, "pat={pat:?} str={s:?}");
        }
    }

    #[test]
    fn glob_match_len_stops_at_bound_or_nul() {
        assert!(glob_match_len(b"ab", b"abcd", 2));
        assert!(!glob_match_len(b"abc", b"abcd", 2));
        assert!(glob_match_len(b"ab", b"ab\0cd", 4));
        assert!(!glob_match_len(b"abcd", b"ab\0cd", 4));
        assert!(glob_match(br"\*", b"*"));
        assert!(!glob_match(br"\*", b"a"));
        assert!(glob_match(b"[abc", b"[abc"));
    }
}
