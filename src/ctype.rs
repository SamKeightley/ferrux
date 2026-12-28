// SPDX-License-Identifier: GPL-2.0
//! Linux `lib/ctype.c` character classifiers.
//!
//! The table matches Linux `_ctype`, including Latin-1 letters and the
//! non-breaking space at `0xA0`. `isdigit` is ASCII `0-9` only.

const U: u8 = 0x01;
const L: u8 = 0x02;
const D: u8 = 0x04;
const C: u8 = 0x08;
const P: u8 = 0x10;
const S: u8 = 0x20;
const X: u8 = 0x40;
const SP: u8 = 0x80;

/// Linux `_ctype`.
pub const CTYPE: [u8; 256] = [
    C,
    C,
    C,
    C,
    C,
    C,
    C,
    C, // 0-7
    C,
    C | S,
    C | S,
    C | S,
    C | S,
    C | S,
    C,
    C, // 8-15
    C,
    C,
    C,
    C,
    C,
    C,
    C,
    C, // 16-23
    C,
    C,
    C,
    C,
    C,
    C,
    C,
    C, // 24-31
    S | SP,
    P,
    P,
    P,
    P,
    P,
    P,
    P, // 32-39
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P, // 40-47
    D,
    D,
    D,
    D,
    D,
    D,
    D,
    D, // 48-55
    D,
    D,
    P,
    P,
    P,
    P,
    P,
    P, // 56-63
    P,
    U | X,
    U | X,
    U | X,
    U | X,
    U | X,
    U | X,
    U, // 64-71
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U, // 72-79
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U, // 80-87
    U,
    U,
    U,
    P,
    P,
    P,
    P,
    P, // 88-95
    P,
    L | X,
    L | X,
    L | X,
    L | X,
    L | X,
    L | X,
    L, // 96-103
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L, // 104-111
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L, // 112-119
    L,
    L,
    L,
    P,
    P,
    P,
    P,
    C, // 120-127
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0, // 128-143
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0, // 144-159
    S | SP,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P, // 160-175
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P,
    P, // 176-191
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    U, // 192-207
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    P,
    U,
    U,
    U,
    U,
    U,
    U,
    U,
    L, // 208-223
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L, // 224-239
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    P,
    L,
    L,
    L,
    L,
    L,
    L,
    L,
    L, // 240-255
];

fn mask(c: u8) -> u8 {
    CTYPE[c as usize]
}

/// Linux `isalnum`.
#[must_use]
pub fn isalnum(c: u8) -> bool {
    mask(c) & (U | L | D) != 0
}

/// Linux `isalpha`.
#[must_use]
pub fn isalpha(c: u8) -> bool {
    mask(c) & (U | L) != 0
}

/// Linux `iscntrl`.
#[must_use]
pub fn iscntrl(c: u8) -> bool {
    mask(c) & C != 0
}

/// Linux `isdigit`.
#[must_use]
pub fn isdigit(c: u8) -> bool {
    c.is_ascii_digit()
}

/// Linux `isgraph`.
#[must_use]
pub fn isgraph(c: u8) -> bool {
    mask(c) & (P | U | L | D) != 0
}

/// Linux `islower`.
#[must_use]
pub fn islower(c: u8) -> bool {
    mask(c) & L != 0
}

/// Linux `isprint`.
#[must_use]
pub fn isprint(c: u8) -> bool {
    mask(c) & (P | U | L | D | SP) != 0
}

/// Linux `ispunct`.
#[must_use]
pub fn ispunct(c: u8) -> bool {
    mask(c) & P != 0
}

/// Linux `isspace`.
#[must_use]
pub fn isspace(c: u8) -> bool {
    mask(c) & S != 0
}

/// Linux `isupper`.
#[must_use]
pub fn isupper(c: u8) -> bool {
    mask(c) & U != 0
}

/// Linux `isxdigit`.
#[must_use]
pub fn isxdigit(c: u8) -> bool {
    mask(c) & (D | X) != 0
}

/// Linux `isascii`.
#[must_use]
pub fn isascii(c: u8) -> bool {
    c <= 0x7f
}

/// Linux `toascii`.
#[must_use]
pub fn toascii(c: u8) -> u8 {
    c & 0x7f
}

/// Linux `tolower`.
#[must_use]
pub fn tolower(c: u8) -> u8 {
    if isupper(c) {
        c.wrapping_add(b'a' - b'A')
    } else {
        c
    }
}

/// Linux `toupper`.
#[must_use]
pub fn toupper(c: u8) -> u8 {
    if islower(c) {
        c.wrapping_sub(b'a' - b'A')
    } else {
        c
    }
}

/// Linux `isodigit`.
#[must_use]
pub fn isodigit(c: u8) -> bool {
    (b'0'..=b'7').contains(&c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctype_classifiers_match_linux_table() {
        assert!(isdigit(b'0') && isdigit(b'9') && !isdigit(b'a'));
        assert!(isxdigit(b'f') && isxdigit(b'F') && !isxdigit(b'g'));
        assert!(isodigit(b'7') && !isodigit(b'8'));
        assert!(isalnum(b'A') && isalnum(b'9') && !isalnum(b'!'));
        assert!(isalpha(b'z') && !isalpha(b'0'));
        assert!(islower(b'a') && isupper(b'A'));
        assert!(iscntrl(0) && iscntrl(0x7f) && !iscntrl(b' '));
        assert!(ispunct(b'!') && !ispunct(b'A'));
        assert!(isprint(b' ') && isprint(b'~') && !isprint(0x7f));
        assert!(isgraph(b'!') && !isgraph(b' '));
        assert!(isspace(b'\t') && isspace(b' ') && isspace(0xa0) && !isspace(0));
        assert!(isascii(0x7f) && !isascii(0x80));
        assert_eq!(toascii(0xff), 0x7f);

        assert!(isupper(0xc0) && islower(0xe0) && ispunct(0xd7) && islower(0xff));
        assert!(isprint(0xa0) && isprint(0xa1) && !isgraph(0xa0) && isgraph(0xa1));
        assert!(!isalpha(0x80) && !isprint(0x80));

        assert_eq!(tolower(b'A'), b'a');
        assert_eq!(tolower(0xc0), 0xe0);
        assert_eq!(tolower(b'1'), b'1');
        assert_eq!(toupper(b'a'), b'A');
        assert_eq!(toupper(0xe0), 0xc0);
        assert_eq!(toupper(0xff), 0xdf);
    }
}
