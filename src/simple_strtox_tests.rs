use super::*;
use crate::vsprintf::{PrintfArg, vsnprintf};

const NUMBERS: [u64; 25] = [
    0x0,
    0x1,
    0x7f,
    0x80,
    0x81,
    0xff,
    0x100,
    0x101,
    0x7fff,
    0x8000,
    0x8001,
    0xffff,
    0x10000,
    0x10001,
    0x7fff_ffff,
    0x8000_0000,
    0x8000_0001,
    0xffff_ffff,
    0x1_0000_0000,
    0x1_0000_0001,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    0x8000_0000_0000_0001,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
];

fn format_u(fmt: &[u8], value: u64) -> ([u8; 64], usize) {
    let mut buf = [0u8; 64];
    let n = vsnprintf(&mut buf, fmt, &[PrintfArg::Int(value as i64)]).expect("format");
    (buf, n)
}

fn format_i(fmt: &[u8], value: i64) -> ([u8; 64], usize) {
    let mut buf = [0u8; 64];
    let n = vsnprintf(&mut buf, fmt, &[PrintfArg::Int(value)]).expect("format");
    (buf, n)
}

#[test]
fn simple_strtoull_matches_scanf_kunit() {
    for value in NUMBERS {
        for (fmt, base) in [
            (b"%llu\0".as_slice(), 10),
            (b"%llu\0".as_slice(), 0),
            (b"%llx\0".as_slice(), 16),
            (b"0x%llx\0".as_slice(), 16),
            (b"0x%llx\0".as_slice(), 0),
        ] {
            let (buf, len) = format_u(fmt, value);
            let (got, end) = simple_strtoull(&buf, base);
            assert_eq!(got, value);
            assert_eq!(end, len);
        }
    }
}

#[test]
fn simple_strtoll_matches_scanf_kunit() {
    for raw in NUMBERS {
        let value = raw as i64;
        for signed in [value, value.wrapping_neg()] {
            for (fmt, base) in [
                (b"%lld\0".as_slice(), 10),
                (b"%lld\0".as_slice(), 0),
                (b"%llx\0".as_slice(), 16),
                (b"0x%llx\0".as_slice(), 16),
                (b"0x%llx\0".as_slice(), 0),
            ] {
                let (buf, len) = if fmt[1] == b'l' && fmt[2] == b'l' && fmt[3] == b'd' {
                    format_i(fmt, signed)
                } else {
                    format_u(fmt, signed as u64)
                };
                let (got, end) = simple_strtoll(&buf, base);
                assert_eq!(got, signed);
                assert_eq!(end, len);
            }
        }
    }
}

#[test]
fn simple_strtoul_matches_scanf_kunit() {
    for value in NUMBERS {
        for (fmt, base) in [
            (b"%lu\0".as_slice(), 10),
            (b"%lu\0".as_slice(), 0),
            (b"%lx\0".as_slice(), 16),
            (b"0x%lx\0".as_slice(), 16),
            (b"0x%lx\0".as_slice(), 0),
        ] {
            let (buf, len) = format_u(fmt, value);
            let (got, end) = simple_strtoul(&buf, base);
            assert_eq!(got, value);
            assert_eq!(end, len);
        }
    }
}

#[test]
fn simple_strtol_matches_scanf_kunit() {
    for raw in NUMBERS {
        let value = raw as i64;
        for signed in [value, value.wrapping_neg()] {
            for (fmt, base) in [
                (b"%ld\0".as_slice(), 10),
                (b"%ld\0".as_slice(), 0),
                (b"%lx\0".as_slice(), 16),
                (b"0x%lx\0".as_slice(), 16),
                (b"0x%lx\0".as_slice(), 0),
            ] {
                let (buf, len) = if fmt[1] == b'l' && fmt[2] == b'd' {
                    format_i(fmt, signed)
                } else {
                    format_u(fmt, signed as u64)
                };
                let (got, end) = simple_strtol(&buf, base);
                assert_eq!(got, signed);
                assert_eq!(end, len);
            }
        }
    }
}

#[test]
fn simple_strtoull_stops_at_first_nondigit() {
    let (got, end) = simple_strtoull(b"42xyz\0", 10);
    assert_eq!(got, 42);
    assert_eq!(end, 2);
}
