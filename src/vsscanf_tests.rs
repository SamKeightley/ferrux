use super::*;

#[test]
fn vsscanf_matches_scanf_kunit_numbers_simple() {
    let mut u = 0u32;
    assert_eq!(vsscanf(b"42\0", b"%u\0", &mut [ScanArg::U32(&mut u)]), 1);
    assert_eq!(u, 42);

    let mut d = 0i32;
    assert_eq!(vsscanf(b"-7\0", b"%d\0", &mut [ScanArg::I32(&mut d)]), 1);
    assert_eq!(d, -7);

    let mut i = 0i32;
    assert_eq!(vsscanf(b"0x10\0", b"%i\0", &mut [ScanArg::I32(&mut i)]), 1);
    assert_eq!(i, 16);

    let mut x = 0u32;
    assert_eq!(vsscanf(b"ff\0", b"%x\0", &mut [ScanArg::U32(&mut x)]), 1);
    assert_eq!(x, 255);

    let mut ll = 0i64;
    assert_eq!(
        vsscanf(b"4294967296\0", b"%lld\0", &mut [ScanArg::I64(&mut ll)]),
        1
    );
    assert_eq!(ll, 4_294_967_296);

    let mut ld = 0i64;
    assert_eq!(vsscanf(b"-9\0", b"%Ld\0", &mut [ScanArg::I64(&mut ld)]), 1);
    assert_eq!(ld, -9);

    let mut hh = 0i8;
    assert_eq!(vsscanf(b"-1\0", b"%hhd\0", &mut [ScanArg::I8(&mut hh)]), 1);
    assert_eq!(hh, -1);
}

#[test]
fn vsscanf_matches_scanf_kunit_prefix_overflow() {
    let mut a = 99i32;
    let mut b = 99i32;
    assert_eq!(
        vsscanf(
            b"-1 1\0",
            b"%1d %d\0",
            &mut [ScanArg::I32(&mut a), ScanArg::I32(&mut b)]
        ),
        0
    );

    let mut first = 99u32;
    let mut second = 99u32;
    assert_eq!(
        vsscanf(
            b"0xA7\0",
            b"%1x%x\0",
            &mut [ScanArg::U32(&mut first), ScanArg::U32(&mut second)]
        ),
        1
    );
    assert_eq!(first, 0);

    first = 99;
    second = 99;
    assert_eq!(
        vsscanf(
            b"0xA7\0",
            b"%2x%x\0",
            &mut [ScanArg::U32(&mut first), ScanArg::U32(&mut second)]
        ),
        2
    );
    assert_eq!(first, 0);
    assert_eq!(second, 0xa7);

    let mut i1 = 99i32;
    let mut i2 = 99i32;
    assert_eq!(
        vsscanf(
            b"0x67\0",
            b"%2i%i\0",
            &mut [ScanArg::I32(&mut i1), ScanArg::I32(&mut i2)]
        ),
        2
    );
    assert_eq!(i1, 0);
    assert_eq!(i2, 67);

    i1 = 99;
    i2 = 99;
    assert_eq!(
        vsscanf(
            b"0xA7\0",
            b"%2i%i\0",
            &mut [ScanArg::I32(&mut i1), ScanArg::I32(&mut i2)]
        ),
        1
    );
    assert_eq!(i1, 0);
}

#[test]
fn vsscanf_matches_strings_chars_and_sets() {
    let mut text = [0u8; 8];
    assert_eq!(
        vsscanf(b"  hello world\0", b"%s\0", &mut [ScanArg::Str(&mut text)]),
        1
    );
    assert_eq!(&text[..6], b"hello\0");

    let mut ch = [0u8; 2];
    assert_eq!(vsscanf(b"xy\0", b"%2c\0", &mut [ScanArg::Char(&mut ch)]), 1);
    assert_eq!(&ch, b"xy");

    let mut a = [0u8; 4];
    let mut b = [0u8; 4];
    let mut c = [0u8; 4];
    assert_eq!(
        vsscanf(
            b"00:0a:95\0",
            b"%2[^:]:%2[^:]:%2[^:]\0",
            &mut [
                ScanArg::Str(&mut a),
                ScanArg::Str(&mut b),
                ScanArg::Str(&mut c)
            ]
        ),
        3
    );
    assert_eq!(&a[..3], b"00\0");
    assert_eq!(&b[..3], b"0a\0");
    assert_eq!(&c[..3], b"95\0");
}

#[test]
fn vsscanf_skips_and_counts_and_stops_on_mismatch() {
    let mut n = 0i32;
    assert_eq!(
        vsscanf(b"skip 12\0", b"%*s %d\0", &mut [ScanArg::I32(&mut n)]),
        1
    );
    assert_eq!(n, 12);

    let mut seen = 0i32;
    let mut value = 0i32;
    assert_eq!(
        vsscanf(
            b"ab12\0",
            b"ab%n%d\0",
            &mut [ScanArg::Count(&mut seen), ScanArg::I32(&mut value)]
        ),
        1
    );
    assert_eq!(seen, 2);
    assert_eq!(value, 12);

    assert_eq!(vsscanf(b"nope\0", b"yes\0", &mut []), 0);
    assert_eq!(vsscanf(b"10%\0", b"%d%%\0", &mut [ScanArg::I32(&mut n)]), 1);
    assert_eq!(n, 10);
}
