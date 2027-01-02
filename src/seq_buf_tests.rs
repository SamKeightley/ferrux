use super::*;

fn cstr(bytes: &[u8]) -> &[u8] {
    let mut end = 0usize;
    while end < bytes.len() && bytes[end] != 0 {
        end += 1;
    }
    &bytes[..end]
}

#[test]
fn seq_buf_printf_prints_null_and_error_pointers() {
    let mut buf = [0u8; 48];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(
        seq.printf(b"%p\0", &[crate::vsprintf::PrintfArg::Ptr(0)]),
        0
    );
    assert_eq!(seq.str(), b"0000000000000000");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%px\0",
            &[crate::vsprintf::PrintfArg::Ptr((-11i64) as u64)]
        ),
        0
    );
    assert_eq!(seq.str(), b"fffffffffffffff5");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%p\0",
            &[crate::vsprintf::PrintfArg::Ptr(0xffff_0123_4567_89ab)]
        ),
        0
    );
    let hashed = seq.str();
    assert_eq!(hashed.len(), 16);
    assert_eq!(&hashed[..8], b"00000000");
    assert_ne!(hashed, b"ffff0123456789ab");
    seq.clear();
    assert_eq!(
        seq.printf(b"%pE\0", &[crate::vsprintf::PrintfArg::Ptr(0)]),
        0
    );
    assert_eq!(seq.str(), b"(null)");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pE\0",
            &[crate::vsprintf::PrintfArg::Ptr((-11i64) as u64)]
        ),
        0
    );
    assert_eq!(seq.str(), b"(efault)");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%3phC\0",
            &[crate::vsprintf::PrintfArg::Str(&[0xc0, 0xff, 0xee])]
        ),
        0
    );
    assert_eq!(seq.str(), b"c0:ff:ee");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pM\0",
            &[crate::vsprintf::PrintfArg::Str(&[
                0x2d, 0x48, 0xd6, 0xfc, 0x7a, 0x05
            ])]
        ),
        0
    );
    assert_eq!(seq.str(), b"2d:48:d6:fc:7a:05");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pI4\0",
            &[crate::vsprintf::PrintfArg::Str(&[127, 0, 0, 1])]
        ),
        0
    );
    assert_eq!(seq.str(), b"127.0.0.1");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pI6c\0",
            &[crate::vsprintf::PrintfArg::Str(&[
                0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06, 0x00, 0x07,
                0x00, 0x08
            ])]
        ),
        0
    );
    assert_eq!(seq.str(), b"1:2:3:4:5:6:7:8");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pUb\0",
            &[crate::vsprintf::PrintfArg::Str(&[
                0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf
            ])]
        ),
        0
    );
    assert_eq!(seq.str(), b"00010203-0405-0607-0809-0a0b0c0d0e0f");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pd2\0",
            &[crate::vsprintf::PrintfArg::Str(b"foo/bravo/alfa/romeo")]
        ),
        0
    );
    assert_eq!(seq.str(), b"alfa/romeo");
    seq.clear();
    assert_eq!(
        seq.printf(b"%ptT\0", &[crate::vsprintf::PrintfArg::Int(1_546_615_943)]),
        0
    );
    assert_eq!(seq.str(), b"2019-01-04T15:32:23");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%20pb\0",
            &[crate::vsprintf::PrintfArg::Str(&0xa28acu64.to_le_bytes())]
        ),
        0
    );
    assert_eq!(seq.str(), b"a28ac");
    seq.clear();
    assert_eq!(
        seq.printf(b"%pGg\0", &[crate::vsprintf::PrintfArg::Int(1 << 5)]),
        0
    );
    assert_eq!(seq.str(), b"__GFP_HIGH");
    seq.clear();
    assert_eq!(
        seq.printf(b"%pe\0", &[crate::vsprintf::PrintfArg::Ptr((-5i64) as u64)]),
        0
    );
    assert_eq!(seq.str(), b"-EIO");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pfw\0",
            &[crate::vsprintf::PrintfArg::Str(b"first/second")]
        ),
        0
    );
    assert_eq!(seq.str(), b"first/second");
    seq.clear();
    assert_eq!(
        seq.printf(b"%p4cc\0", &[crate::vsprintf::PrintfArg::Int(0x3231_564e)]),
        0
    );
    assert_eq!(seq.str(), b"NV12 little-endian (0x3231564e)");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pr\0",
            &[
                crate::vsprintf::PrintfArg::Int(0xc0ff_ee00),
                crate::vsprintf::PrintfArg::Int(0xc0ff_ee00),
                crate::vsprintf::PrintfArg::Int(0x200),
            ]
        ),
        0
    );
    assert_eq!(seq.str(), b"[mem 0xc0ffee00 flags 0x200]");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pK\0",
            &[crate::vsprintf::PrintfArg::Ptr(0xffff_0123_4567_89ab)]
        ),
        0
    );
    let hashed = seq.str();
    assert_eq!(hashed.len(), 16);
    assert_eq!(&hashed[..8], b"00000000");
    assert_ne!(hashed, b"ffff0123456789ab");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pa\0",
            &[crate::vsprintf::PrintfArg::Int(0x0123_4567_89ab_cdef)]
        ),
        0
    );
    assert_eq!(seq.str(), b"0x0123456789abcdef");
    seq.clear();
    assert_eq!(
        seq.printf(b"%pOF\0", &[crate::vsprintf::PrintfArg::Str(b"/foo/bar@0")]),
        0
    );
    assert_eq!(seq.str(), b"/foo/bar@0");
    seq.clear();
    assert_eq!(
        seq.printf(b"%pks\0", &[crate::vsprintf::PrintfArg::Str(b"hello")]),
        0
    );
    assert_eq!(seq.str(), b"hello");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pV\0",
            &[crate::vsprintf::PrintfArg::Nested {
                fmt: b"%s %d\0",
                args: &[
                    crate::vsprintf::PrintfArg::Str(b"hello"),
                    crate::vsprintf::PrintfArg::Int(7),
                ],
            }]
        ),
        0
    );
    assert_eq!(seq.str(), b"hello 7");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pg\0",
            &[
                crate::vsprintf::PrintfArg::Str(b"sda"),
                crate::vsprintf::PrintfArg::Int(1),
            ]
        ),
        0
    );
    assert_eq!(seq.str(), b"sda1");
    seq.clear();
    assert_eq!(
        seq.printf(b"%pNF\0", &[crate::vsprintf::PrintfArg::Int(0xc000)]),
        0
    );
    assert_eq!(seq.str(), b"0x000000000000c000");
    seq.clear();
    assert_eq!(
        seq.printf(b"%pC\0", &[crate::vsprintf::PrintfArg::Str(b"pll1")]),
        0
    );
    assert_eq!(seq.str(), b"pll1");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pS\0",
            &[crate::vsprintf::PrintfArg::Str(b"versatile_init+0x0/0x110")]
        ),
        0
    );
    assert_eq!(seq.str(), b"versatile_init+0x0/0x110");
    seq.clear();
    assert_eq!(
        seq.printf(
            b"%pA\0",
            &[crate::vsprintf::PrintfArg::Nested {
                fmt: b"%s %d\0",
                args: &[
                    crate::vsprintf::PrintfArg::Str(b"hello"),
                    crate::vsprintf::PrintfArg::Int(7),
                ],
            }]
        ),
        0
    );
    assert_eq!(seq.str(), b"hello 7");
    seq.clear();
    assert_eq!(
        seq.printf(b"%pF\0", &[crate::vsprintf::PrintfArg::Ptr(0)]),
        0
    );
    assert_eq!(seq.str(), b"0000000000000000");
    seq.clear();
    assert_eq!(
        seq.printf(b"%Ld\0", &[crate::vsprintf::PrintfArg::Int(4_294_967_296)]),
        0
    );
    assert_eq!(seq.str(), b"4294967296");
}

#[test]
fn seq_buf_printf_matches_kunit_for_implemented_conversions() {
    let mut buf = [0u8; 32];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(
        seq.printf(
            b"hello %s\0",
            &[crate::vsprintf::PrintfArg::Str(b"world\0")]
        ),
        0
    );
    assert_eq!(seq.used(), 11);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.str(), b"hello world");
    assert_eq!(
        seq.printf(b" %d\0", &[crate::vsprintf::PrintfArg::Int(123)]),
        0
    );
    assert_eq!(seq.used(), 15);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.str(), b"hello world 123");
}

#[test]
fn seq_buf_printf_overflow_matches_kunit_for_implemented_conversions() {
    let mut buf = [0u8; 16];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(
        seq.printf(b"%lu\0", &[crate::vsprintf::PrintfArg::Int(1_234_567_890)]),
        0
    );
    assert!(!seq.has_overflowed());
    assert_eq!(seq.used(), 10);
    assert_eq!(seq.str(), b"1234567890");
    assert_eq!(
        seq.printf(b"%s\0", &[crate::vsprintf::PrintfArg::Str(b"abcdefghij\0")]),
        -1
    );
    assert!(seq.has_overflowed());
    assert_eq!(seq.used(), 16);
    assert_eq!(seq.str(), b"1234567890abcde");
    seq.clear();
    assert_eq!(seq.len(), 0);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.str(), b"");
}

#[test]
fn seq_buf_init_declare_and_clear_match_kunit() {
    let mut buf = [0u8; 32];
    let mut seq = SeqBuf::init(&mut buf);
    assert_eq!(seq.size(), 32);
    assert_eq!(seq.len(), 0);
    assert!(seq.is_empty());
    assert!(!seq.has_overflowed());
    assert_eq!(seq.buffer_left(), 32);
    assert_eq!(seq.used(), 0);
    assert_eq!(seq.str(), b"");
    assert_eq!(seq.strlen(), 0);

    let mut declared = [0u8; 24];
    let mut seq = SeqBuf::declare(&mut declared);
    assert_eq!(seq.size(), 24);
    assert_eq!(seq.len(), 0);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.buffer_left(), 24);
    assert_eq!(seq.used(), 0);
    assert_eq!(seq.str(), b"");

    let mut clear_buf = [0u8; 128];
    let mut seq = SeqBuf::declare(&mut clear_buf);
    assert_eq!(seq.puts(b"hello\0"), 0);
    assert_eq!(seq.len(), 5);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.str(), b"hello");
    seq.clear();
    assert_eq!(seq.len(), 0);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.str(), b"");
}

#[test]
fn seq_buf_init_append_matches_kunit() {
    let mut buf = [0u8; 32];
    buf[..6].copy_from_slice(b"hello\0");
    {
        let mut seq = SeqBuf::init_append(&mut buf);
        assert_eq!(seq.size(), 32);
        assert_eq!(seq.len(), 5);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.buffer_left(), 27);
        assert_eq!(seq.used(), 5);
        assert_eq!(seq.str(), b"hello");
        assert_eq!(seq.strlen(), 5);
        assert_eq!(seq.puts(b" world\0"), 0);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.used(), 11);
        assert_eq!(seq.str(), b"hello world");
        assert_eq!(seq.strlen(), 11);
    }
    {
        let mut seq = SeqBuf::init_append(&mut buf[..12]);
        assert_eq!(seq.size(), 12);
        assert_eq!(seq.len(), 11);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.used(), 11);
        assert_eq!(seq.str(), b"hello world");
        assert_eq!(seq.strlen(), 11);
    }
    {
        let mut seq = SeqBuf::init_append(&mut buf[..11]);
        assert_eq!(seq.size(), 11);
        assert!(seq.has_overflowed());
        assert_eq!(seq.buffer_left(), 0);
        assert_eq!(seq.used(), 11);
        assert_eq!(&seq.buffer()[..11], b"hello world");
        assert_eq!(seq.puts(b"!\0"), -1);
        assert!(seq.has_overflowed());
        assert_eq!(&seq.buffer()[..11], b"hello world");
        assert_eq!(seq.str(), b"hello worl");
        assert_eq!(seq.strlen(), 10);
    }
    {
        let mut seq = SeqBuf::init_append(&mut buf[..5]);
        assert_eq!(seq.size(), 5);
        assert_eq!(seq.len(), 6);
        assert!(seq.has_overflowed());
        assert_eq!(seq.buffer_left(), 0);
        assert_eq!(seq.str(), b"hell");
    }
    {
        let mut seq = SeqBuf::init_append(&mut buf[..0]);
        assert!(seq.has_overflowed());
        assert_eq!(seq.used(), 0);
        assert_eq!(seq.str(), b"");
    }
    assert_eq!(buf[0], b'h');
}

#[test]
fn seq_buf_puts_putc_and_pop_match_kunit() {
    let mut buf = [0u8; 16];
    {
        let mut seq = SeqBuf::declare(&mut buf);
        assert_eq!(seq.puts(b"hello\0"), 0);
        assert_eq!(seq.used(), 5);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.str(), b"hello");
        assert_eq!(seq.puts(b" world\0"), 0);
        assert_eq!(seq.used(), 11);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.str(), b"hello world");
    }

    let mut overflow = [0u8; 10];
    {
        let mut seq = SeqBuf::declare(&mut overflow);
        assert_eq!(seq.puts(b"123456789\0"), 0);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.used(), 9);
        assert_eq!(seq.puts(b"0\0"), -1);
        assert!(seq.has_overflowed());
        assert_eq!(seq.used(), 10);
        assert_eq!(seq.str(), b"123456789");
        seq.clear();
        assert_eq!(seq.len(), 0);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.str(), b"");
    }

    let mut chars = [0u8; 4];
    {
        let mut seq = SeqBuf::declare(&mut chars);
        assert_eq!(seq.putc(b'a'), 0);
        assert_eq!(seq.putc(b'b'), 0);
        assert_eq!(seq.putc(b'c'), 0);
        assert_eq!(seq.used(), 3);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.str(), b"abc");
        assert_eq!(seq.putc(b'd'), 0);
        assert_eq!(seq.used(), 4);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.str(), b"abc");
        assert_eq!(seq.putc(b'e'), -1);
        assert_eq!(seq.used(), 4);
        assert!(seq.has_overflowed());
        assert_eq!(seq.str(), b"abc");
        seq.clear();
        assert_eq!(seq.len(), 0);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.str(), b"");
    }

    let mut pop_buf = [0u8; 8];
    {
        let mut seq = SeqBuf::declare(&mut pop_buf);
        assert_eq!(seq.pop(), -1);
        assert_eq!(seq.len(), 0);
        assert_eq!(seq.puts(b"hello\0"), 0);
        assert_eq!(seq.pop(), i32::from(b'o'));
        assert_eq!(seq.used(), 4);
        assert_eq!(seq.str(), b"hell");
        assert_eq!(seq.putc(0xff), 0);
        assert_eq!(seq.pop(), 0xff);
        assert_eq!(seq.puts(b"abc\0"), 0);
        assert_eq!(seq.putc(b'd'), 0);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.used(), 8);
        assert_eq!(seq.pop(), i32::from(b'd'));
        assert_eq!(seq.used(), 7);
        assert_eq!(seq.str(), b"hellabc");
    }

    let mut full = [0u8; 16];
    let mut seq = SeqBuf::init(&mut full);
    assert_eq!(seq.puts(b"longer than sixteen\0"), -1);
    assert_eq!(seq.pop(), -1);
    assert!(seq.has_overflowed());
}

#[test]
fn seq_buf_get_buf_commit_and_putmem_match_kunit() {
    let mut buf = [0u8; 16];
    {
        let mut seq = SeqBuf::declare(&mut buf);
        {
            let room = seq.get_buf().expect("room");
            assert_eq!(room.len(), 16);
            room[..5].copy_from_slice(b"hello");
        }
        seq.commit(5);
        assert_eq!(seq.used(), 5);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.str(), b"hello");
        {
            let room = seq.get_buf().expect("room");
            assert_eq!(room.len(), 11);
            room[..8].copy_from_slice(b" worlds!");
        }
        seq.commit(6);
        assert_eq!(seq.used(), 11);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.str(), b"hello world");
        assert_eq!(seq.get_buf().expect("room").len(), 5);
        seq.commit(-1);
        assert!(seq.has_overflowed());
    }

    let data = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let mut hex_buf = [0u8; 24];
    {
        let mut seq = SeqBuf::declare(&mut hex_buf);
        let expected = if cfg!(target_endian = "big") {
            &b"0001020304050607 0809 "[..]
        } else {
            &b"0706050403020100 0908 "[..]
        };
        assert_eq!(seq.putmem_hex(&data), 0);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.used(), expected.len());
        assert_eq!(seq.str(), expected);
    }

    let mut hex_short = [0u8; 20];
    let mut seq = SeqBuf::declare(&mut hex_short);
    let expected = if cfg!(target_endian = "big") {
        &b"0001020304050607 08"[..]
    } else {
        &b"0706050403020100 09"[..]
    };
    assert_eq!(seq.putmem_hex(&data), -1);
    assert!(seq.has_overflowed());
    assert_eq!(seq.used(), 20);
    assert_eq!(seq.str(), expected);
}

#[test]
fn seq_buf_partial_overflow_and_strlen_match_kunit() {
    let mut buf = [0u8; 16];
    {
        let mut seq = SeqBuf::declare(&mut buf);
        assert_eq!(seq.puts(b"hello\0"), 0);
        assert_eq!(seq.puts(b" world, again\0"), -1);
        assert!(seq.has_overflowed());
        assert_eq!(seq.used(), 16);
        assert_eq!(seq.str(), b"hello world, ag");
    }

    let mut stale = [b'X'; 8];
    {
        let mut seq = SeqBuf::init(&mut stale);
        assert_eq!(seq.putc(b'a'), 0);
        assert_eq!(seq.puts(b"bcdefghij\0"), -1);
        assert!(seq.has_overflowed());
        assert_eq!(seq.buffer(), b"abcdefg\0");
        assert_eq!(seq.str(), b"abcdefg");
    }

    let data = [1u8, 2, 3, 4, 5, 6, 7];
    let mut mem = [b'X'; 8];
    {
        let mut seq = SeqBuf::init(&mut mem);
        assert_eq!(seq.putmem(b"ab"), 0);
        assert_eq!(seq.putmem(&data), -1);
        assert!(seq.has_overflowed());
        assert_eq!(seq.buffer(), b"ab\x01\x02\x03\x04\x05\x06");
    }

    let hex_data = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let mut hex_buf = [b'X'; 20];
    {
        let mut seq = SeqBuf::init(&mut hex_buf);
        assert_eq!(seq.putmem_hex(&hex_data), -1);
        assert!(seq.has_overflowed());
        let raw = if cfg!(target_endian = "big") {
            &b"0001020304050607 080"[..]
        } else {
            &b"0706050403020100 090"[..]
        };
        let shown = if cfg!(target_endian = "big") {
            &b"0001020304050607 08"[..]
        } else {
            &b"0706050403020100 09"[..]
        };
        assert_eq!(seq.buffer(), raw);
        assert_eq!(seq.str(), shown);
    }

    let mut len_buf = [0u8; 16];
    {
        let mut seq = SeqBuf::declare(&mut len_buf);
        assert_eq!(seq.strlen(), 0);
        assert_eq!(seq.str(), b"");
        assert_eq!(seq.puts(b"hello\0"), 0);
        assert_eq!(seq.strlen(), 5);
        assert_eq!(seq.strlen(), cstr(seq.str()).len());
        assert_eq!(seq.puts(b" world\0"), 0);
        assert_eq!(seq.strlen(), 11);
        assert_eq!(seq.strlen(), seq.str().len());
    }

    let mut puts_over = [0u8; 16];
    {
        let mut seq = SeqBuf::declare(&mut puts_over);
        assert_eq!(seq.puts(b"hello\0"), 0);
        assert_eq!(seq.puts(b" this does not fit\0"), -1);
        assert!(seq.has_overflowed());
        assert_eq!(seq.strlen(), 15);
        assert_eq!(seq.str(), b"hello this does");
        assert_eq!(seq.strlen(), seq.str().len());
    }

    let mut nul_buf = [0u8; 16];
    {
        let mut seq = SeqBuf::declare(&mut nul_buf);
        assert_eq!(seq.putmem(b"ab\0cd"), 0);
        assert_eq!(seq.strlen(), 5);
        assert_eq!(cstr(seq.str()).len(), 2);
    }

    let mut untouched = *b"untouched";
    {
        let mut seq = SeqBuf::init(&mut untouched[..0]);
        assert_eq!(seq.strlen(), 0);
        assert_eq!(seq.str(), b"");
    }
    assert_eq!(&untouched, b"untouched");
}

#[test]
fn seq_buf_terminate_matches_kunit() {
    let mut buf = [b'z'; 16];
    buf[15] = 0;
    {
        let mut seq = SeqBuf::init(&mut buf);
        assert_eq!(seq.putmem(b"ab"), 0);
        seq.terminate();
        assert_eq!(cstr(seq.buffer()), b"ab");
    }

    let mut buf = [b'z'; 16];
    buf[15] = 0;
    {
        let mut seq = SeqBuf::init(&mut buf[..4]);
        assert_eq!(seq.putmem(b"abcdef"), -1);
        assert!(seq.has_overflowed());
        seq.terminate();
        assert_eq!(cstr(seq.buffer()), b"abc");
    }

    let mut buf = *b"untouched\0\0\0\0\0\0\0";
    {
        let mut seq = SeqBuf::init(&mut buf[..0]);
        seq.terminate();
    }
    assert_eq!(cstr(&buf), b"untouched");

    let mut full = [0u8; 4];
    {
        let mut seq = SeqBuf::declare(&mut full);
        assert_eq!(seq.putmem(b"abcd"), 0);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.str(), b"abc");
        assert!(seq.has_overflowed());
        assert_eq!(seq.used(), 4);
        assert_eq!(seq.pop(), -1);
    }

    let mut full = [0u8; 4];
    {
        let mut seq = SeqBuf::declare(&mut full);
        assert_eq!(seq.putmem(b"abcd"), 0);
        assert_eq!(seq.strlen(), 3);
        assert!(seq.has_overflowed());
    }

    let mut full = [0u8; 4];
    {
        let mut seq = SeqBuf::declare(&mut full);
        assert_eq!(seq.putmem(b"abcd"), 0);
        seq.terminate();
        assert!(seq.has_overflowed());
        assert_eq!(cstr(seq.buffer()), b"abc");
    }

    let mut room = [0u8; 4];
    {
        let mut seq = SeqBuf::declare(&mut room);
        assert_eq!(seq.putmem(b"abc"), 0);
        assert_eq!(seq.str(), b"abc");
        assert_eq!(seq.strlen(), 3);
        seq.terminate();
        assert!(!seq.has_overflowed());
        assert_eq!(seq.pop(), i32::from(b'c'));
    }

    let mut written = [0u8; 4];
    {
        let mut seq = SeqBuf::declare(&mut written);
        assert_eq!(seq.putmem(b"abc\0"), 0);
        assert_eq!(seq.str(), b"abc");
        assert!(!seq.has_overflowed());
        assert_eq!(seq.used(), 4);
    }

    let mut written = [0u8; 4];
    {
        let mut seq = SeqBuf::declare(&mut written);
        assert_eq!(seq.putmem(b"abc\0"), 0);
        assert_eq!(seq.strlen(), 3);
        assert!(!seq.has_overflowed());
    }

    let mut written = [0u8; 4];
    {
        let mut seq = SeqBuf::declare(&mut written);
        assert_eq!(seq.putmem(b"abc\0"), 0);
        seq.terminate();
        assert!(!seq.has_overflowed());
        assert_eq!(cstr(seq.buffer()), b"abc");
    }

    let mut written = [0u8; 8];
    {
        let mut seq = SeqBuf::declare(&mut written);
        assert_eq!(seq.putmem(b"abc\0"), 0);
        assert_eq!(seq.strlen(), 3);
        assert_eq!(seq.str(), b"abc");
        assert!(!seq.has_overflowed());
        assert_eq!(seq.used(), 4);
    }

    let mut full = [0u8; 4];
    {
        let mut seq = SeqBuf::declare(&mut full);
        assert_eq!(seq.putc(b'a'), 0);
        assert_eq!(seq.putc(b'b'), 0);
        assert_eq!(seq.putc(b'c'), 0);
        assert_eq!(seq.putc(b'd'), 0);
        assert!(!seq.has_overflowed());
        assert_eq!(seq.used(), 4);
        assert_eq!(seq.strlen(), 3);
        assert!(seq.has_overflowed());
        assert_eq!(seq.buffer()[3], 0);
        assert_eq!(seq.str(), b"abc");
        assert_eq!(seq.puts(b"x\0"), -1);
        assert!(seq.has_overflowed());
        assert_eq!(seq.strlen(), 3);
        assert_eq!(seq.str(), b"abc");
    }

    let mut filled = [0u8; 8];
    let mut seq = SeqBuf::declare(&mut filled);
    {
        let room = seq.get_buf().expect("room");
        assert_eq!(room.len(), 8);
        room.fill(b'z');
    }
    seq.commit(8);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.strlen(), 7);
    assert!(seq.has_overflowed());
    assert_eq!(seq.buffer()[7], 0);
    assert_eq!(seq.str(), b"zzzzzzz");
}

#[test]
fn seq_buf_scnprintf_appends_hello() {
    let mut buf = [0u8; 16];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(seq.scnprintf(b"hello\0", &[]), 5);
    assert_eq!(seq.str(), b"hello");
}

#[test]
fn seq_buf_hex_dump_matches_seq_buf_c() {
    let data = [
        0x40u8, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
        0x4f,
    ];
    let mut buf = [0u8; 96];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(
        seq.hex_dump(
            b"\0",
            crate::hex::DUMP_PREFIX_OFFSET,
            16,
            1,
            &data,
            16,
            true,
            0
        ),
        0
    );
    assert_eq!(
        seq.str(),
        b"00000000: 40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f  @ABCDEFGHIJKLMNO\n"
    );

    let data_b = [
        0xbeu8, 0x32, 0xdb, 0x7b, 0x0a, 0x18, 0x93, 0xb2, 0x70, 0xba, 0xc4, 0x24, 0x7d, 0x83, 0x34,
        0x9b, 0xa6, 0x9c, 0x31, 0xad, 0x9c, 0x0f, 0xac, 0xe9, 0x4c, 0xd1, 0x19, 0x99, 0x43, 0xb1,
        0xaf, 0x0c,
    ];
    let mut two = [0u8; 192];
    let mut seq = SeqBuf::declare(&mut two);
    assert_eq!(
        seq.hex_dump(
            b"raw data: \0",
            crate::hex::DUMP_PREFIX_OFFSET,
            16,
            1,
            &data_b,
            32,
            true,
            0
        ),
        0
    );
    let text = seq.str();
    assert!(text.starts_with(
        b"raw data: 00000000: be 32 db 7b 0a 18 93 b2 70 ba c4 24 7d 83 34 9b  .2.{....p..$}.4.\n"
    ));
    assert!(text.windows(12).any(|w| w == b"00000010: a6"));

    crate::vsprintf::set_no_hash_pointers(true);
    let mut addr = [0u8; 96];
    let mut seq = SeqBuf::declare(&mut addr);
    assert_eq!(
        seq.hex_dump(
            b"\0",
            crate::hex::DUMP_PREFIX_ADDRESS,
            16,
            4,
            &data_b,
            16,
            true,
            0xffff_ffff_8808_9af0
        ),
        0
    );
    crate::vsprintf::set_no_hash_pointers(false);
    assert!(
        seq.str()
            .starts_with(b"ffffffff88089af0: 7bdb32be b293180a 24c4ba70 9b34837d  ")
    );
}

#[test]
fn seq_buf_hex_dump_overflows_a_short_buffer() {
    let data = [0x40u8, 0x41, 0x42, 0x43];
    let mut buf = [0u8; 8];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(
        seq.hex_dump(
            b"\0",
            crate::hex::DUMP_PREFIX_NONE,
            16,
            1,
            &data,
            4,
            false,
            0
        ),
        -1
    );
    assert!(seq.has_overflowed());
}

#[test]
fn seq_buf_bprintf_matches_printf() {
    let mut bin = [0u32; 8];
    let words = crate::bprintf::vbin_printf(
        &mut bin,
        b"%s %d\0",
        &[
            crate::vsprintf::PrintfArg::Str(b"hello"),
            crate::vsprintf::PrintfArg::Int(7),
        ],
    );
    let mut buf = [0u8; 32];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(seq.bprintf(b"%s %d\0", &bin[..words]), 0);
    assert_eq!(seq.str(), b"hello 7");
}

#[test]
fn seq_buf_to_user_copies_used_bytes() {
    let mut buf = [0u8; 16];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(seq.puts(b"hello\0"), 0);

    let mut out = [0u8; 8];
    assert_eq!(seq.to_user(&mut out, 0, 8).unwrap(), 5);
    assert_eq!(&out[..5], b"hello");

    let mut part = [0u8; 8];
    assert_eq!(seq.to_user(&mut part, 2, 10).unwrap(), 3);
    assert_eq!(&part[..3], b"llo");

    assert_eq!(seq.to_user(&mut out, 0, 0).unwrap(), 0);
    assert_eq!(
        seq.to_user(&mut out, 5, 4).unwrap_err(),
        crate::errno::Errno::Busy
    );
    assert_eq!(
        seq.to_user(&mut [], 0, 4).unwrap_err(),
        crate::errno::Errno::Fault
    );

    let mut short = [0u8; 2];
    assert_eq!(seq.to_user(&mut short, 0, 5).unwrap(), 2);
    assert_eq!(&short, b"he");
}

#[test]
fn seq_mangle_path_escapes_listed_bytes() {
    let mut plain = [0u8; 16];
    plain[4..9].copy_from_slice(b"/tmp\0");
    assert_eq!(seq_mangle_path(&mut plain, 4, b"\n"), Some(4));
    assert_eq!(&plain[..4], b"/tmp");

    let mut escaped = [0u8; 16];
    escaped[6..11].copy_from_slice(b"/a b\0");
    assert_eq!(seq_mangle_path(&mut escaped, 6, b" "), Some(7));
    assert_eq!(&escaped[..7], b"/a\\040b");

    let mut tight = [0u8; 7];
    tight[2..7].copy_from_slice(b"/a b\0");
    assert_eq!(seq_mangle_path(&mut tight, 2, b" "), None);
}

#[test]
fn seq_buf_path_writes_caller_path() {
    let mut buf = [0u8; 32];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(seq.path(b"/tmp/file\0", b"\n"), 9);
    assert_eq!(seq.str(), b"/tmp/file");

    seq.clear();
    assert_eq!(seq.path(b"/a b\0", b" "), 7);
    assert_eq!(seq.str(), b"/a\\040b");

    seq.clear();
    assert_eq!(seq.puts(b"keep:\0"), 0);
    assert_eq!(seq.path(b"/x\0", b"\n"), 2);
    assert_eq!(seq.str(), b"keep:/x");
}

#[test]
fn seq_buf_path_overflow_matches_kunit() {
    let mut buf = [0u8; 32];
    let mut seq = SeqBuf::declare(&mut buf);
    let expected = b"keep:xxxxxxxxxxxxxxxxxxxxxxx";

    assert_eq!(seq.puts(b"keep:\0"), 0);
    let mut len = seq.used();
    while len < 28 {
        assert_eq!(seq.putc(b'x'), 0);
        len += 1;
    }

    assert_eq!(seq.path(b"/seq_buf_kunit_path_name\0", b"\n"), -1);
    assert!(seq.has_overflowed());
    for i in 28..32 {
        assert_eq!(seq.buffer()[i], 0);
    }
    assert_eq!(cstr(seq.str()), expected);
}

struct PrintkCapture {
    buf: [u8; 64],
    len: usize,
    calls: usize,
}

impl PrintkCapture {
    fn new() -> Self {
        Self {
            buf: [0u8; 64],
            len: 0,
            calls: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        self.calls += 1;
    }

    fn text(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[test]
fn seq_buf_do_printk_matches_kunit() {
    const MARKER: &[u8] = b"sbdpkx";
    let lvl = b"<6>";

    let mut buf = [0u8; 8];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(seq.puts(MARKER), 0);
    assert_eq!(seq.putc(b'\n'), 0);
    assert_eq!(seq.putc(b'!'), 0);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.used(), 8);

    let mut cap = PrintkCapture::new();
    seq.do_printk(lvl, &mut |bytes| cap.push(bytes));
    assert_eq!(cap.calls, 2);
    assert_eq!(cap.text(), b"<6>sbdpkx\n");
    assert_eq!(crate::string::strlen(seq.str()), 7);

    let mut buf = [0u8; 16];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(seq.puts(b"sbdpkx\nsbdpkx\0"), 0);
    assert!(!seq.has_overflowed());

    let mut cap = PrintkCapture::new();
    seq.do_printk(lvl, &mut |bytes| cap.push(bytes));
    assert_eq!(cap.calls, 5);
    assert_eq!(cap.text(), b"<6>sbdpkx\n<6>sbdpkx\n");

    let mut buf = [0u8; 8];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(seq.puts(b"sbdpkx\n\0"), 0);
    assert_eq!(seq.puts(b"yy\0"), -1);
    assert!(seq.has_overflowed());
    assert_eq!(seq.len(), seq.size() + 1);

    let mut cap = PrintkCapture::new();
    seq.do_printk(lvl, &mut |bytes| cap.push(bytes));
    assert_eq!(cap.calls, 2);
    assert_eq!(cap.text(), b"<6>sbdpkx\n");
}

#[test]
fn seq_buf_print_seq_copies_used_bytes() {
    let mut buf = [0u8; 16];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(seq.puts(b"hello\0"), 0);

    let mut sink = [0u8; 8];
    assert_eq!(seq.print_seq(&mut sink), 0);
    assert_eq!(&sink[..5], b"hello");

    let mut tight = [0u8; 5];
    assert_eq!(seq.print_seq(&mut tight), -1);

    let mut empty_src_buf = [0u8; 4];
    let empty = SeqBuf::declare(&mut empty_src_buf);
    let mut empty_sink = [0u8; 1];
    assert_eq!(empty.print_seq(&mut empty_sink), 0);
}

#[test]
fn seq_buf_scnprintf_sets_overflow_sentinel_without_panic() {
    let mut buf = [0u8; 8];
    let mut seq = SeqBuf::declare(&mut buf);
    assert_eq!(seq.scnprintf(b"12345\0", &[]), 5);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.len(), 5);
    assert_eq!(seq.scnprintf(b"6789\0", &[]), -1);
    assert!(seq.has_overflowed());
    assert_eq!(seq.len(), seq.size() + 1);
    assert_eq!(seq.str(), b"1234567");

    // Exact capacity without room for NUL also overflows.
    let mut exact = [0u8; 4];
    let mut seq2 = SeqBuf::declare(&mut exact);
    assert_eq!(seq2.scnprintf(b"abcd\0", &[]), -1);
    assert!(seq2.has_overflowed());
    assert_eq!(seq2.len(), 5);
    assert_eq!(seq2.str(), b"abc");

    // Zero-size buffer overflows safely without panicking.
    let mut zero = [0u8; 0];
    let mut seq0 = SeqBuf::init(&mut zero);
    assert_eq!(seq0.scnprintf(b"a\0", &[]), -1);
    assert!(seq0.has_overflowed());
    assert_eq!(seq0.len(), 1);
}
