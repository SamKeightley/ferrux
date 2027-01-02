use super::*;

fn check(expect: &[u8], fmt: &[u8], args: &[PrintfArg<'_>]) {
    let mut buf = [0u8; 256];
    let n = vsnprintf(&mut buf, fmt, args).expect("format");
    assert_eq!(n, expect.len());
    assert_eq!(&buf[..expect.len()], expect);
    assert_eq!(buf[expect.len()], 0);

    let mut tiny = [0u8; 1];
    let n = vsnprintf(&mut tiny, fmt, args).expect("format");
    assert_eq!(n, expect.len());
    assert_eq!(tiny[0], 0);

    let n = vsnprintf(&mut [], fmt, args).expect("format");
    assert_eq!(n, expect.len());
}

#[test]
fn vsnprintf_matches_printf_kunit_basic_number_and_string() {
    check(b"", b"\0", &[]);
    check(b"100%", b"100%%\0", &[]);
    check(b"xxx%yyy", b"xxx%cyyy\0", &[PrintfArg::Char(b'%')]);
    check(b"xxx\0yyy", b"xxx%cyyy\0", &[PrintfArg::Char(0)]);

    check(b"0x1234abcd  ", b"%#-12x\0", &[PrintfArg::Int(0x1234abcd)]);
    check(b"  0x1234abcd", b"%#12x\0", &[PrintfArg::Int(0x1234abcd)]);
    check(
        b"0|001| 12|+123| 1234|-123|-1234",
        b"%d|%03d|%3d|%+d|% d|%+d|% d\0",
        &[
            PrintfArg::Int(0),
            PrintfArg::Int(1),
            PrintfArg::Int(12),
            PrintfArg::Int(123),
            PrintfArg::Int(1234),
            PrintfArg::Int(-123),
            PrintfArg::Int(-1234),
        ],
    );
    check(
        b"0|1|1|128|255",
        b"%hhu|%hhu|%hhu|%hhu|%hhu\0",
        &[
            PrintfArg::Int(0),
            PrintfArg::Int(1),
            PrintfArg::Int(257),
            PrintfArg::Int(128),
            PrintfArg::Int(-1),
        ],
    );
    check(
        b"0|1|1|-128|-1",
        b"%hhd|%hhd|%hhd|%hhd|%hhd\0",
        &[
            PrintfArg::Int(0),
            PrintfArg::Int(1),
            PrintfArg::Int(257),
            PrintfArg::Int(128),
            PrintfArg::Int(-1),
        ],
    );
    check(
        b"2015122420151225",
        b"%ho%ho%#ho\0",
        &[
            PrintfArg::Int(1037),
            PrintfArg::Int(5282),
            PrintfArg::Int(-11627),
        ],
    );
    check(
        b"00|0|0|0|0",
        b"%.2d|%.1d|%.0d|%.*d|%1.0d\0",
        &[
            PrintfArg::Int(0),
            PrintfArg::Int(0),
            PrintfArg::Int(0),
            PrintfArg::Int(0),
            PrintfArg::Int(0),
            PrintfArg::Int(0),
        ],
    );

    check(
        b"",
        b"%s%.0s\0",
        &[PrintfArg::Str(b"\0"), PrintfArg::Str(b"123\0")],
    );
    check(
        b"ABCD|abc|123",
        b"%s|%.3s|%.*s\0",
        &[
            PrintfArg::Str(b"ABCD\0"),
            PrintfArg::Str(b"abcdef\0"),
            PrintfArg::Int(3),
            PrintfArg::Str(b"123456\0"),
        ],
    );
    check(
        b"1  |  2|3  |  4|5  ",
        b"%-3s|%3s|%-*s|%*s|%*s\0",
        &[
            PrintfArg::Str(b"1\0"),
            PrintfArg::Str(b"2\0"),
            PrintfArg::Int(3),
            PrintfArg::Str(b"3\0"),
            PrintfArg::Int(3),
            PrintfArg::Str(b"4\0"),
            PrintfArg::Int(-3),
            PrintfArg::Str(b"5\0"),
        ],
    );
    check(b"1234      ", b"%-10.4s\0", &[PrintfArg::Str(b"123456\0")]);
    check(b"      1234", b"%10.4s\0", &[PrintfArg::Str(b"123456\0")]);
    check(
        b"    ",
        b"%4.*s\0",
        &[PrintfArg::Int(-5), PrintfArg::Str(b"123456\0")],
    );
    check(b"123456", b"%.s\0", &[PrintfArg::Str(b"123456\0")]);
    check(
        b"a||",
        b"%.s|%.0s|%.*s\0",
        &[
            PrintfArg::Str(b"a\0"),
            PrintfArg::Str(b"b\0"),
            PrintfArg::Int(0),
            PrintfArg::Str(b"c\0"),
        ],
    );
    check(
        b"a  |   |   ",
        b"%-3.s|%-3.0s|%-3.*s\0",
        &[
            PrintfArg::Str(b"a\0"),
            PrintfArg::Str(b"b\0"),
            PrintfArg::Int(0),
            PrintfArg::Str(b"c\0"),
        ],
    );
}

#[test]
fn vsnprintf_truncates_and_rejects_pointer_formats() {
    let mut buf = [b'$'; 8];
    let n = vsnprintf(&mut buf, b"hello world\0", &[]).expect("format");
    assert_eq!(n, 11);
    assert_eq!(&buf[..7], b"hello w");
    assert_eq!(buf[7], 0);

    let mut buf = [0u8; 16];
    assert_eq!(
        vsnprintf(&mut buf, b"%n\0", &[PrintfArg::Ptr(0)]),
        Err(b'n')
    );
    assert_eq!(
        vsnprintf(&mut buf, b"%e\0", &[PrintfArg::Int(1)]),
        Err(b'e')
    );
    assert_eq!(
        vsnprintf(&mut buf, b"%f\0", &[PrintfArg::Int(1)]),
        Err(b'f')
    );
    assert_eq!(
        vsnprintf(&mut buf, b"%g\0", &[PrintfArg::Int(1)]),
        Err(b'g')
    );
    assert_eq!(
        vsnprintf(&mut buf, b"%a\0", &[PrintfArg::Int(1)]),
        Err(b'a')
    );
}

#[test]
fn vsnprintf_matches_null_and_error_pointers() {
    check(b"0000000000000000", b"%p\0", &[PrintfArg::Ptr(0)]);
    check(b"0000000000000000", b"%px\0", &[PrintfArg::Ptr(0)]);
    check(
        b"fffffffffffffff5",
        b"%p\0",
        &[PrintfArg::Ptr((-11i64) as u64)],
    );
    check(
        b"fffffffffffffff5",
        b"%px\0",
        &[PrintfArg::Ptr((-11i64) as u64)],
    );
    check(
        b"ffff0123456789ab",
        b"%px\0",
        &[PrintfArg::Ptr(0xffff_0123_4567_89ab)],
    );
}

fn rtc_bytes() -> [u8; 24] {
    let mut bytes = [0u8; 24];
    bytes[0..4].copy_from_slice(&43i32.to_le_bytes());
    bytes[4..8].copy_from_slice(&35i32.to_le_bytes());
    bytes[8..12].copy_from_slice(&5i32.to_le_bytes());
    bytes[12..16].copy_from_slice(&26i32.to_le_bytes());
    bytes[16..20].copy_from_slice(&10i32.to_le_bytes());
    bytes[20..24].copy_from_slice(&118i32.to_le_bytes());
    bytes
}

fn timespec_bytes(sec: i64, nsec: i64) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&sec.to_le_bytes());
    bytes[8..16].copy_from_slice(&nsec.to_le_bytes());
    bytes
}

fn bitmap_bytes(word: u64) -> [u8; 8] {
    word.to_le_bytes()
}

fn page_flags_expect(
    section: u64,
    node: u64,
    zone: u64,
    last_cpupid: u64,
    kasan_tag: u64,
    mut flags: u64,
    name: &[u8],
) -> [u8; 128] {
    let _ = (section, node, last_cpupid, kasan_tag);
    flags |= (zone & 0x7) << 61;
    let mut out = [0u8; 128];
    let mut n = 0usize;
    n = push_hex_flag(&mut out, n, flags);
    out[n] = b'(';
    n += 1;
    let mut append = false;
    if flags & ((1 << 24) - 1) != 0 {
        for byte in name {
            out[n] = *byte;
            n += 1;
        }
        append = true;
    }
    if append {
        out[n] = b'|';
        n += 1;
    }
    for byte in b"zone=" {
        out[n] = *byte;
        n += 1;
    }
    let zone_val = (flags >> 61) & 0x7;
    if zone_val >= 10 {
        out[n] = b'0' + (zone_val / 10) as u8;
        n += 1;
    }
    out[n] = b'0' + (zone_val % 10) as u8;
    n += 1;
    out[n] = b')';
    n += 1;
    out[n] = 0;
    out
}

fn push_hex_flag(out: &mut [u8], mut n: usize, value: u64) -> usize {
    out[n] = b'0';
    out[n + 1] = b'x';
    n += 2;
    let mut digits = [0u8; 16];
    let mut count = 0usize;
    let mut value = value;
    if value == 0 {
        out[n] = b'0';
        return n + 1;
    }
    while value > 0 {
        let nibble = (value & 0xf) as u8;
        digits[count] = if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + (nibble - 10)
        };
        value >>= 4;
        count += 1;
    }
    while count > 0 {
        count -= 1;
        out[n] = digits[count];
        n += 1;
    }
    n
}

fn expect_bytes(buf: &[u8; 128]) -> &[u8] {
    let mut n = 0usize;
    while n < buf.len() && buf[n] != 0 {
        n += 1;
    }
    &buf[..n]
}

#[test]
fn vsnprintf_matches_symbol_string() {
    let full = b"versatile_init+0x0/0x110";
    check(full, b"%pS\0", &[PrintfArg::Str(full)]);
    check(b"versatile_init", b"%ps\0", &[PrintfArg::Str(full)]);
    check(
        b"prev_fn_of_versatile_init+0x88/0x88",
        b"%pB\0",
        &[PrintfArg::Str(b"prev_fn_of_versatile_init+0x88/0x88")],
    );
    check(
        b"versatile_init+0x9/0x110",
        b"%pSR\0",
        &[PrintfArg::Str(b"versatile_init+0x9/0x110")],
    );
    check(
        b"versatile_init+0x0/0x110 [module_name]",
        b"%pSb\0",
        &[PrintfArg::Str(b"versatile_init+0x0/0x110 [module_name]")],
    );
    check(
        b"versatile_init",
        b"%ps\0",
        &[PrintfArg::Str(b"versatile_init+0x0/0x110 [module_name]")],
    );
    check(b"0x0000000000000000", b"%pS\0", &[PrintfArg::Ptr(0)]);
}

#[test]
fn vsnprintf_matches_clock() {
    check(b"pll1", b"%pC\0", &[PrintfArg::Str(b"pll1")]);
    check(b"  pll1", b"%6pC\0", &[PrintfArg::Str(b"pll1")]);
    check(b"pl", b"%.2pC\0", &[PrintfArg::Str(b"pll1")]);
    check(b"(null)", b"%pC\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pC\0", &[PrintfArg::Ptr(0xab)]);
}

#[test]
fn vsnprintf_matches_netdev_bits() {
    check(b"0x000000000000c000", b"%pNF\0", &[PrintfArg::Int(0xc000)]);
    check(b"0x0000000000000000", b"%pNF\0", &[PrintfArg::Int(0)]);
    check(b"0xffffffffffffffff", b"%pNF\0", &[PrintfArg::Int(-1)]);
    check(
        b"0x000000000000c000",
        b"%pNF\0",
        &[PrintfArg::Str(&0xc000u64.to_le_bytes())],
    );
    check(b"(null)", b"%pNF\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pNF\0", &[PrintfArg::Ptr(0xab)]);
    check(b"(%pN?)", b"%pN\0", &[PrintfArg::Int(0xc000)]);
}

#[test]
fn vsnprintf_matches_bdev_name() {
    check(b"sda", b"%pg\0", &[PrintfArg::Str(b"sda")]);
    check(
        b"sda1",
        b"%pg\0",
        &[PrintfArg::Str(b"sda"), PrintfArg::Int(1)],
    );
    check(
        b"loop0p1",
        b"%pg\0",
        &[PrintfArg::Str(b"loop0"), PrintfArg::Int(1)],
    );
    check(
        b"sda",
        b"%pg\0",
        &[PrintfArg::Str(b"sda"), PrintfArg::Int(0)],
    );
    check(b"(null)", b"%pg\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pg\0", &[PrintfArg::Ptr(0xab)]);
}

#[test]
fn vsnprintf_matches_va_format() {
    check(
        b"hello 7",
        b"%pV\0",
        &[PrintfArg::Nested {
            fmt: b"%s %d\0",
            args: &[PrintfArg::Str(b"hello"), PrintfArg::Int(7)],
        }],
    );
    check(
        b"val=ff",
        b"val=%pV\0",
        &[PrintfArg::Nested {
            fmt: b"%x\0",
            args: &[PrintfArg::Int(0xff)],
        }],
    );
    check(
        b"hello 7",
        b"%pV\0",
        &[PrintfArg::Nested {
            fmt: b"%pV\0",
            args: &[PrintfArg::Nested {
                fmt: b"%s %d\0",
                args: &[PrintfArg::Str(b"hello"), PrintfArg::Int(7)],
            }],
        }],
    );
    check(b"(null)", b"%pV\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pV\0", &[PrintfArg::Ptr(0xab)]);
}

#[test]
fn vsnprintf_matches_rust_fmt_argument() {
    check(
        b"hello 7",
        b"%pA\0",
        &[PrintfArg::Nested {
            fmt: b"%s %d\0",
            args: &[PrintfArg::Str(b"hello"), PrintfArg::Int(7)],
        }],
    );
    check(
        b"val=ff",
        b"val=%pA\0",
        &[PrintfArg::Nested {
            fmt: b"%x\0",
            args: &[PrintfArg::Int(0xff)],
        }],
    );
    check(
        b"hello 7",
        b"%10pA\0",
        &[PrintfArg::Nested {
            fmt: b"%s %d\0",
            args: &[PrintfArg::Str(b"hello"), PrintfArg::Int(7)],
        }],
    );
    check(
        b"hello 7",
        b"%pV\0",
        &[PrintfArg::Nested {
            fmt: b"%pA\0",
            args: &[PrintfArg::Nested {
                fmt: b"%s %d\0",
                args: &[PrintfArg::Str(b"hello"), PrintfArg::Int(7)],
            }],
        }],
    );
    let mut buf = [0u8; 16];
    assert_eq!(
        vsnprintf(&mut buf, b"%pA\0", &[PrintfArg::Ptr(0)]),
        Err(b'A')
    );
}

#[test]
fn vsnprintf_matches_probed_strings() {
    check(b"hello", b"%pks\0", &[PrintfArg::Str(b"hello")]);
    check(b"hello", b"%pus\0", &[PrintfArg::Str(b"hello")]);
    check(b"  hello", b"%7pks\0", &[PrintfArg::Str(b"hello")]);
    check(b"hel", b"%.3pus\0", &[PrintfArg::Str(b"hello")]);
    check(b"(null)", b"%pks\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pus\0", &[PrintfArg::Ptr(0xab)]);
    check(b"(einval)", b"%pk\0", &[PrintfArg::Str(b"hello")]);
    check(b"(einval)", b"%pu\0", &[PrintfArg::Str(b"hello")]);
}

#[test]
fn vsnprintf_matches_device_node_string() {
    let node = b"/foo/bar@0";
    check(b"/foo/bar@0", b"%pOF\0", &[PrintfArg::Str(node)]);
    check(b"/foo/bar@0", b"%pOFf\0", &[PrintfArg::Str(node)]);
    check(b"bar", b"%pOFn\0", &[PrintfArg::Str(node)]);
    check(b"bar@0", b"%pOFP\0", &[PrintfArg::Str(node)]);
    check(
        b"/foo/bar@0:10",
        b"%pOFfp\0",
        &[PrintfArg::Str(node), PrintfArg::Int(10)],
    );
    check(
        b"/foo/bar@0:foo,device:--P-",
        b"%pOFfcF\0",
        &[
            PrintfArg::Str(node),
            PrintfArg::Str(b"foo,device"),
            PrintfArg::Int(1 << 3),
        ],
    );
    check(
        b"\"foo,device\",\"bar\"",
        b"%pOFC\0",
        &[PrintfArg::Str(node), PrintfArg::Str(b"foo,device\0bar\0")],
    );
    check(b"(null)", b"%pOF\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pOF\0", &[PrintfArg::Ptr(0xab)]);
    check(b"(%pO?)", b"%pO\0", &[PrintfArg::Str(node)]);
}

#[test]
fn vsnprintf_matches_address_val() {
    check(
        b"0x0123456789abcdef",
        b"%pa\0",
        &[PrintfArg::Int(0x0123_4567_89ab_cdef)],
    );
    check(
        b"0x0123456789abcdef",
        b"%pap\0",
        &[PrintfArg::Int(0x0123_4567_89ab_cdef)],
    );
    check(
        b"0x00000000c0ffee00",
        b"%pad\0",
        &[PrintfArg::Int(0xc0ff_ee00)],
    );
    check(b"0x0000000000000000", b"%pa\0", &[PrintfArg::Int(0)]);
    check(b"(null)", b"%pa\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pad\0", &[PrintfArg::Ptr(0xab)]);
    check(
        b"0x0123456789abcdef",
        b"%pa\0",
        &[PrintfArg::Str(&0x0123_4567_89ab_cdefu64.to_le_bytes())],
    );
}

#[test]
fn vsnprintf_matches_kernel_ptr_kunit() {
    let ptr = 0xffff_0123_4567_89ab;
    set_kptr_restrict(0);
    set_kptr_capable(false);
    set_in_irq(false);
    set_no_hash_pointers(false);

    let mut hashed = [0u8; 64];
    let n = vsnprintf(&mut hashed, b"%pK\0", &[PrintfArg::Ptr(ptr)]).expect("format");
    assert_eq!(n, 16);
    assert_eq!(&hashed[..8], b"00000000");
    assert_ne!(&hashed[..16], b"ffff0123456789ab");

    let mut plain = [0u8; 64];
    vsnprintf(&mut plain, b"%p\0", &[PrintfArg::Ptr(ptr)]).expect("format");
    assert_eq!(&hashed[..16], &plain[..16]);

    set_no_hash_pointers(true);
    check(b"ffff0123456789ab", b"%pK\0", &[PrintfArg::Ptr(ptr)]);
    set_no_hash_pointers(false);

    set_kptr_restrict(1);
    set_kptr_capable(true);
    check(b"ffff0123456789ab", b"%pK\0", &[PrintfArg::Ptr(ptr)]);
    set_kptr_capable(false);
    check(b"0000000000000000", b"%pK\0", &[PrintfArg::Ptr(ptr)]);

    set_kptr_restrict(2);
    check(b"0000000000000000", b"%pK\0", &[PrintfArg::Ptr(ptr)]);
    set_kptr_restrict(0);
}

#[test]
fn vsnprintf_matches_resource_kunit() {
    check(
        b"[mem 0xc0ffee00 flags 0x200]",
        b"%pr\0",
        &[
            PrintfArg::Int(0xc0ff_ee00),
            PrintfArg::Int(0xc0ff_ee00),
            PrintfArg::Int(0x200),
        ],
    );
    check(
        b"[mem 0x00c0ffee-0xba5eba11 flags 0x200]",
        b"%pr\0",
        &[
            PrintfArg::Int(0xc0_ffee),
            PrintfArg::Int(0xba5e_ba11),
            PrintfArg::Int(0x200),
        ],
    );
    check(
        b"[mem 0xba5eba11-0x00c0ffee flags 0x200]",
        b"%pr\0",
        &[
            PrintfArg::Int(0xba5e_ba11),
            PrintfArg::Int(0xc0_ffee),
            PrintfArg::Int(0x200),
        ],
    );
    check(
        b"[mem 0xba5eba11-0xba5eca11 flags 0x200]",
        b"%pr\0",
        &[
            PrintfArg::Int(0xba5e_ba11),
            PrintfArg::Int(0xba5e_ca11),
            PrintfArg::Int(0x200),
        ],
    );
    check(
        b"[io  size 0x1000 disabled]",
        b"%pR\0",
        &[
            PrintfArg::Int(0xba11),
            PrintfArg::Int(0xca10),
            PrintfArg::Int(0x100 | 0x1000_0000 | 0x2000_0000),
        ],
    );
    check(
        b"[range 0xc0ffee00ba5eba11]",
        b"%pra\0",
        &[
            PrintfArg::Int(0xc0ff_ee00_ba5e_ba11u64 as i64),
            PrintfArg::Int(0xc0ff_ee00_ba5e_ba11u64 as i64),
        ],
    );
    check(
        b"[range 0x0000000000c0ffee-0x00000000ba5eba11]",
        b"%pra\0",
        &[PrintfArg::Int(0xc0_ffee), PrintfArg::Int(0xba5e_ba11)],
    );
    check(
        b"[range 0x00000000ba5eba11-0x0000000000c0ffee]",
        b"%pra\0",
        &[PrintfArg::Int(0xba5e_ba11), PrintfArg::Int(0xc0_ffee)],
    );
    check(b"(null)", b"%pr\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pR\0", &[PrintfArg::Ptr(0xab)]);
}

#[test]
fn vsnprintf_matches_fourcc_kunit() {
    check(
        b"NV12 little-endian (0x3231564e)",
        b"%p4cc\0",
        &[PrintfArg::Int(0x3231_564e)],
    );
    check(
        b"NV12 big-endian (0xb231564e)",
        b"%p4cc\0",
        &[PrintfArg::Int(0xb231_564e)],
    );
    check(
        b".... little-endian (0x10111213)",
        b"%p4cc\0",
        &[PrintfArg::Int(0x1011_1213)],
    );
    check(
        b"Y10  little-endian (0x20303159)",
        b"%p4cc\0",
        &[PrintfArg::Int(0x2030_3159)],
    );
    check(
        b"ABCD (0x41424344)",
        b"%p4ch\0",
        &[PrintfArg::Int(0x4142_4344)],
    );
    check(
        b"DCBA (0x44434241)",
        b"%p4chR\0",
        &[PrintfArg::Int(0x4142_4344)],
    );
    check(
        b"ABCD (0x41424344)",
        b"%p4cl\0",
        &[PrintfArg::Int(u32::from_le(0x4142_4344) as i64)],
    );
    check(
        b"ABCD (0x41424344)",
        b"%p4cb\0",
        &[PrintfArg::Int(u32::from_be(0x4142_4344) as i64)],
    );
    check(b"(null)", b"%p4cc\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%p4cc\0", &[PrintfArg::Ptr(0xab)]);
    check(b"(%p4?)", b"%p4\0", &[PrintfArg::Int(0x4142_4344)]);
}

#[test]
fn vsnprintf_matches_fwnode_kunit() {
    let second = b"first/second";
    let third = b"first/second/third";
    check(b"first/second", b"%pfw\0", &[PrintfArg::Str(second)]);
    check(b"first/second/third", b"%pfw\0", &[PrintfArg::Str(third)]);
    check(b"first/second/third", b"%pfwf\0", &[PrintfArg::Str(third)]);
    check(b"second", b"%pfwP\0", &[PrintfArg::Str(second)]);
    check(b"third", b"%pfwP\0", &[PrintfArg::Str(third)]);
    check(b"(null)", b"%pfw\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pfw\0", &[PrintfArg::Ptr(0xab)]);
    check(b"(%pf?)", b"%pf\0", &[PrintfArg::Str(third)]);
}

#[test]
fn vsnprintf_matches_errptr_kunit() {
    check(b"-1234", b"%pe\0", &[PrintfArg::Ptr((-1234i64) as u64)]);
    let ptr = 0xffff_0123_4567_89ab;
    let mut buf = [0u8; 64];
    let n = vsnprintf(&mut buf, b"%pe\0", &[PrintfArg::Ptr(ptr)]).expect("format");
    assert_eq!(n, 16);
    assert_eq!(&buf[..8], b"00000000");
    assert_ne!(&buf[..16], b"ffff0123456789ab");

    check(
        b"(-ENOTSOCK)",
        b"(%pe)\0",
        &[PrintfArg::Ptr((-88i64) as u64)],
    );
    check(b"(-EAGAIN)", b"(%pe)\0", &[PrintfArg::Ptr((-11i64) as u64)]);
    check(
        b"[-EIO    ]",
        b"[%-8pe]\0",
        &[PrintfArg::Ptr((-5i64) as u64)],
    );
    check(
        b"[    -EIO]",
        b"[%8pe]\0",
        &[PrintfArg::Ptr((-5i64) as u64)],
    );
    check(
        b"-EPROBE_DEFER",
        b"%pe\0",
        &[PrintfArg::Ptr((-517i64) as u64)],
    );
}

#[test]
fn vsnprintf_matches_flags_kunit() {
    let expect = page_flags_expect(0, 0, 0, 0, 0, 0, b"");
    check(expect_bytes(&expect), b"%pGp\0", &[PrintfArg::Int(0)]);

    let flags = 1u64 << 24;
    let expect = page_flags_expect(0, 0, 0, 0, 0, flags, b"");
    check(
        expect_bytes(&expect),
        b"%pGp\0",
        &[PrintfArg::Int(flags as i64)],
    );

    let flags = (1u64 << 24) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 8) | (1 << 17);
    let expect = page_flags_expect(
        1,
        1,
        1,
        0x1fffff,
        1,
        flags,
        b"uptodate|dirty|lru|active|swapbacked",
    );
    check(
        expect_bytes(&expect),
        b"%pGp\0",
        &[PrintfArg::Int(flags as i64 | (1 << 61))],
    );

    let vma = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6);
    check(
        b"read|exec|mayread|maywrite|mayexec",
        b"%pGv\0",
        &[PrintfArg::Int(vma)],
    );

    let transhuge = {
        let reclaim = (1 << 10) | (1 << 11);
        let user = reclaim | (1 << 6) | (1 << 7) | (1 << 20);
        let highuser = user | (1 << 1);
        let movable = highuser | (1 << 3);
        let light = (movable | (1 << 18) | (1 << 19) | (1 << 13)) & !reclaim;
        light | (1 << 10)
    };
    check(
        b"GFP_TRANSHUGE",
        b"%pGg\0",
        &[PrintfArg::Int(transhuge as i64)],
    );
    check(
        b"GFP_ATOMIC|GFP_DMA",
        b"%pGg\0",
        &[PrintfArg::Int(((1 << 5) | (1 << 11) | 1) as i64)],
    );
    check(b"__GFP_HIGH", b"%pGg\0", &[PrintfArg::Int(1 << 5)]);

    let unknown = !((1u64 << 24) - 1);
    let mut hex = [0u8; 32];
    let n = {
        let mut tmp = [0u8; 32];
        let len = push_hex_flag(&mut tmp, 0, unknown);
        tmp[..len].iter().enumerate().for_each(|(i, b)| hex[i] = *b);
        len
    };
    check(&hex[..n], b"%pGg\0", &[PrintfArg::Int(unknown as i64)]);

    let mixed = unknown | (1 << 5);
    let mut mixed_expect = [0u8; 48];
    mixed_expect[..11].copy_from_slice(b"__GFP_HIGH|");
    let n = push_hex_flag(&mut mixed_expect, 11, unknown);
    check(
        &mixed_expect[..n],
        b"%pGg\0",
        &[PrintfArg::Int(mixed as i64)],
    );
}

#[test]
fn vsnprintf_matches_bitmap_kunit() {
    let zero = bitmap_bytes(0);
    check(
        b"00000|00000",
        b"%20pb|%*pb\0",
        &[
            PrintfArg::Str(&zero),
            PrintfArg::Int(20),
            PrintfArg::Str(&zero),
        ],
    );
    check(
        b"|",
        b"%20pbl|%*pbl\0",
        &[
            PrintfArg::Str(&zero),
            PrintfArg::Int(20),
            PrintfArg::Str(&zero),
        ],
    );

    let mut primes = 0u64;
    for bit in [2usize, 3, 5, 7, 11, 13, 17, 19] {
        primes |= 1u64 << bit;
    }
    let primes = bitmap_bytes(primes);
    check(
        b"a28ac|a28ac",
        b"%20pb|%*pb\0",
        &[
            PrintfArg::Str(&primes),
            PrintfArg::Int(20),
            PrintfArg::Str(&primes),
        ],
    );
    check(
        b"2-3,5,7,11,13,17,19|2-3,5,7,11,13,17,19",
        b"%20pbl|%*pbl\0",
        &[
            PrintfArg::Str(&primes),
            PrintfArg::Int(20),
            PrintfArg::Str(&primes),
        ],
    );

    let full = bitmap_bytes(0xfffff);
    check(
        b"fffff|fffff",
        b"%20pb|%*pb\0",
        &[
            PrintfArg::Str(&full),
            PrintfArg::Int(20),
            PrintfArg::Str(&full),
        ],
    );
    check(
        b"0-19|0-19",
        b"%20pbl|%*pbl\0",
        &[
            PrintfArg::Str(&full),
            PrintfArg::Int(20),
            PrintfArg::Str(&full),
        ],
    );

    let mut large = [0u8; 8192];
    for bit in (1..21).chain(60000..60015) {
        let word = bit / 64;
        let at = word * 8;
        let mut value = 0u64;
        for (i, byte) in large[at..at + 8].iter().enumerate() {
            value |= u64::from(*byte) << (8 * i);
        }
        value |= 1u64 << (bit % 64);
        large[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    check(
        b"1-20,60000-60014",
        b"%*pbl\0",
        &[PrintfArg::Int(1 << 16), PrintfArg::Str(&large)],
    );
}

#[test]
fn vsnprintf_matches_time_and_date_kunit() {
    let tm = rtc_bytes();
    let t = 1_546_615_943i64;
    check(b"(%pt?)", b"%pt\0", &[PrintfArg::Str(&tm)]);
    check(b"2018-11-26T05:35:43", b"%ptR\0", &[PrintfArg::Str(&tm)]);
    check(b"0118-10-26T05:35:43", b"%ptRr\0", &[PrintfArg::Str(&tm)]);
    check(
        b"05:35:43|2018-11-26",
        b"%ptRt|%ptRd\0",
        &[PrintfArg::Str(&tm), PrintfArg::Str(&tm)],
    );
    check(
        b"05:35:43|0118-10-26",
        b"%ptRtr|%ptRdr\0",
        &[PrintfArg::Str(&tm), PrintfArg::Str(&tm)],
    );
    check(
        b"05:35:43|2018-11-26",
        b"%ptRttr|%ptRdtr\0",
        &[PrintfArg::Str(&tm), PrintfArg::Str(&tm)],
    );
    check(
        b"05:35:43 tr|2018-11-26 tr",
        b"%ptRt tr|%ptRd tr\0",
        &[PrintfArg::Str(&tm), PrintfArg::Str(&tm)],
    );
    check(b"2019-01-04T15:32:23", b"%ptT\0", &[PrintfArg::Int(t)]);
    check(b"0119-00-04T15:32:23", b"%ptTr\0", &[PrintfArg::Int(t)]);
    check(
        b"15:32:23|2019-01-04",
        b"%ptTt|%ptTd\0",
        &[PrintfArg::Int(t), PrintfArg::Int(t)],
    );
    check(
        b"15:32:23|0119-00-04",
        b"%ptTtr|%ptTdr\0",
        &[PrintfArg::Int(t), PrintfArg::Int(t)],
    );
    check(b"2019-01-04 15:32:23", b"%ptTs\0", &[PrintfArg::Int(t)]);
    check(b"0119-00-04 15:32:23", b"%ptTsr\0", &[PrintfArg::Int(t)]);
    check(
        b"15:32:23|2019-01-04",
        b"%ptTts|%ptTds\0",
        &[PrintfArg::Int(t), PrintfArg::Int(t)],
    );
    check(
        b"15:32:23|0119-00-04",
        b"%ptTtrs|%ptTdrs\0",
        &[PrintfArg::Int(t), PrintfArg::Int(t)],
    );
    let ts = timespec_bytes(t, 11_235_813);
    check(
        b"2019-01-04T15:32:23.011235813",
        b"%ptS\0",
        &[PrintfArg::Str(&ts)],
    );
    check(b"1546615943.011235813", b"%ptSp\0", &[PrintfArg::Str(&ts)]);
    let ts = timespec_bytes(0, 0);
    check(b"0.000000000", b"%ptSp\0", &[PrintfArg::Str(&ts)]);
    let ts = timespec_bytes(-1, 0);
    check(b"-1.000000000", b"%ptSp\0", &[PrintfArg::Str(&ts)]);
    check(
        b"1969-12-31T23:59:59.000000000",
        b"%ptS\0",
        &[PrintfArg::Str(&ts)],
    );
    let ts = timespec_bytes(-1, 999_999_999);
    check(b"-1.999999999", b"%ptSp\0", &[PrintfArg::Str(&ts)]);
    let ts = timespec_bytes(i64::MIN, 999_999_999);
    check(
        b"-9223372036854775808.999999999",
        b"%ptSp\0",
        &[PrintfArg::Str(&ts)],
    );
    let ts = timespec_bytes(i64::MAX, 999_999_999);
    check(
        b"9223372036854775807.999999999",
        b"%ptSp\0",
        &[PrintfArg::Str(&ts)],
    );
}

#[test]
fn vsnprintf_matches_dentry_kunit() {
    let foo = b"foo";
    let alfa = b"foo/bravo/alfa";
    let romeo = b"foo/bravo/alfa/romeo";
    check(b"foo", b"%pd\0", &[PrintfArg::Str(foo)]);
    check(b"foo", b"%pd2\0", &[PrintfArg::Str(foo)]);
    check(b"(null)", b"%pd\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pd\0", &[PrintfArg::Ptr(0xab)]);
    check(b"(null)", b"%pD\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pD\0", &[PrintfArg::Ptr(0xab)]);
    check(b"romeo", b"%pd\0", &[PrintfArg::Str(romeo)]);
    check(b"alfa/romeo", b"%pd2\0", &[PrintfArg::Str(romeo)]);
    check(b"bravo/alfa/romeo", b"%pd3\0", &[PrintfArg::Str(romeo)]);
    check(b"/bravo/alfa/romeo", b"%pd4\0", &[PrintfArg::Str(romeo)]);
    check(b"/bravo/alfa", b"%pd4\0", &[PrintfArg::Str(alfa)]);
    check(
        b"bravo/alfa  |bravo/alfa  ",
        b"%-12pd2|%*pd2\0",
        &[
            PrintfArg::Str(alfa),
            PrintfArg::Int(-12),
            PrintfArg::Str(alfa),
        ],
    );
    check(
        b"  bravo/alfa|  bravo/alfa",
        b"%12pd2|%*pd2\0",
        &[
            PrintfArg::Str(alfa),
            PrintfArg::Int(12),
            PrintfArg::Str(alfa),
        ],
    );
    check(b"alfa/romeo", b"%pD2\0", &[PrintfArg::Str(romeo)]);
}

#[test]
fn vsnprintf_matches_uuid_kunit() {
    let uuid = [
        0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf,
    ];
    check(
        b"00010203-0405-0607-0809-0a0b0c0d0e0f",
        b"%pUb\0",
        &[PrintfArg::Str(&uuid)],
    );
    check(
        b"00010203-0405-0607-0809-0A0B0C0D0E0F",
        b"%pUB\0",
        &[PrintfArg::Str(&uuid)],
    );
    check(
        b"03020100-0504-0706-0809-0a0b0c0d0e0f",
        b"%pUl\0",
        &[PrintfArg::Str(&uuid)],
    );
    check(
        b"03020100-0504-0706-0809-0A0B0C0D0E0F",
        b"%pUL\0",
        &[PrintfArg::Str(&uuid)],
    );
}

#[test]
fn vsnprintf_matches_ip6_kunit() {
    let addr = [
        0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00,
        0x08,
    ];
    let single_zero = [
        0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00,
        0x08,
    ];
    let mut sa = [0u8; 28];
    sa[0] = 10;
    sa[2] = 0x30;
    sa[3] = 0x39;
    sa[8..24].copy_from_slice(&addr);
    check(
        b"00010002000300040005000600070008|0001:0002:0003:0004:0005:0006:0007:0008",
        b"%pi6|%pI6\0",
        &[PrintfArg::Str(&addr), PrintfArg::Str(&addr)],
    );
    check(
        b"00010002000300040005000600070008|0001:0002:0003:0004:0005:0006:0007:0008",
        b"%piS|%pIS\0",
        &[PrintfArg::Str(&sa), PrintfArg::Str(&sa)],
    );
    check(b"1:2:3:4:5:6:7:8", b"%pI6c\0", &[PrintfArg::Str(&addr)]);
    check(
        b"1:0:3:4:5:6:7:8",
        b"%pI6c\0",
        &[PrintfArg::Str(&single_zero)],
    );
    check(
        b"[1:2:3:4:5:6:7:8]:12345",
        b"%pISpc\0",
        &[PrintfArg::Str(&sa)],
    );
}

#[test]
fn vsnprintf_matches_ip4_kunit() {
    let loopback = [127, 0, 0, 1];
    let sa_loopback = [2, 0, 0x30, 0x39, 127, 0, 0, 1];
    let sa_mapped = [2, 0, 0x30, 0x39, 1, 2, 3, 4];
    check(
        b"127.000.000.001|127.0.0.1",
        b"%pi4|%pI4\0",
        &[PrintfArg::Str(&loopback), PrintfArg::Str(&loopback)],
    );
    check(
        b"127.000.000.001|127.0.0.1",
        b"%piS|%pIS\0",
        &[PrintfArg::Str(&sa_loopback), PrintfArg::Str(&sa_loopback)],
    );
    check(
        b"001.002.003.004:12345|1.2.3.4:12345",
        b"%piSp|%pISp\0",
        &[PrintfArg::Str(&sa_mapped), PrintfArg::Str(&sa_mapped)],
    );
    check(b"(null)", b"%pI4\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%piS\0", &[PrintfArg::Ptr((-11i64) as u64)]);
}

#[test]
fn vsnprintf_matches_mac_kunit() {
    let addr = [0x2d, 0x48, 0xd6, 0xfc, 0x7a, 0x05];
    check(b"2d:48:d6:fc:7a:05", b"%pM\0", &[PrintfArg::Str(&addr)]);
    check(b"05:7a:fc:d6:48:2d", b"%pMR\0", &[PrintfArg::Str(&addr)]);
    check(b"05:7A:FC:D6:48:2D", b"%pMRU\0", &[PrintfArg::Str(&addr)]);
    check(b"2d-48-d6-fc-7a-05", b"%pMF\0", &[PrintfArg::Str(&addr)]);
    check(b"2d48d6fc7a05", b"%pm\0", &[PrintfArg::Str(&addr)]);
    check(b"2D48D6FC7A05", b"%pmU\0", &[PrintfArg::Str(&addr)]);
    check(b"057afcd6482d", b"%pmR\0", &[PrintfArg::Str(&addr)]);
}

#[test]
fn vsnprintf_matches_hex_string_kunit() {
    let buf = [0xc0, 0xff, 0xee];
    check(
        b"c0 ff ee|c0:ff:ee|c0-ff-ee|c0ffee",
        b"%3ph|%3phC|%3phD|%3phN\0",
        &[
            PrintfArg::Str(&buf),
            PrintfArg::Str(&buf),
            PrintfArg::Str(&buf),
            PrintfArg::Str(&buf),
        ],
    );
    check(
        b"c0 ff ee|c0:ff:ee|c0-ff-ee|c0ffee",
        b"%*ph|%*phC|%*phD|%*phN\0",
        &[
            PrintfArg::Int(3),
            PrintfArg::Str(&buf),
            PrintfArg::Int(3),
            PrintfArg::Str(&buf),
            PrintfArg::Int(3),
            PrintfArg::Str(&buf),
            PrintfArg::Int(3),
            PrintfArg::Str(&buf),
        ],
    );
}

#[test]
fn vsnprintf_matches_escaped_string_pointer_cases() {
    check(b"(null)", b"%pE\0", &[PrintfArg::Ptr(0)]);
    check(b"(efault)", b"%pE\0", &[PrintfArg::Ptr((-11i64) as u64)]);
    check(b"(efault)", b"%pE\0", &[PrintfArg::Ptr(0xab)]);
    check(b"\\n", b"%pE\0", &[PrintfArg::Str(b"\nhello")]);
    check(b"\\nhel", b"%4pE\0", &[PrintfArg::Str(b"\nhello")]);
}

#[test]
fn vsnprintf_hashes_a_real_plain_pointer() {
    let ptr = 0xffff_0123_4567_89ab;
    let mut buf = [0u8; 64];
    let n = vsnprintf(&mut buf, b"%p\0", &[PrintfArg::Ptr(ptr)]).expect("format");
    assert_eq!(n, 16);
    assert_eq!(&buf[..8], b"00000000");
    assert_ne!(&buf[..16], b"ffff0123456789ab");
    assert_eq!(buf[16], 0);
    assert_ne!(&buf[..16], b"(____ptrval____)");

    let mut hashed = [0u8; 64];
    let n = vsnprintf(&mut hashed, b"%pF\0", &[PrintfArg::Ptr(ptr)]).expect("format");
    assert_eq!(n, 16);
    assert_eq!(&hashed[..16], &buf[..16]);
    assert_ne!(&hashed[..16], b"ffff0123456789ab");

    let mut other = [0u8; 64];
    let n = vsnprintf(&mut other, b"%pZxy\0", &[PrintfArg::Ptr(ptr)]).expect("format");
    assert_eq!(n, 16);
    assert_eq!(&other[..16], &buf[..16]);
}

#[test]
fn vsnprintf_unknown_pointer_letters_match_plain_p() {
    check(b"0000000000000000", b"%pF\0", &[PrintfArg::Ptr(0)]);
    check(
        b"fffffffffffffff5",
        b"%pF\0",
        &[PrintfArg::Ptr((-11i64) as u64)],
    );
}

#[test]
fn vsnprintf_matches_l_and_h_length_modifiers() {
    check(
        b"4294967296|-1|ff",
        b"%Ld|%Hd|%Hx\0",
        &[
            PrintfArg::Int(4_294_967_296),
            PrintfArg::Int(255),
            PrintfArg::Int(0x1ff),
        ],
    );
    check(b"255", b"%Hu\0", &[PrintfArg::Int(0x1ff)]);
}

#[test]
fn vscnprintf_returns_written_length() {
    let mut buf = [b'$'; 8];
    let n = vscnprintf(&mut buf, b"hello world\0", &[]).expect("format");
    assert_eq!(n, 7);
    assert_eq!(&buf[..7], b"hello w");
    assert_eq!(buf[7], 0);

    let mut full = [0u8; 16];
    let n = vscnprintf(&mut full, b"hello\0", &[]).expect("format");
    assert_eq!(n, 5);
    assert_eq!(&full[..5], b"hello");

    let n = vscnprintf(&mut [], b"hello\0", &[]).expect("format");
    assert_eq!(n, 0);

    let mut buf = [0u8; 16];
    assert_eq!(
        vscnprintf(&mut buf, b"%n\0", &[PrintfArg::Ptr(0)]),
        Err(b'n')
    );
}

#[test]
fn vsnprintf_handles_i32_min_width_huge_precision_and_zero_escaped() {
    // -i32::MIN width clamps without overflow.
    let mut buf = [0u8; 32];
    let n = vsnprintf(
        &mut buf,
        b"%*d\0",
        &[PrintfArg::Int(i64::from(i32::MIN)), PrintfArg::Int(5)],
    )
    .expect("format");
    assert_eq!(n, (1 << 23) - 1);
    assert_eq!(buf[0], b'5');

    // Huge precision must not underflow width - precision.
    let n = vsnprintf(&mut buf, b"%.9999999999d\0", &[PrintfArg::Int(7)]).expect("format");
    assert_eq!(n, (1 << 15) - 1);
    assert_eq!(buf[0], b'0');

    // %*pE with width 0 must consume the argument so following args align.
    check(
        b"|42",
        b"%*pE|%d\0",
        &[
            PrintfArg::Int(0),
            PrintfArg::Str(b"\nhello"),
            PrintfArg::Int(42),
        ],
    );
    // %0pE treats '0' as ZEROPAD flag, leaving width = -1 (1 byte escaped).
    check(
        b"\\n|42",
        b"%0pE|%d\0",
        &[PrintfArg::Str(b"\nhello"), PrintfArg::Int(42)],
    );
}

#[test]
fn vsnprintf_of_over_256_bytes_does_not_panic() {
    let mut long_path = [b'a'; 300];
    long_path[0] = b'/';
    let mut buf = [0u8; 512];
    let n = vsnprintf(
        &mut buf,
        b"%pOFfpF\0",
        &[
            PrintfArg::Str(&long_path),
            PrintfArg::Int(12345),
            PrintfArg::Int(0x1e),
        ],
    )
    .expect("format");
    assert_eq!(n, 256);
    assert_eq!(buf[0], b'/');
}

#[test]
fn vsnprintf_resource_prints_full_64bit_addresses() {
    check(
        b"[mem 0x100000000-0x1ffffffff 64bit]",
        b"%pR\0",
        &[
            PrintfArg::Int(0x1_0000_0000),
            PrintfArg::Int(0x1_ffff_ffff),
            PrintfArg::Int(0x0010_0200),
        ],
    );
    check(
        b"[io  0x10000-0x100ff flags 0x100]",
        b"%pr\0",
        &[
            PrintfArg::Int(0x1_0000),
            PrintfArg::Int(0x1_00ff),
            PrintfArg::Int(0x100),
        ],
    );
    check(
        b"[bus 100-1ff flags 0x1000]",
        b"%pr\0",
        &[
            PrintfArg::Int(0x100),
            PrintfArg::Int(0x1ff),
            PrintfArg::Int(0x1000),
        ],
    );
}

#[test]
fn vsnprintf_time_handles_i32_max_rtc_fields_without_overflow() {
    let mut bytes = [0u8; 24];
    bytes[16..20].copy_from_slice(&i32::MAX.to_le_bytes()); // tm_mon = i32::MAX
    bytes[20..24].copy_from_slice(&i32::MAX.to_le_bytes()); // tm_year = i32::MAX
    let mut buf = [0u8; 64];
    let n = vsnprintf(&mut buf, b"%ptR\0", &[PrintfArg::Str(&bytes)]).expect("format");
    assert!(n > 0);
}
