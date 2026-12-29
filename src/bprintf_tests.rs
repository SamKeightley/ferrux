use super::*;
use crate::vsprintf::{PrintfArg, vsnprintf};

fn roundtrip(fmt: &[u8], args: &[PrintfArg<'_>]) {
    let mut bin = [0u32; 32];
    let words = vbin_printf(&mut bin, fmt, args);
    assert!(words <= bin.len());

    let mut expect = [0u8; 128];
    let expect_len = vsnprintf(&mut expect, fmt, args).expect("vsnprintf");

    let mut got = [0u8; 128];
    let got_len = bstr_printf(&mut got, fmt, &bin[..words]).expect("bstr_printf");
    assert_eq!(got_len, expect_len);
    assert_eq!(&got[..got_len], &expect[..expect_len]);
}

#[test]
fn vbin_printf_roundtrips_strings_and_numbers() {
    roundtrip(b"%s %d\0", &[PrintfArg::Str(b"hello"), PrintfArg::Int(7)]);
    roundtrip(b"%c:%x\0", &[PrintfArg::Char(b'A'), PrintfArg::Int(0x2a)]);
    roundtrip(b"%lld\0", &[PrintfArg::Int(4_294_967_296)]);
    roundtrip(b"%*d\0", &[PrintfArg::Int(4), PrintfArg::Int(12)]);
}

#[test]
fn vbin_printf_roundtrips_pointer_and_mac() {
    roundtrip(b"%px\0", &[PrintfArg::Ptr(0xffff_0123_4567_89ab)]);
    let mac = [0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55];
    roundtrip(b"%pM\0", &[PrintfArg::Str(&mac)]);
}

#[test]
fn vbin_printf_reports_needed_words_when_short() {
    let mut bin = [0u32; 1];
    let words = vbin_printf(
        &mut bin,
        b"%s %d\0",
        &[PrintfArg::Str(b"hello"), PrintfArg::Int(7)],
    );
    assert!(words > bin.len());
}
