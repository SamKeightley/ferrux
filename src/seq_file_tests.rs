use super::*;
use crate::vsprintf::PrintfArg;

#[test]
fn seq_write_keeps_a_spare_byte() {
    let mut buf = [0u8; 8];
    let mut seq = SeqFile::new(&mut buf);

    assert_eq!(seq.write(b"hello"), 0);
    assert_eq!(seq.count(), 5);
    assert!(!seq.has_overflowed());
    assert_eq!(seq.written(), b"hello");

    assert_eq!(seq.write(b"xy"), 0);
    assert_eq!(seq.written(), b"helloxy");
    assert!(!seq.has_overflowed());

    assert_eq!(seq.write(b"z"), -1);
    assert!(seq.has_overflowed());
    assert_eq!(seq.count(), 8);
    assert_eq!(&seq.written()[..7], b"helloxy");
}

#[test]
fn seq_putc_fills_the_last_byte() {
    let mut buf = [0u8; 4];
    let mut seq = SeqFile::new(&mut buf);

    seq.putc(b'a');
    seq.putc(b'b');
    seq.putc(b'c');
    assert_eq!(seq.written(), b"abc");
    assert!(!seq.has_overflowed());

    seq.putc(b'd');
    assert_eq!(seq.written(), b"abcd");
    assert!(seq.has_overflowed());

    seq.putc(b'e');
    assert_eq!(seq.written(), b"abcd");
    assert_eq!(seq.count(), 4);
}

#[test]
fn seq_puts_writes_the_string_without_nul() {
    let mut buf = [0u8; 8];
    let mut seq = SeqFile::new(&mut buf);

    seq.puts(b"hi\0ignored");
    assert_eq!(seq.written(), b"hi");
    seq.puts(b"!");
    assert_eq!(seq.written(), b"hi!");
    assert!(!seq.has_overflowed());

    seq.puts(b"toolong");
    assert!(seq.has_overflowed());
}

#[test]
fn seq_printf_formats_and_overflows() {
    let mut buf = [0u8; 16];
    let mut seq = SeqFile::new(&mut buf);

    seq.printf(b"%s %d\0", &[PrintfArg::Str(b"n\0"), PrintfArg::Int(7)]);
    assert_eq!(seq.written(), b"n 7");
    assert!(!seq.has_overflowed());

    seq.printf(b"%s\0", &[PrintfArg::Str(b"0123456789abcdef\0")]);
    assert!(seq.has_overflowed());
    assert_eq!(seq.count(), 16);
}
