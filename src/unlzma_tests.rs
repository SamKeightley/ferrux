use super::*;

const HELLO: &[u8] = b"\x5d\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x34\x19\x49\xee\x8d\xe9\x16\xfd\x57\x57\x31\x29\x26\xa6\x23\x2d\xff\xfc\x5a\xa0\x00";
const EMPTY: &[u8] =
    b"\x5d\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x83\xff\xfb\xff\xff\xc0\x00\x00\x00";
const REPEAT: &[u8] = b"\x5d\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x30\x98\x88\xad\x4b\x37\x12\xa2\xa2\xcd\x1c\xcf\xff\xff\xda\xd3\x00\x00";
const TEXT: &[u8] = b"\x5d\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x2a\x1a\x08\xa2\x03\x25\x66\xf1\x4b\x78\xc5\xa2\x05\xff\x2e\xe6\xd9\xd2\x20\x1a\xad\x34\xf8\xe2\x1d\xe8\x41\x36\xfa\xdc\x06\x69\xbb\x3c\xe4\x10\x34\x27\x09\xeb\xb3\x66\xe3\xed\x37\x98\xed\x92\xad\xd5\x27\x3c\xcc\x36\x9d\x61\x5f\xfd\xef\x18\x00";

fn decode(input: &[u8], expect: &[u8]) {
    let mut probs = [0u16; 8192];
    let mut out = [0u8; 1024];
    let n = match unlzma(input, &mut out, &mut probs) {
        Ok(len) => len,
        Err(code) => {
            assert_eq!(code, 0);
            0
        }
    };
    assert_eq!(&out[..n], expect);
}

#[test]
fn unlzma_matches_python_lzma_alone_streams() {
    decode(HELLO, b"hello unlzma");
    decode(EMPTY, b"");
    let mut repeated = [0u8; 600];
    let mut i = 0usize;
    while i < repeated.len() {
        repeated[i] = b"abc"[i % 3];
        i += 1;
    }
    decode(REPEAT, &repeated);
    let phrase = b"The quick brown fox jumps over the lazy dog. ";
    let mut text = [0u8; 900];
    let mut at = 0usize;
    while at < text.len() {
        text[at] = phrase[at % phrase.len()];
        at += 1;
    }
    decode(TEXT, &text);
}

#[test]
fn unlzma_rejects_a_bad_header_and_short_output() {
    let mut probs = [0u16; 8192];
    let mut out = [0u8; 4];
    assert_eq!(unlzma(b"short", &mut out, &mut probs), Err(-1));
    let mut bad = [0u8; 35];
    bad.copy_from_slice(HELLO);
    bad[0] = 9 * 5 * 5;
    assert_eq!(unlzma(&bad, &mut out, &mut probs), Err(-1));
    assert_eq!(unlzma(HELLO, &mut out, &mut probs), Err(-1));
}
