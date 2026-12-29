use super::*;

const HELLO: &[u8] = b"\x42\x5a\x68\x31\x31\x41\x59\x26\x53\x59\xc7\x0a\xcc\x90\x00\x00\x02\x19\x80\x40\x00\x10\x00\x12\x65\xc2\x10\x20\x00\x31\x03\x40\xd0\x20\x01\xa6\x9a\x1e\xe4\xe0\x2d\xdc\x7c\x5d\xc9\x14\xe1\x42\x43\x1c\x2b\x32\x40";
const EMPTY: &[u8] = b"\x42\x5a\x68\x31\x17\x72\x45\x38\x50\x90\x00\x00\x00\x00";
const REPEAT: &[u8] = b"\x42\x5a\x68\x31\x31\x41\x59\x26\x53\x59\x54\x13\x5f\xba\x00\x00\x63\x81\x00\x38\x00\x20\x00\x30\xcc\x05\x29\xa6\x11\x70\x8b\x08\xbc\x5d\xc9\x14\xe1\x42\x41\x50\x4d\x7e\xe8";
const TEXT: &[u8] = b"\x42\x5a\x68\x31\x31\x41\x59\x26\x53\x59\x86\x01\xee\xcc\x00\x00\x6d\x93\x80\x40\x01\x04\x00\x3f\xff\xff\xf0\x30\x00\xb8\x0a\x00\x06\x80\x00\x0a\x00\x06\x80\x00\x02\x95\x29\xa9\xa6\x8d\x18\x4d\x0d\xa9\xb6\xa4\xc1\x39\x13\x24\xfa\x26\x49\xf0\x4d\x49\x82\x6a\x4e\x84\xf7\x27\xd9\x30\x4e\xc4\xc1\x3b\x09\xb1\x37\x13\xb9\x3c\x13\xa9\x36\x27\xa1\x3f\x09\x82\x6e\x26\x49\xdc\x9a\x13\x91\x35\x27\x82\x68\x4e\xa4\xfe\x26\xc4\xd0\x99\x26\x49\xd0\xab\xc9\x3c\x93\xfc\x5d\xc9\x14\xe1\x42\x42\x18\x07\xbb\x30";

fn decode(input: &[u8], expect: &[u8]) {
    let mut dbuf = [0u32; 100_000];
    let mut out = [0u8; 2048];
    let n = match bunzip2(input, &mut out, &mut dbuf) {
        Ok(len) => len,
        Err(code) => {
            assert_eq!(code, 0);
            0
        }
    };
    assert_eq!(&out[..n], expect);
}

#[test]
fn bunzip2_matches_python_bzip2_streams() {
    decode(HELLO, b"hello bunzip2");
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
fn bunzip2_rejects_bad_magic_and_short_output() {
    let mut dbuf = [0u32; 100_000];
    let mut out = [0u8; 4];
    assert_eq!(
        bunzip2(b"not bzip", &mut out, &mut dbuf),
        Err(RETVAL_NOT_BZIP_DATA)
    );
    assert_eq!(
        bunzip2(HELLO, &mut out, &mut dbuf),
        Err(RETVAL_UNEXPECTED_OUTPUT_EOF)
    );
}

#[test]
fn bunzip2_rejects_a_flipped_crc() {
    let mut bad = [0u8; 53];
    bad.copy_from_slice(HELLO);
    bad[12] ^= 0xff;
    let mut dbuf = [0u32; 100_000];
    let mut out = [0u8; 64];
    assert_eq!(bunzip2(&bad, &mut out, &mut dbuf), Err(RETVAL_DATA_ERROR));
}

#[test]
fn bunzip2_decodes_a_block_larger_than_one_hundred_kilobytes() {
    let input = include_bytes!("bunzip2_multiblock.bin");
    let mut dbuf = [0u32; 100_000];
    let mut out = [0u8; 100_001];
    let n = match bunzip2(input, &mut out, &mut dbuf) {
        Ok(len) => len,
        Err(code) => {
            assert_eq!(code, 0);
            0
        }
    };
    assert_eq!(n, 100_001);
    let mut i = 0usize;
    while i < n {
        assert_eq!(out[i], ((i * 7 + 3) & 255) as u8);
        i += 1;
    }
}
