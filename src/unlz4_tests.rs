use super::*;
use crate::lz4::{lz4_compress_bound, lz4_compress_default};

const PLAIN: &[u8] = b"hello unlz4 payload hello unlz4 payload";

fn push(out: &mut [u8], at: &mut usize, bytes: &[u8]) {
    out[*at..*at + bytes.len()].copy_from_slice(bytes);
    *at += bytes.len();
}

fn frame(chunks: &[&[u8]], trailer_magic: bool, end_marker: bool) -> ([u8; 256], usize) {
    let mut out = [0u8; 256];
    let mut at = 0usize;
    push(&mut out, &mut at, &ARCHIVE_MAGIC.to_le_bytes());
    for chunk in chunks {
        let mut packed = [0u8; 128];
        let bound = lz4_compress_bound(chunk.len());
        let packed_len = lz4_compress_default(chunk, &mut packed[..bound]);
        assert!(packed_len > 0);
        push(&mut out, &mut at, &(packed_len as u32).to_le_bytes());
        push(&mut out, &mut at, &packed[..packed_len]);
    }
    if trailer_magic {
        push(&mut out, &mut at, &ARCHIVE_MAGIC.to_le_bytes());
    }
    if end_marker {
        push(&mut out, &mut at, &0u32.to_le_bytes());
    }
    (out, at)
}

fn decode(input: &[u8], expect: &[u8]) {
    let mut out = [0u8; 128];
    let n = match unlz4(input, &mut out) {
        Ok(len) => len,
        Err(code) => {
            assert_eq!(code, 0);
            0
        }
    };
    assert_eq!(&out[..n], expect);
}

#[test]
fn unlz4_decodes_legacy_chunks_and_concatenated_magic() {
    let (one, one_len) = frame(&[PLAIN], false, false);
    decode(&one[..one_len], PLAIN);

    let (two, two_len) = frame(&[b"hello ", b"unlz4"], false, true);
    decode(&two[..two_len], b"hello unlz4");

    let (joined, joined_len) = frame(&[PLAIN], true, false);
    decode(&joined[..joined_len], PLAIN);

    let mut empty = [0u8; 4];
    empty.copy_from_slice(&ARCHIVE_MAGIC.to_le_bytes());
    decode(&empty, b"");
}

#[test]
fn unlz4_rejects_bad_magic_truncation_and_short_output() {
    let (stream, len) = frame(&[PLAIN], false, false);
    let mut out = [0u8; 128];
    let mut bad = [0u8; 256];
    bad[..len].copy_from_slice(&stream[..len]);
    bad[0] = 0;
    assert_eq!(unlz4(&bad[..len], &mut out), Err(-1));
    assert_eq!(unlz4(&stream[..len - 1], &mut out), Err(-1));
    let mut tiny = [0u8; 4];
    assert_eq!(unlz4(&stream[..len], &mut tiny), Err(-1));
    assert_eq!(unlz4(b"\x02\x21", &mut out), Err(-1));
}
