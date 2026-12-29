use super::*;
use crate::lzo::{LZO_E_OK, lzo1x_1_compress};

const PLAIN: &[u8] = b"hello lzo payload hello lzo payload";

fn push(out: &mut [u8], at: &mut usize, bytes: &[u8]) {
    out[*at..*at + bytes.len()].copy_from_slice(bytes);
    *at += bytes.len();
}

fn header(out: &mut [u8], version: u16, name: &[u8]) -> usize {
    let mut at = 0usize;
    push(out, &mut at, &MAGIC);
    push(out, &mut at, &version.to_be_bytes());
    push(out, &mut at, &0x2050u16.to_be_bytes());
    push(out, &mut at, &version.to_be_bytes());
    push(out, &mut at, &[1]);
    if version >= 0x0940 {
        push(out, &mut at, &[1]);
    }
    push(out, &mut at, &0u32.to_be_bytes());
    push(out, &mut at, &0u32.to_be_bytes());
    push(out, &mut at, &0u32.to_be_bytes());
    if version >= 0x0940 {
        push(out, &mut at, &0u32.to_be_bytes());
    }
    push(out, &mut at, &[name.len() as u8]);
    push(out, &mut at, name);
    push(out, &mut at, &0u32.to_be_bytes());
    at
}

fn stored_stream(version: u16) -> ([u8; 160], usize) {
    let mut out = [0u8; 160];
    let mut at = header(&mut out, version, b"hi.lzo");
    push(&mut out, &mut at, &(PLAIN.len() as u32).to_be_bytes());
    push(&mut out, &mut at, &(PLAIN.len() as u32).to_be_bytes());
    push(&mut out, &mut at, &0u32.to_be_bytes());
    push(&mut out, &mut at, PLAIN);
    push(&mut out, &mut at, &0u32.to_be_bytes());
    (out, at)
}

fn compressed_stream() -> ([u8; 256], usize) {
    let plain = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut packed = [0u8; 128];
    let (code, packed_len) = lzo1x_1_compress(plain, &mut packed);
    assert_eq!(code, LZO_E_OK);
    assert!(packed_len < plain.len());
    let mut out = [0u8; 256];
    let mut at = header(&mut out, 0x0940, b"");
    push(&mut out, &mut at, &(plain.len() as u32).to_be_bytes());
    push(&mut out, &mut at, &(packed_len as u32).to_be_bytes());
    push(&mut out, &mut at, &0u32.to_be_bytes());
    push(&mut out, &mut at, &packed[..packed_len]);
    push(&mut out, &mut at, &0u32.to_be_bytes());
    (out, at)
}

fn decode(input: &[u8]) {
    let mut out = [0u8; 128];
    let n = match unlzo(input, &mut out) {
        Ok(len) => len,
        Err(code) => {
            assert_eq!(code, 0);
            0
        }
    };
    assert_eq!(&out[..n], PLAIN);
}

#[test]
fn unlzo_decodes_stored_and_compressed_lzop_blocks() {
    let (old, old_len) = stored_stream(0x0900);
    decode(&old[..old_len]);
    let (new, new_len) = stored_stream(0x0940);
    decode(&new[..new_len]);
    let (packed, packed_len) = compressed_stream();
    let mut out = [0u8; 128];
    let n = match unlzo(&packed[..packed_len], &mut out) {
        Ok(len) => len,
        Err(code) => {
            assert_eq!(code, 0);
            0
        }
    };
    assert_eq!(
        &out[..n],
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
}

#[test]
fn unlzo_rejects_bad_magic_and_short_output() {
    let (stream, len) = stored_stream(0x0940);
    let mut out = [0u8; 128];
    let mut bad = [0u8; 160];
    bad[..len].copy_from_slice(&stream[..len]);
    bad[0] = 0;
    assert_eq!(unlzo(&bad[..len], &mut out), Err(-1));
    let mut tiny = [0u8; 4];
    assert_eq!(unlzo(&stream[..len], &mut tiny), Err(-1));
    assert_eq!(unlzo(b"\x89\x4c", &mut out), Err(-1));
}
