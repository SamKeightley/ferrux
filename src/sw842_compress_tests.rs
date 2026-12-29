use super::*;
use crate::sw842::sw842_decompress;

const REPEAT_EXACT_HISTORY: [u8; 7] = [0xe6, 0xc0, 0xf0, 0x00, 0x00, 0x00, 0x00];
const SHORT_DATA_EXACT_FIT: [u8; 12] = [
    0xe7, 0x68, 0x08, 0x10, 0x18, 0x20, 0x2f, 0xa9, 0x67, 0xfc, 0x07, 0xc0,
];

fn compressed_len(result: Result<usize, Errno>) -> usize {
    match result {
        Ok(n) => n,
        Err(err) => {
            assert_eq!(err, Errno::Nospc);
            0
        }
    }
}

fn roundtrip(plain: &[u8]) {
    let mut compressed = [0u8; 512];
    let n = compressed_len(sw842_compress(plain, &mut compressed));
    assert!(n > 0);
    assert_eq!(n % 8, 0);
    let mut out = [0u8; 256];
    let m = match sw842_decompress(&compressed[..n], &mut out) {
        Ok(len) => len,
        Err(err) => {
            assert_eq!(err, Errno::Inval);
            0
        }
    };
    assert_eq!(&out[..m], plain);
}

#[test]
fn sw842_compress_matches_linux_zero_repeat_stream() {
    let plain = [0u8; 16];
    let mut compressed = [0u8; 32];
    let n = compressed_len(sw842_compress(&plain, &mut compressed));
    assert_eq!(n, 8);
    assert_eq!(
        &compressed[..REPEAT_EXACT_HISTORY.len()],
        &REPEAT_EXACT_HISTORY
    );
    assert_eq!(compressed[7], 0);
}

#[test]
fn sw842_compress_matches_linux_short_data_stream() {
    let plain = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
    ];
    let mut compressed = [0u8; 32];
    let n = compressed_len(sw842_compress(&plain, &mut compressed));
    assert_eq!(n, 16);
    assert_eq!(
        &compressed[..SHORT_DATA_EXACT_FIT.len()],
        &SHORT_DATA_EXACT_FIT
    );
    assert_eq!(&compressed[12..16], &[0, 0, 0, 0]);
}

#[test]
fn sw842_compress_roundtrips_varied_inputs() {
    roundtrip(b"");
    roundtrip(b"short");
    roundtrip(b"0123456789abcdef");
    roundtrip(b"0123456789abcdef0123456789abcdef");
    let mut patterned = [0u8; 64];
    let mut i = 0usize;
    while i < patterned.len() {
        patterned[i] = (i as u8).wrapping_mul(3);
        i += 1;
    }
    roundtrip(&patterned);
}

#[test]
fn sw842_compress_short_destination_is_nospc() {
    let mut dst = [0u8; 2];
    assert_eq!(sw842_compress(&[0u8; 16], &mut dst), Err(Errno::Nospc));
}
