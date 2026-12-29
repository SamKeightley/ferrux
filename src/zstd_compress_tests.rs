use super::*;
use crate::zstd::{
    zstd_decompress, zstd_decompress_using_dict, zstd_get_error_code, zstd_is_error,
};
use crate::zstd_cstream::{
    zstd_compress_stream, zstd_end_stream, zstd_flush_stream, zstd_init_cstream,
};
use crate::zstd_stream::{ZstdInBuffer, ZstdOutBuffer};

const PLAIN1: &[u8] = b"The algorithm is zstd. The algorithm is zstd. The algorithm is zstd.";
const PLAIN2: &[u8] = b"zstd, short for Zstandard, is a fast lossless compression algorithm, targeting real-time compression scenarios at zlib-level and better compression ratios. The zstd compression library provides in-memory compression and decompression functions.";

fn workspace() -> [u8; 64 * 1024] {
    [0u8; 64 * 1024]
}

fn roundtrip(plain: &[u8]) -> usize {
    let mut ws = workspace();
    let mut compressed = [0u8; 1024];
    let n = zstd_compress(&mut compressed, plain, &mut ws);
    assert!(
        !zstd_is_error(n),
        "compress error {}",
        zstd_get_error_code(n)
    );
    let mut out = [0u8; 512];
    let m = zstd_decompress(&mut out, &compressed[..n]);
    assert!(
        !zstd_is_error(m),
        "decompress error {}",
        zstd_get_error_code(m)
    );
    assert_eq!(&out[..m], plain);
    n
}

#[test]
fn zstd_compress_roundtrips_linux_testmgr_inputs() {
    assert_eq!(PLAIN1.len(), 68);
    assert_eq!(PLAIN2.len(), 244);
    let n1 = roundtrip(PLAIN1);
    let n2 = roundtrip(PLAIN2);
    assert!(n1 < PLAIN1.len(), "plain1 compressed to {n1}");
    assert!(n2 < PLAIN2.len(), "plain2 compressed to {n2}");
}

#[test]
fn zstd_compress_roundtrips_empty_rle_and_raw_blocks() {
    roundtrip(b"");
    roundtrip(b"aaaaaaaaaaaaaaaa");
    roundtrip(b"no-repeat-bytes-0123456789");
}

#[test]
fn zstd_compress_short_destination_returns_dst_error() {
    let mut ws = workspace();
    let mut dst = [0u8; 4];
    let n = zstd_compress(&mut dst, PLAIN1, &mut ws);
    assert!(zstd_is_error(n));
    assert_eq!(zstd_get_error_code(n), 70);
}

#[test]
fn zstd_compress_dictionary_roundtrip() {
    let dict = include_bytes!("zstd_dict.bin");
    let plain = b"zstd dictionary sample 201 shared prefix words and payload text";
    let mut ws = workspace();
    let mut compressed = [0u8; 512];
    let n = zstd_compress_using_dict(&mut compressed, plain, dict, &mut ws);
    assert!(
        !zstd_is_error(n),
        "dict compress error {}",
        zstd_get_error_code(n)
    );
    let mut out = [0u8; 128];
    let m = zstd_decompress_using_dict(&mut out, &compressed[..n], dict);
    assert!(
        !zstd_is_error(m),
        "dict decompress error {}",
        zstd_get_error_code(m)
    );
    assert_eq!(&out[..m], plain);

    let raw = b"shared prefix words and more dictionary content!!!!";
    let raw_plain = b"shared prefix words and more payload";
    let n = zstd_compress_using_dict(&mut compressed, raw_plain, raw, &mut ws);
    assert!(
        !zstd_is_error(n),
        "raw dict compress {}",
        zstd_get_error_code(n)
    );
    let m = zstd_decompress_using_dict(&mut out, &compressed[..n], raw);
    assert!(
        !zstd_is_error(m),
        "raw dict decompress {}",
        zstd_get_error_code(m)
    );
    assert_eq!(&out[..m], raw_plain);
}

#[test]
fn zstd_compress_stream_roundtrips_chunked_buffers() {
    let mut workspace = [0u8; 8192];
    let started = zstd_init_cstream(&mut workspace, &[]);
    assert!(started.is_some());
    let mut stream = match started {
        Some(stream) => stream,
        None => return,
    };
    let mut offset = 0usize;
    while offset < PLAIN2.len() {
        let end = (offset + 5).min(PLAIN2.len());
        let mut input = ZstdInBuffer {
            src: &PLAIN2[offset..end],
            pos: 0,
        };
        let mut sink = [0u8; 8];
        let mut output = ZstdOutBuffer {
            dst: &mut sink,
            pos: 0,
        };
        let rc = zstd_compress_stream(&mut stream, &mut output, &mut input);
        assert!(
            !zstd_is_error(rc),
            "stream error {}",
            zstd_get_error_code(rc)
        );
        assert_eq!(input.pos, end - offset);
        offset = end;
    }
    let mut compressed = [0u8; 1024];
    let mut written = 0usize;
    loop {
        let room = (written + 7).min(compressed.len());
        let mut output = ZstdOutBuffer {
            dst: &mut compressed[..room],
            pos: written,
        };
        let left = zstd_end_stream(&mut stream, &mut output);
        assert!(
            !zstd_is_error(left),
            "end error {}",
            zstd_get_error_code(left)
        );
        written = output.pos;
        if left == 0 {
            break;
        }
    }
    let flushed = {
        let mut output = ZstdOutBuffer {
            dst: &mut compressed,
            pos: written,
        };
        zstd_flush_stream(&mut stream, &mut output)
    };
    assert_eq!(flushed, 0);
    let mut out = [0u8; 256];
    let n = zstd_decompress(&mut out, &compressed[..written]);
    assert!(
        !zstd_is_error(n),
        "stream decompress {}",
        zstd_get_error_code(n)
    );
    assert_eq!(&out[..n], PLAIN2);
}

#[test]
fn zstd_compress_bound_covers_testmgr_inputs() {
    assert!(zstd_compress_bound(PLAIN1.len()) > PLAIN1.len());
    assert!(zstd_compress_bound(PLAIN2.len()) > PLAIN2.len());
}
