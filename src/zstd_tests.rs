use super::*;
use crate::zstd_stream::{ZstdInBuffer, ZstdOutBuffer, zstd_decompress_stream, zstd_init_dstream};

const PLAIN1: &[u8] = b"The algorithm is zstd. The algorithm is zstd. The algorithm is zstd.";
const COMP1: &[u8] = b"\x28\xb5\x2f\xfd\x04\x50\xf5\x00\x00\xb8\x54\x68\x65\x20\x61\x6c\x67\x6f\x72\x69\x74\x68\x6d\x20\x69\x73\x20\x7a\x73\x74\x64\x2e\x20\x01\x00\x55\x73\x36\x01\x6b\xf4\x13\x35";
const PLAIN2: &[u8] = b"zstd, short for Zstandard, is a fast lossless compression algorithm, targeting real-time compression scenarios at zlib-level and better compression ratios. The zstd compression library provides in-memory compression and decompression functions.";
const COMP2: &[u8] = b"\x28\xb5\x2f\xfd\x04\x50\x75\x04\x00\x42\x4b\x1e\x17\x90\x81\x31\x00\xf2\x2f\xe4\x36\xc9\xef\x92\x88\x32\xc9\xf2\x24\x94\xd8\x68\x9a\x0f\x00\x0c\xc4\x31\x6f\x0d\x0c\x38\xac\x5c\x48\x03\xcd\x63\x67\xc0\xf3\xad\x4e\x90\xaa\x78\xa0\xa4\xc5\x99\xda\x2f\xb6\x24\x60\xe2\x79\x4b\xaa\xb6\x6b\x85\x0b\xc9\xc6\x04\x66\x86\xe2\xcc\xe2\x25\x3f\x4f\x09\xcd\xb8\x9d\xdb\xc1\x90\xa9\x11\xbc\x35\x44\x69\x2d\x9c\x64\x4f\x13\x31\x64\xcc\xfb\x4d\x95\x93\x86\x7f\x33\x7f\x1a\xef\xe9\x30\xf9\x67\xa1\x94\x0a\x69\x0f\x60\xcd\xc3\xab\x99\xdc\x42\xed\x97\x05\x00\x33\xc3\x15\x95\x3a\x06\xa0\x0e\x20\xa9\x0e\x82\xb9\x43\x45\x01\xaa\x6d\xda\x0d";
const FOUR: &[u8] = include_bytes!("zstd_four_stream.bin");

#[test]
fn zstd_decompress_matches_linux_testmgr_vectors() {
    assert_eq!(PLAIN1.len(), 68);
    assert_eq!(COMP1.len(), 43);
    assert_eq!(PLAIN2.len(), 244);
    assert_eq!(COMP2.len(), 155);
    let mut out = [0u8; 256];
    let n = zstd_decompress(&mut out, COMP1);
    assert!(!zstd_is_error(n), "comp1 error {}", zstd_get_error_code(n));
    assert_eq!(&out[..n], PLAIN1);
    let n = zstd_decompress(&mut out, COMP2);
    assert!(!zstd_is_error(n), "comp2 error {}", zstd_get_error_code(n));
    assert_eq!(&out[..n], PLAIN2);
}

#[test]
fn zstd_decompress_four_stream_huffman_frame() {
    let alphabet = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 32, 65, 66, 67, 90];
    let mut state = 1u32;
    let mut plain = [0u8; 8000];
    for slot in &mut plain {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        *slot = alphabet[((state >> 16) as usize) % alphabet.len()];
    }
    let mut out = [0u8; 8000];
    let n = zstd_decompress(&mut out, FOUR);
    assert!(!zstd_is_error(n), "four error {}", zstd_get_error_code(n));
    assert_eq!(&out[..n], &plain);
}

#[test]
fn zstd_decompress_raw_rle_and_rejects_bad_input() {
    let raw = b"\x28\xb5\x2f\xfd\x20\x04\x21\x00\x00zstd";
    let mut out = [0u8; 16];
    let n = zstd_decompress(&mut out, raw);
    assert!(!zstd_is_error(n), "raw error {}", zstd_get_error_code(n));
    assert_eq!(&out[..n], b"zstd");

    let rle = b"\x28\xb5\x2f\xfd\x20\x03\x1b\x00\x00\x61";
    let n = zstd_decompress(&mut out, rle);
    assert!(!zstd_is_error(n), "rle error {}", zstd_get_error_code(n));
    assert_eq!(&out[..n], b"aaa");

    let bad = zstd_decompress(&mut out, b"not zstd");
    assert!(zstd_is_error(bad));
    assert_eq!(zstd_get_error_code(bad), 10);

    let mut short = [0u8; 2];
    let n = zstd_decompress(&mut short, COMP1);
    assert!(zstd_is_error(n));
    assert_eq!(zstd_get_error_code(n), 70);

    let mut bad_sum = [0u8; 43];
    bad_sum.copy_from_slice(COMP1);
    bad_sum[42] ^= 0xff;
    let mut wide = [0u8; 68];
    let n = zstd_decompress(&mut wide, &bad_sum);
    assert!(zstd_is_error(n));
    assert_eq!(zstd_get_error_code(n), 22);
}

#[test]
fn zstd_decompress_dictionary_frames() {
    let dict = include_bytes!("zstd_dict.bin");
    let frame = include_bytes!("zstd_dict_frame.bin");
    let plain = b"zstd dictionary sample 201 shared prefix words and payload text";
    let mut out = [0u8; 128];
    let missing = zstd_decompress(&mut out, frame);
    assert!(zstd_is_error(missing));
    assert_eq!(zstd_get_error_code(missing), 32);
    let n = zstd_decompress_using_dict(&mut out, frame, dict);
    assert!(!zstd_is_error(n), "dict error {}", zstd_get_error_code(n));
    assert_eq!(&out[..n], plain);

    let raw_dict = b"shared prefix words and more dictionary content!!!!";
    let raw_frame =
        b"\x28\xb5\x2f\xfd\x20\x24\x6d\x00\x00\x38\x70\x61\x79\x6c\x6f\x61\x64\x01\x00\xf6\x56\x40";
    let n = zstd_decompress_using_dict(&mut out, raw_frame, raw_dict);
    assert!(
        !zstd_is_error(n),
        "raw dict error {}",
        zstd_get_error_code(n)
    );
    assert_eq!(&out[..n], b"shared prefix words and more payload");
}

#[test]
fn zstd_decompress_stream_handles_chunked_input_and_output() {
    let mut workspace = [0u8; 4096];
    let mut stream = zstd_init_dstream(&mut workspace, &[]).expect("stream");
    let mut out = [0u8; 256];
    let mut written = 0usize;
    let mut offset = 0usize;
    let mut finished = false;
    while offset < COMP2.len() || !finished {
        let end = (offset + 3).min(COMP2.len());
        let mut input = ZstdInBuffer {
            src: &COMP2[offset..end],
            pos: 0,
        };
        let room = (written + 7).min(out.len());
        let mut output = ZstdOutBuffer {
            dst: &mut out[..room],
            pos: written,
        };
        if written > room {
            break;
        }
        let rc = zstd_decompress_stream(&mut stream, &mut output, &mut input);
        assert!(
            !zstd_is_error(rc),
            "stream error {}",
            zstd_get_error_code(rc)
        );
        offset += input.pos;
        written = output.pos;
        if rc == 0 && offset == COMP2.len() {
            finished = true;
        }
        if offset == COMP2.len() && input.pos == 0 && rc != 0 && written == out.len() {
            break;
        }
    }
    assert_eq!(&out[..written], PLAIN2);

    let dict = include_bytes!("zstd_dict.bin");
    let frame = include_bytes!("zstd_dict_frame.bin");
    let plain = b"zstd dictionary sample 201 shared prefix words and payload text";
    let mut workspace = [0u8; 8192];
    let mut stream = zstd_init_dstream(&mut workspace, dict).expect("dict stream");
    let mut out = [0u8; 128];
    let mut written = 0usize;
    let mut offset = 0usize;
    while offset < frame.len() || written < plain.len() {
        let end = (offset + 2).min(frame.len());
        let mut input = ZstdInBuffer {
            src: &frame[offset..end],
            pos: 0,
        };
        let room = (written + 5).min(out.len());
        let mut output = ZstdOutBuffer {
            dst: &mut out[..room],
            pos: written,
        };
        let rc = zstd_decompress_stream(&mut stream, &mut output, &mut input);
        assert!(
            !zstd_is_error(rc),
            "dict stream error {}",
            zstd_get_error_code(rc)
        );
        offset += input.pos;
        written = output.pos;
        if rc == 0 && written == plain.len() {
            break;
        }
    }
    assert_eq!(&out[..written], plain);
}
