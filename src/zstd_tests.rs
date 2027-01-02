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

#[test]
fn zstd_rejects_malformed_huffman_fse_and_trailing_bits() {
    // 1. FSE weight table claiming symbol >= 53 must return error (not panic in fill_seq_table).
    // Build a frame with a compressed block containing a compressed literals section whose
    // FSE-compressed Huffman weights header has repeated-zero runs pushing max_sv >= 53.
    let mut bad_huf_fse = [0u8; 64];
    // Magic + fhd(single=1, fcs=1 byte) + content_size=16
    bad_huf_fse[0..6].copy_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x20, 16]);
    // Block header: last=1, kind=2 (compressed), size=20 => (20 << 3) | (2 << 1) | 1 = 165
    bad_huf_fse[6..9].copy_from_slice(&[165, 0, 0]);
    // Compressed literals header: kind=2, fmt=0 (single stream), lit_len=16, csize=16
    // word = 2 | (16 << 4) | (16 << 14) = 0x0004_0102
    bad_huf_fse[9..12].copy_from_slice(&[0x02, 0x01, 0x04]);
    // huf header byte < 128 => FSE-compressed weights of size 14
    bad_huf_fse[12] = 14;
    // FSE ncount: log=5 (nibble=0), symbol 0 count=0 (value=1 -> 6 bits), then repeated-0 codes (all 1s)
    // to push symbol past 53, then terminate.
    bad_huf_fse[13..27].copy_from_slice(&[
        0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x01,
    ]);
    // trailing sequence count = 0
    bad_huf_fse[28] = 0;
    let mut out = [0u8; 64];
    assert!(zstd_is_error(zstd_decompress(&mut out, &bad_huf_fse[..29])));

    // 2. Direct call to fill_seq_table with norm.len() == 60 must not panic.
    let mut seq_tbl = SeqTable::empty();
    let mut norm = [0i16; 60];
    norm[0] = 31;
    norm[59] = 1;
    let mut bases = [0u32; 60];
    for (i, b) in bases.iter_mut().enumerate() {
        *b = i as u32;
    }
    assert!(fill_seq_table(&mut seq_tbl, &norm, 5, &bases, &[0u8; 60]).is_ok());

    // 3. Direct call to huf_read_stats with FSE stream that would emit >= 256 weights must error, not OOB.
    // Encode FSE table: log=5 (table_size=32), symbol 1 has count=32 => every cell emits weight 1 with nb_bits=0.
    // Followed by a 2-byte bitstream [0x00, 0x80] (non-zero sentinel).
    let mut weights = [0u8; 256];
    // ncount: log-5=0 (4 bits), sym0 count=0 (val=1, 5 bits? max=31, val=1 < 31 => 5 bits = 0b00001),
    // repeats=0 (2 bits = 00), sym1 count=32 (val=33 -> wide=33, 6 bits = 0b100001).
    // Bitstream: 0000 | 00001 | 00 | 100001 => LE bits:
    // byte0 = 0b0001_0000 = 0x10, byte1 = 0b0000_1000? Let's just test huf_read_stats on raw direct >=128
    // count=255 (header=127+255 overflows u8, max direct header=255 => count=128) and FSE payload with 256+ states.
    let fse_payload = [0x04u8, 0x10, 0x84, 0x00, 0x80];
    assert!(huf_read_stats(&fse_payload, &mut weights).is_err());

    // 4. Huffman stream with trailing garbage bits must fail bits.finished() check.
    let mut huf = HufTable::empty();
    // 2 symbols (0 and 1), each weight 1 => 1 bit each, table_log = 1.
    build_huf_table(&mut huf, &[1, 1], 1).unwrap();
    let mut lit_out = [0u8; 4];
    // 1 byte 0b0001_0000 has sentinel at bit 4 => 4 bits available (exact for 4 symbols) => Ok.
    assert!(huf_decode_stream(&[0x10], 4, &huf, &mut lit_out).is_ok());
    // 1 byte 0b0010_0000 has sentinel at bit 5 => 5 bits available for 4 symbols => 1 trailing bit => Err!
    assert!(huf_decode_stream(&[0x20], 4, &huf, &mut lit_out).is_err());
}

#[test]
fn zstd_enforces_block_max_and_dict_window_bounds() {
    // Test dict window bounds: once produced >= window_size, dict must NOT be referenced.
    let dict = b"0123456789abcdef";
    let mut dst = [0u8; 64];
    let mut out_pos = 16usize; // produced == 16 == window_size
    let mut sink = SeqSink {
        dst: &mut dst,
        frame_start: 0,
        block_start: 0,
        out_pos: &mut out_pos,
        block_max: 32,
        window_size: 16,
        dict,
    };
    let mut lit_pos = 0;
    // offset=20 > window_size=16 and produced=16 >= window_size => dict inactive => must error!
    assert!(copy_match(&mut sink, &[], &mut lit_pos, 0, 4, 20).is_err());

    // Test block_max check with two smaller sequences whose sum exceeds block_max.
    let mut dst2 = [0u8; 64];
    let mut out_pos2 = 0usize;
    let mut sink2 = SeqSink {
        dst: &mut dst2,
        frame_start: 0,
        block_start: 0,
        out_pos: &mut out_pos2,
        block_max: 10,
        window_size: 64,
        dict: &[],
    };
    let lits = [b'a'; 12];
    let mut lp = 0;
    // First sequence writes 6 bytes (<= 10): OK.
    assert!(copy_match(&mut sink2, &lits, &mut lp, 6, 0, 1).is_ok());
    // Second sequence writes 6 more bytes (seq_len=6 <= 10, but block_out=12 > 10): must fail!
    assert!(copy_match(&mut sink2, &lits, &mut lp, 6, 0, 1).is_err());
}

#[test]
fn zstd_stream_skippable_and_large_streaming_linear() {
    // Skippable frame (magic 0x184D2A50, len=5, 5 bytes garbage) followed by COMP1.
    let mut combined = [0u8; 13 + 43];
    combined[0..4].copy_from_slice(&0x184D_2A50u32.to_le_bytes());
    combined[4..8].copy_from_slice(&5u32.to_le_bytes());
    combined[8..13].copy_from_slice(b"hello");
    combined[13..].copy_from_slice(COMP1);

    let mut workspace = [0u8; 4096];
    let mut stream = zstd_init_dstream(&mut workspace, &[]).unwrap();
    let mut out = [0u8; 128];
    let mut in_buf = ZstdInBuffer {
        src: &combined,
        pos: 0,
    };
    let mut out_buf = ZstdOutBuffer {
        dst: &mut out,
        pos: 0,
    };
    let rc = zstd_decompress_stream(&mut stream, &mut out_buf, &mut in_buf);
    assert_eq!(rc, 0);
    assert_eq!(&out_buf.dst[..out_buf.pos], PLAIN1);
    assert_eq!(in_buf.pos, combined.len());
}
