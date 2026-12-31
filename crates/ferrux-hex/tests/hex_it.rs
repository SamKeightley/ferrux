use ferrux_hex::{decode, decode_const, encode_lower, encode_upper, hash_state};
use ferrux_types::Errno;

#[test]
fn rfc4648_base16_vectors() {
    let vectors: &[(&[u8], &[u8], &[u8])] = &[
        (b"", b"", b""),
        (b"f", b"66", b"66"),
        (b"fo", b"666F", b"666f"),
        (b"foo", b"666F6F", b"666f6f"),
        (b"foob", b"666F6F62", b"666f6f62"),
        (b"fooba", b"666F6F6261", b"666f6f6261"),
        (b"foobar", b"666F6F626172", b"666f6f626172"),
    ];

    let mut enc = [0u8; 32];
    let mut dec = [0u8; 16];

    for &(raw, upper, lower) in vectors {
        let n_up = encode_upper(raw, &mut enc);
        assert_eq!(n_up, Ok(upper.len()));
        assert_eq!(enc.get(..upper.len()), Some(upper));

        let n_lo = encode_lower(raw, &mut enc);
        assert_eq!(n_lo, Ok(lower.len()));
        assert_eq!(enc.get(..lower.len()), Some(lower));

        let n_dec_up = decode(upper, &mut dec);
        assert_eq!(n_dec_up, Ok(raw.len()));
        assert_eq!(dec.get(..raw.len()), Some(raw));

        let n_dec_lo = decode(lower, &mut dec);
        assert_eq!(n_dec_lo, Ok(raw.len()));
        assert_eq!(dec.get(..raw.len()), Some(raw));
    }
}

#[test]
fn mixed_case_decode_and_roundtrip() {
    let mut dec = [0u8; 8];
    let n = decode(b"DeAdBeEf0123aBcD", &mut dec);
    assert_eq!(n, Ok(8));
    assert_eq!(dec, [0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0xab, 0xcd]);

    let mut enc_lo = [0u8; 16];
    let mut enc_up = [0u8; 16];
    assert_eq!(encode_lower(&dec, &mut enc_lo), Ok(16));
    assert_eq!(&enc_lo, b"deadbeef0123abcd");
    assert_eq!(encode_upper(&dec, &mut enc_up), Ok(16));
    assert_eq!(&enc_up, b"DEADBEEF0123ABCD");
}

#[test]
fn rejects_odd_length_invalid_bytes_and_short_buffers() {
    let mut out = [0u8; 4];

    assert_eq!(decode(b"a", &mut out), Err(Errno::Einval));
    assert_eq!(decode(b"abc", &mut out), Err(Errno::Einval));
    assert_eq!(decode(b"zz", &mut out), Err(Errno::Einval));
    assert_eq!(decode(b"0g", &mut out), Err(Errno::Einval));
    assert_eq!(decode(b"0G", &mut out), Err(Errno::Einval));
    assert_eq!(decode(b"0 ", &mut out), Err(Errno::Einval));

    let mut short = [0u8; 1];
    assert_eq!(decode(b"abcd", &mut short), Err(Errno::Eoverflow));
    assert_eq!(encode_lower(b"ab", &mut short), Err(Errno::Eoverflow));
    assert_eq!(encode_upper(b"ab", &mut short), Err(Errno::Eoverflow));
}

#[test]
fn decode_const_and_hash_state() {
    let parsed: Result<[u8; 4], Errno> = decode_const(b"CaFeBaBe");
    assert_eq!(parsed, Ok([0xca, 0xfe, 0xba, 0xbe]));

    assert_eq!(decode_const::<4>(b"cafe"), Err(Errno::Einval));
    assert_eq!(decode_const::<2>(b"cafebabe"), Err(Errno::Einval));
    assert_eq!(decode_const::<2>(b"zz00"), Err(Errno::Einval));
    assert_eq!(decode_const::<0>(b""), Ok([]));

    let h1 = hash_state(b"cafebabe");
    let h2 = hash_state(b"cafebabe");
    let h3 = hash_state(b"CAFEBABE");
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
}
