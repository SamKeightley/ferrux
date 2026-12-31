use ferrux_base32::{Alphabet, decode, encode, encoded_len, hash_state, max_decoded_len};
use ferrux_types::Errno;

#[test]
fn rfc4648_standard_and_hex_vectors() {
    let std_vectors: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"f", b"MY======"),
        (b"fo", b"MZXQ===="),
        (b"foo", b"MZXW6==="),
        (b"foob", b"MZXW6YQ="),
        (b"fooba", b"MZXW6YTB"),
        (b"foobar", b"MZXW6YTBOI======"),
    ];
    let hex_vectors: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"f", b"CO======"),
        (b"fo", b"CPNG===="),
        (b"foo", b"CPNMU==="),
        (b"foob", b"CPNMUOG="),
        (b"fooba", b"CPNMUOJ1"),
        (b"foobar", b"CPNMUOJ1E8======"),
    ];

    for (alphabet, vectors) in [
        (Alphabet::Standard, std_vectors),
        (Alphabet::Base32Hex, hex_vectors),
    ] {
        for &(raw, expected_enc) in vectors {
            let mut enc_buf = [0u8; 32];
            let elen = encode(alphabet, true, raw, &mut enc_buf);
            assert_eq!(elen, Ok(expected_enc.len()));
            assert_eq!(encoded_len(raw.len(), true), Ok(expected_enc.len()));
            assert_eq!(enc_buf.get(..expected_enc.len()), Some(expected_enc));

            let mut dec_buf = [0u8; 32];
            let dlen = decode(alphabet, true, expected_enc, &mut dec_buf);
            assert_eq!(dlen, Ok(raw.len()));
            assert!(max_decoded_len(expected_enc.len()).unwrap_or(0) >= raw.len());
            assert_eq!(dec_buf.get(..raw.len()), Some(raw));
        }
    }
}

#[test]
fn unpadded_roundtrips() {
    let inputs: &[&[u8]] = &[b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"];
    for alphabet in [Alphabet::Standard, Alphabet::Base32Hex] {
        for &raw in inputs {
            let mut enc_buf = [0u8; 32];
            let elen = encode(alphabet, false, raw, &mut enc_buf);
            assert_eq!(elen, encoded_len(raw.len(), false));
            if let Ok(n) = elen
                && let Some(encoded) = enc_buf.get(..n)
            {
                assert!(!encoded.contains(&b'='));
                let mut dec_buf = [0u8; 32];
                let dlen = decode(alphabet, false, encoded, &mut dec_buf);
                assert_eq!(dlen, Ok(raw.len()));
                assert_eq!(dec_buf.get(..raw.len()), Some(raw));
            }
        }
    }
}

#[test]
fn rejects_invalid_chars_padding_and_non_canonical_bits() {
    let mut out = [0u8; 32];
    // Invalid alphabet character ('1' is not in Standard Base32).
    assert_eq!(
        decode(Alphabet::Standard, true, b"M1======", &mut out),
        Err(Errno::Einval)
    );
    // Padding not allowed when padded == false.
    assert_eq!(
        decode(Alphabet::Standard, false, b"MY======", &mut out),
        Err(Errno::Einval)
    );
    // Wrong padded length.
    assert_eq!(
        decode(Alphabet::Standard, true, b"MY", &mut out),
        Err(Errno::Einval)
    );
    // Invalid unpadded length (remainder 1, 3, 6).
    assert_eq!(
        decode(Alphabet::Standard, false, b"M", &mut out),
        Err(Errno::Einval)
    );
    // Non-zero trailing bit in 2-char block ('Z' = 25, bottom 2 bits = 01).
    assert_eq!(
        decode(Alphabet::Standard, true, b"MZ======", &mut out),
        Err(Errno::Einval)
    );
    // Short output buffer.
    let mut tiny = [0u8; 1];
    assert_eq!(
        encode(Alphabet::Standard, true, b"f", &mut tiny),
        Err(Errno::Einval)
    );
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let h1 = hash_state(Alphabet::Standard, true, b"foobar");
    let h2 = hash_state(Alphabet::Standard, true, b"foobar");
    let h3 = hash_state(Alphabet::Base32Hex, true, b"foobar");
    let h4 = hash_state(Alphabet::Standard, false, b"foobar");
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    assert_ne!(h1, h3);
    assert_ne!(h1, h4);
}