use ferrux_msgpack::{
    MsgPackMarker, decode_array_len, decode_bin_len, decode_i64, decode_map_len, decode_str_len,
    decode_u64, encode_array_len, encode_bin_len, encode_i64, encode_map_len, encode_str_len,
    encode_u64,
};
use ferrux_types::Errno;

#[test]
fn marker_classification_and_never_used_rejection() {
    assert_eq!(MsgPackMarker::classify(0xC1), MsgPackMarker::NeverUsed);
    assert_eq!(MsgPackMarker::from_byte(0xC1), Err(Errno::Einval));

    for b in 0x00u8..=0xFF {
        let m = MsgPackMarker::classify(b);
        assert_eq!(m.to_byte(), b);
        if b != 0xC1 {
            assert_eq!(MsgPackMarker::from_byte(b), Ok(m));
        }
    }
}

#[test]
fn integer_and_header_roundtrips() {
    let mut buf = [0u8; 16];

    for (val, expected_len) in [
        (0u64, 1),
        (127, 1),
        (128, 2),
        (256, 3),
        (70_000, 5),
        (u64::MAX, 9),
    ] {
        let written = encode_u64(val, &mut buf);
        assert_eq!(written, Ok(expected_len));
        assert_eq!(decode_u64(&buf), Ok((val, expected_len)));
    }

    for (val, expected_len) in [
        (-1i64, 1),
        (-32, 1),
        (-33, 2),
        (-1000, 3),
        (-100_000, 5),
        (i64::MIN, 9),
    ] {
        let written = encode_i64(val, &mut buf);
        assert_eq!(written, Ok(expected_len));
        assert_eq!(decode_i64(&buf), Ok((val, expected_len)));
    }

    for (len, expected_hdr) in [(5u32, 1), (40, 2), (1000, 3), (70_000, 5)] {
        assert_eq!(encode_str_len(len, &mut buf), Ok(expected_hdr));
        assert_eq!(decode_str_len(&buf), Ok((len, expected_hdr)));
    }

    for (len, expected_hdr) in [(5u32, 2), (1000, 3), (70_000, 5)] {
        assert_eq!(encode_bin_len(len, &mut buf), Ok(expected_hdr));
        assert_eq!(decode_bin_len(&buf), Ok((len, expected_hdr)));
    }

    for (len, expected_hdr) in [(3u32, 1), (100, 3), (70_000, 5)] {
        assert_eq!(encode_array_len(len, &mut buf), Ok(expected_hdr));
        assert_eq!(
            decode_array_len(&buf),
            Ok((len, expected_hdr))
        );

        assert_eq!(encode_map_len(len, &mut buf), Ok(expected_hdr));
        assert_eq!(decode_map_len(&buf), Ok((len, expected_hdr)));
    }
}

#[test]
fn rejects_truncation_and_wrong_marker() {
    assert_eq!(decode_u64(&[]), Err(Errno::Einval));
    assert_eq!(decode_u64(&[0xCE, 0x00, 0x01]), Err(Errno::Einval));
    assert_eq!(decode_i64(&[0xD2, 0x00]), Err(Errno::Einval));
    assert_eq!(decode_str_len(&[0xDA, 0x00]), Err(Errno::Einval));
    assert_eq!(decode_bin_len(&[0xC5]), Err(Errno::Einval));
    assert_eq!(decode_array_len(&[0xDC, 0x00]), Err(Errno::Einval));
    assert_eq!(decode_map_len(&[0xDE]), Err(Errno::Einval));
    assert_eq!(decode_u64(&[0xC0]), Err(Errno::Einval));
    assert_eq!(decode_str_len(&[0xC4, 0x01]), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let m1 = MsgPackMarker::Nil;
    let m2 = MsgPackMarker::Bool(true);
    assert_eq!(m1.hash_state(), m1.hash_state());
    assert_ne!(m1.hash_state(), m2.hash_state());
}