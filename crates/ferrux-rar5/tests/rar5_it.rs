use ferrux_rar5::{
    RAR5_SIGNATURE, RAR5_VINT_MAX_LEN, Rar5HeaderPrefix, Rar5HeaderType, check_signature,
    decode_vint, encode_vint,
};
use ferrux_types::Errno;

#[test]
fn signature_check_valid_and_invalid() {
    assert!(check_signature(&RAR5_SIGNATURE));
    let mut with_tail = [0u8; 12];
    if let Some(dst) = with_tail.get_mut(..8) {
        dst.copy_from_slice(&RAR5_SIGNATURE);
    }
    assert!(check_signature(&with_tail));
    assert!(!check_signature(&[0x52, 0x61, 0x72, 0x21]));
    let mut wrong = RAR5_SIGNATURE;
    if let Some(b) = wrong.get_mut(7) {
        *b = 0x01;
    }
    assert!(!check_signature(&wrong));
}

#[test]
fn vint_roundtrips_and_overflow_rejection() {
    let cases = [0u64, 1, 127, 128, 300, 16_384, 0xFFFF_FFFF, u64::MAX];
    let mut buf = [0u8; RAR5_VINT_MAX_LEN];
    for &val in &cases {
        let written = encode_vint(val, &mut buf);
        assert!(written.is_ok());
        if let Ok(len) = written {
            assert_eq!(decode_vint(buf.get(..len).unwrap_or(&[])), Ok((val, len)));
        }
    }

    // Truncated continuation byte
    assert_eq!(decode_vint(&[0x80]), Err(Errno::Einval));
    // 10th byte overflowing u64 (bit 1 set => 2 << 63)
    let mut overflow = [0x80u8; RAR5_VINT_MAX_LEN];
    if let Some(last) = overflow.get_mut(9) {
        *last = 0x02;
    }
    assert_eq!(decode_vint(&overflow), Err(Errno::Einval));
    // 10th byte still having continuation bit set
    let all_cont = [0x80u8; RAR5_VINT_MAX_LEN];
    assert_eq!(decode_vint(&all_cont), Err(Errno::Einval));
}

#[test]
fn header_prefix_roundtrip_and_invalid_type() {
    let prefix = Rar5HeaderPrefix {
        crc32: 0x1234_5678,
        header_size: 256,
        header_type: Rar5HeaderType::File,
        header_flags: 0x03,
    };
    let mut buf = [0u8; 32];
    let encoded = prefix.encode(&mut buf);
    assert!(encoded.is_ok());
    if let Ok(n) = encoded {
        let decoded = Rar5HeaderPrefix::decode(buf.get(..n).unwrap_or(&[]));
        assert_eq!(decoded, Ok((prefix, n)));
    }

    // Invalid header type (0 and 6)
    let bad_type = [0, 0, 0, 0, 10, 6, 0];
    assert_eq!(Rar5HeaderPrefix::decode(&bad_type), Err(Errno::Einval));
    assert_eq!(Rar5HeaderType::from_u64(0), Err(Errno::Einval));
    assert_eq!(Rar5HeaderType::from_u64(5), Ok(Rar5HeaderType::EndArchive));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let p1 = Rar5HeaderPrefix {
        crc32: 0xAABB_CCDD,
        header_size: 32,
        header_type: Rar5HeaderType::Main,
        header_flags: 1,
    };
    let h1 = p1.hash_state();
    assert_eq!(h1, p1.hash_state());
    assert_ne!(h1, 0);

    let mut p2 = p1;
    p2.header_type = Rar5HeaderType::Crypt;
    assert_ne!(h1, p2.hash_state());
}
