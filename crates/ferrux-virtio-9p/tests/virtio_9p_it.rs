use ferrux_types::Errno;
use ferrux_virtio_9p::{
    P9_DEFAULT_MSIZE, P9_HEADER_SIZE, P9_NOTAG, P9Header, P9MsgType, RATTACH, RCLUNK, RLERROR,
    RLOPEN, RREAD, RSTATFS, RVERSION, RWALK, RWRITE, TATTACH, TCLUNK, TLERROR, TLOPEN, TREAD,
    TSTATFS, TVERSION, TWALK, TWRITE, decode_p9_str, encode_p9_str, hash_state,
};

#[test]
fn header_and_frame_roundtrip() {
    let hdr = P9Header {
        size: 13,
        msg_type: TVERSION,
        tag: P9_NOTAG,
    };
    let encoded = hdr.to_le_bytes();
    assert_eq!(encoded.len(), P9_HEADER_SIZE);
    assert_eq!(
        P9Header::from_le_bytes(&encoded, P9_DEFAULT_MSIZE),
        Ok(hdr)
    );

    let mut frame = [0u8; 13];
    if let Some(h) = frame.get_mut(..P9_HEADER_SIZE) {
        h.copy_from_slice(&encoded);
    }
    if let Some(p) = frame.get_mut(P9_HEADER_SIZE..) {
        p.copy_from_slice(&[1, 2, 3, 4, 5, 6]);
    }
    assert_eq!(
        P9Header::decode_frame(&frame, P9_DEFAULT_MSIZE),
        Ok((hdr, [1u8, 2, 3, 4, 5, 6].as_slice()))
    );
}

#[test]
fn string_encode_decode_and_validation() {
    let mut buf = [0u8; 32];
    let written = encode_p9_str("9P2000.L", &mut buf);
    assert_eq!(written, Ok(10));
    let slice = buf.get(..10).unwrap_or(&[]);
    assert_eq!(decode_p9_str(slice), Ok(("9P2000.L", [].as_slice())));

    // Empty string roundtrip.
    assert_eq!(encode_p9_str("", &mut buf), Ok(2));
    assert_eq!(
        decode_p9_str(buf.get(..2).unwrap_or(&[])),
        Ok(("", [].as_slice()))
    );

    // Output buffer too small.
    let mut tiny = [0u8; 4];
    assert_eq!(encode_p9_str("hello", &mut tiny), Err(Errno::Einval));

    // Truncated length prefix / truncated body.
    assert_eq!(decode_p9_str(&[0x01]), Err(Errno::Einval));
    assert_eq!(decode_p9_str(&[0x05, 0x00, b'a', b'b']), Err(Errno::Einval));

    // Invalid UTF-8 rejected.
    assert_eq!(decode_p9_str(&[0x02, 0x00, 0xFF, 0xFE]), Err(Errno::Einval));

    // Remaining bytes returned properly.
    assert_eq!(
        decode_p9_str(&[0x02, 0x00, b'o', b'k', 0xAA]),
        Ok(("ok", [0xAAu8].as_slice()))
    );
}

#[test]
fn header_truncation_and_size_bounds_rejected() {
    // Truncated header.
    assert_eq!(
        P9Header::from_le_bytes(&[0u8; 6], P9_DEFAULT_MSIZE),
        Err(Errno::Einval)
    );

    // Size below minimum header size.
    let too_small = P9Header {
        size: 6,
        msg_type: TREAD,
        tag: 1,
    };
    assert_eq!(
        P9Header::from_le_bytes(&too_small.to_le_bytes(), P9_DEFAULT_MSIZE),
        Err(Errno::Einval)
    );

    // Size above max_msize.
    let too_big = P9Header {
        size: P9_DEFAULT_MSIZE.saturating_add(1),
        msg_type: TWRITE,
        tag: 2,
    };
    assert_eq!(
        P9Header::from_le_bytes(&too_big.to_le_bytes(), P9_DEFAULT_MSIZE),
        Err(Errno::Einval)
    );

    // Frame length mismatch.
    let mismatch = P9Header {
        size: 16,
        msg_type: TCLUNK,
        tag: 3,
    };
    assert_eq!(
        P9Header::decode_frame(&mismatch.to_le_bytes(), P9_DEFAULT_MSIZE),
        Err(Errno::Einval)
    );
}

#[test]
fn message_type_helpers_and_hash_state() {
    let pairs = [
        (TLERROR, RLERROR, P9MsgType::Tlerror, P9MsgType::Rlerror),
        (TSTATFS, RSTATFS, P9MsgType::Tstatfs, P9MsgType::Rstatfs),
        (TLOPEN, RLOPEN, P9MsgType::Tlopen, P9MsgType::Rlopen),
        (TVERSION, RVERSION, P9MsgType::Tversion, P9MsgType::Rversion),
        (TATTACH, RATTACH, P9MsgType::Tattach, P9MsgType::Rattach),
        (TWALK, RWALK, P9MsgType::Twalk, P9MsgType::Rwalk),
        (TREAD, RREAD, P9MsgType::Tread, P9MsgType::Rread),
        (TWRITE, RWRITE, P9MsgType::Twrite, P9MsgType::Rwrite),
        (TCLUNK, RCLUNK, P9MsgType::Tclunk, P9MsgType::Rclunk),
    ];
    for (traw, rraw, t, r) in pairs {
        assert_eq!(P9MsgType::from_u8(traw), Ok(t));
        assert_eq!(P9MsgType::from_u8(rraw), Ok(r));
        assert_eq!(t.to_u8(), traw);
        assert_eq!(r.to_u8(), rraw);
        assert!(t.is_request());
        assert!(!t.is_response());
        assert!(r.is_response());
        assert!(!r.is_request());
        assert_eq!(t.response_type(), Some(r));
        assert_eq!(r.response_type(), None);
    }
    assert_eq!(P9MsgType::from_u8(255), Err(Errno::Einval));

    let hdr = P9Header {
        size: 7,
        msg_type: RCLUNK,
        tag: 42,
    };
    let h1 = hash_state(&hdr, b"abc");
    let h2 = hash_state(&hdr, b"abc");
    let h3 = hash_state(&hdr, b"xyz");
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
    assert_ne!(hdr.hash_state(), 0);
}
