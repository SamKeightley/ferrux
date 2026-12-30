use ferrux_greybus::{GB_OP_MSG_HDR_SIZE, GbOpMsgHdr, GbOpResult};
use ferrux_types::Errno;

#[test]
fn request_and_response_roundtrip() {
    let req = GbOpMsgHdr::new_request(0x1234, 0x02, 16).unwrap();
    assert!(!req.is_response());
    assert_eq!(req.base_type(), 0x02);
    assert_eq!(req.result, GbOpMsgHdr::SUCCESS);
    assert_eq!(req.pad, [0, 0]);

    let mut buf = [0u8; GB_OP_MSG_HDR_SIZE];
    assert_eq!(req.encode(&mut buf), Ok(GB_OP_MSG_HDR_SIZE));
    assert_eq!(buf, [16, 0, 0x34, 0x12, 0x02, 0, 0, 0]);
    assert_eq!(GbOpMsgHdr::decode(&buf), Ok(req));
    // Full decode rejects a slice shorter than declared size (16).
    assert_eq!(GbOpMsgHdr::decode_full(&buf), Err(Errno::Einval));

    let full = [16, 0, 0x34, 0x12, 0x02, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
    assert_eq!(GbOpMsgHdr::decode_full(&full), Ok(req));

    // Request constructor rejects TYPE_RESPONSE bit and size < 8.
    assert_eq!(
        GbOpMsgHdr::new_request(1, GbOpMsgHdr::TYPE_RESPONSE | 0x01, 8),
        Err(Errno::Einval)
    );
    assert_eq!(GbOpMsgHdr::new_request(1, 0x01, 7), Err(Errno::Einval));

    let resp = GbOpMsgHdr::new_response(0x1234, 0x02, GbOpMsgHdr::RETRY, 8).unwrap();
    assert!(resp.is_response());
    assert_eq!(resp.msg_type, 0x82);
    assert_eq!(resp.base_type(), 0x02);
    assert_eq!(resp.decode_result(), Some(GbOpResult::Retry));
    assert_eq!(resp.encode(&mut buf), Ok(GB_OP_MSG_HDR_SIZE));
    assert_eq!(GbOpMsgHdr::decode_full(&buf), Ok(resp));
}

#[test]
fn pad_size_and_truncation_rejection() {
    // Truncated input buffer.
    assert_eq!(
        GbOpMsgHdr::decode(&[0u8; GB_OP_MSG_HDR_SIZE - 1]),
        Err(Errno::Einval)
    );

    // Truncated output buffer.
    let hdr = GbOpMsgHdr::new_request(1, 1, 8).unwrap();
    let mut short = [0u8; 7];
    assert_eq!(hdr.encode(&mut short), Err(Errno::Einval));

    // size < 8 rejected on decode and encode.
    let small = [7, 0, 1, 0, 1, 0, 0, 0];
    assert_eq!(GbOpMsgHdr::decode(&small), Err(Errno::Einval));
    let mut bad_hdr = hdr;
    bad_hdr.size = 4;
    let mut out = [0u8; GB_OP_MSG_HDR_SIZE];
    assert_eq!(bad_hdr.encode(&mut out), Err(Errno::Einval));

    // Non-zero pad rejected on decode and encode.
    let bad_pad0 = [8, 0, 1, 0, 1, 0, 1, 0];
    let bad_pad1 = [8, 0, 1, 0, 1, 0, 0, 2];
    assert_eq!(GbOpMsgHdr::decode(&bad_pad0), Err(Errno::Einval));
    assert_eq!(GbOpMsgHdr::decode(&bad_pad1), Err(Errno::Einval));
    let mut bad_pad_hdr = hdr;
    bad_pad_hdr.pad = [0, 1];
    assert_eq!(bad_pad_hdr.encode(&mut out), Err(Errno::Einval));
}

#[test]
fn result_code_decoding() {
    let cases = [
        (GbOpMsgHdr::SUCCESS, GbOpResult::Success),
        (GbOpMsgHdr::INTERRUPTED, GbOpResult::Interrupted),
        (GbOpMsgHdr::TIMEOUT, GbOpResult::Timeout),
        (GbOpMsgHdr::NO_MEMORY, GbOpResult::NoMemory),
        (GbOpMsgHdr::PROTOCOL_BAD, GbOpResult::ProtocolBad),
        (GbOpMsgHdr::OVERFLOW, GbOpResult::Overflow),
        (GbOpMsgHdr::INVALID, GbOpResult::Invalid),
        (GbOpMsgHdr::RETRY, GbOpResult::Retry),
        (GbOpMsgHdr::NONEXISTENT, GbOpResult::Nonexistent),
        (GbOpMsgHdr::UNKNOWN_ERROR, GbOpResult::UnknownError),
    ];
    for (raw, expected) in cases {
        assert_eq!(GbOpResult::from_u8(raw), Some(expected));
        let hdr = GbOpMsgHdr::new_response(1, 0x05, raw, 8).unwrap();
        assert_eq!(hdr.decode_result(), Some(expected));
    }
    assert_eq!(GbOpResult::from_u8(9), None);
    assert_eq!(GbOpResult::from_u8(42), None);
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let h1 = GbOpMsgHdr::new_request(1, 0x02, 8).unwrap();
    let h2 = GbOpMsgHdr::new_request(1, 0x02, 8).unwrap();
    let h3 = GbOpMsgHdr::new_response(1, 0x02, GbOpMsgHdr::SUCCESS, 8).unwrap();
    assert_eq!(h1.hash_state(), h2.hash_state());
    assert_ne!(h1.hash_state(), h3.hash_state());
}
