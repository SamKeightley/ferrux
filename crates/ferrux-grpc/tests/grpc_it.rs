use ferrux_grpc::{
    GRPC_FRAME_HEADER_LEN, GrpcFrame, GrpcStatus, MAX_DEFAULT_MSG_LEN, encode_frame, parse_frame,
};
use ferrux_types::Errno;

#[test]
fn status_from_u8_valid_and_invalid() {
    assert_eq!(GRPC_FRAME_HEADER_LEN, 5);
    assert_eq!(MAX_DEFAULT_MSG_LEN, 4 * 1024 * 1024);

    let expected = [
        (0, GrpcStatus::Ok),
        (1, GrpcStatus::Cancelled),
        (2, GrpcStatus::Unknown),
        (3, GrpcStatus::InvalidArgument),
        (4, GrpcStatus::DeadlineExceeded),
        (5, GrpcStatus::NotFound),
        (6, GrpcStatus::AlreadyExists),
        (7, GrpcStatus::PermissionDenied),
        (8, GrpcStatus::ResourceExhausted),
        (9, GrpcStatus::FailedPrecondition),
        (10, GrpcStatus::Aborted),
        (11, GrpcStatus::OutOfRange),
        (12, GrpcStatus::Unimplemented),
        (13, GrpcStatus::Internal),
        (14, GrpcStatus::Unavailable),
        (15, GrpcStatus::DataLoss),
        (16, GrpcStatus::Unauthenticated),
    ];

    for (code, status) in expected {
        assert_eq!(GrpcStatus::from_u8(code), Ok(status));
    }
    assert_eq!(GrpcStatus::from_u8(17), Err(Errno::Einval));
    assert_eq!(GrpcStatus::from_u8(255), Err(Errno::Einval));
}

#[test]
fn single_and_multi_frame_round_trip() {
    let mut buf = [0u8; 64];
    let p1 = b"hello";
    let p2 = [0x01, 0x02, 0x03];

    let n1 = encode_frame(false, p1, MAX_DEFAULT_MSG_LEN, &mut buf);
    assert_eq!(n1, Ok(GRPC_FRAME_HEADER_LEN + p1.len()));
    let Ok(off1) = n1 else {
        return;
    };

    let Some(tail) = buf.get_mut(off1..) else {
        return;
    };
    let n2 = encode_frame(true, &p2, MAX_DEFAULT_MSG_LEN, tail);
    assert_eq!(n2, Ok(GRPC_FRAME_HEADER_LEN + p2.len()));
    let Ok(len2) = n2 else {
        return;
    };

    let Some(stream) = buf.get(..off1 + len2) else {
        return;
    };

    let parsed1 = parse_frame(stream, MAX_DEFAULT_MSG_LEN);
    assert!(parsed1.is_ok());
    let Ok((f1, rem)) = parsed1 else {
        return;
    };
    assert_eq!(
        f1,
        GrpcFrame {
            compressed: false,
            payload: &p1[..],
        }
    );

    let parsed2 = parse_frame(rem, MAX_DEFAULT_MSG_LEN);
    assert_eq!(
        parsed2,
        Ok((
            GrpcFrame {
                compressed: true,
                payload: &p2[..],
            },
            &[][..],
        ))
    );
}

#[test]
fn error_cases_flag_oversized_truncated_and_enomem() {
    // Invalid compressed flag (2).
    assert_eq!(
        parse_frame(&[2, 0, 0, 0, 0], MAX_DEFAULT_MSG_LEN),
        Err(Errno::Einval)
    );

    // Short header.
    assert_eq!(
        parse_frame(&[0, 0, 0, 0], MAX_DEFAULT_MSG_LEN),
        Err(Errno::Einval)
    );

    // Truncated payload (declared length 4, only 2 bytes present).
    assert_eq!(
        parse_frame(&[0, 0, 0, 0, 4, 0xAA, 0xBB], MAX_DEFAULT_MSG_LEN),
        Err(Errno::Einval)
    );

    // Oversized message on parse and encode.
    assert_eq!(
        parse_frame(&[0, 0, 0, 0, 5, 1, 2, 3, 4, 5], 4),
        Err(Errno::Einval)
    );
    let mut buf = [0u8; 32];
    assert_eq!(encode_frame(false, &[1, 2, 3, 4, 5], 4, &mut buf), Err(Errno::Einval));

    // Buffer too small -> Enomem.
    let mut small = [0u8; GRPC_FRAME_HEADER_LEN - 1];
    assert_eq!(encode_frame(false, &[], 16, &mut small), Err(Errno::Enomem));
    let mut hdr_only = [0u8; GRPC_FRAME_HEADER_LEN];
    assert_eq!(
        encode_frame(false, &[1], 16, &mut hdr_only),
        Err(Errno::Enomem)
    );
}
