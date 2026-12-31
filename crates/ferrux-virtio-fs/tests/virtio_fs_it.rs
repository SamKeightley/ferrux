use ferrux_types::Errno;
use ferrux_virtio_fs::{
    FUSE_DESTROY, FUSE_FORGET, FUSE_FSYNC, FUSE_GETATTR, FUSE_IN_HEADER_SIZE, FUSE_INIT,
    FUSE_LOOKUP, FUSE_OPEN, FUSE_OUT_HEADER_SIZE, FUSE_READ, FUSE_RELEASE, FUSE_SETATTR,
    FUSE_WRITE, FuseInHeader, FuseOpcode, FuseOutHeader, VIRTIO_FS_MAX_TAG_LEN, hash_state,
    validate_tag,
};

#[test]
fn in_out_header_le_roundtrip_and_opcodes() {
    let opcodes = [
        (FUSE_LOOKUP, FuseOpcode::Lookup),
        (FUSE_FORGET, FuseOpcode::Forget),
        (FUSE_GETATTR, FuseOpcode::GetAttr),
        (FUSE_SETATTR, FuseOpcode::SetAttr),
        (FUSE_OPEN, FuseOpcode::Open),
        (FUSE_READ, FuseOpcode::Read),
        (FUSE_WRITE, FuseOpcode::Write),
        (FUSE_RELEASE, FuseOpcode::Release),
        (FUSE_FSYNC, FuseOpcode::Fsync),
        (FUSE_INIT, FuseOpcode::Init),
        (FUSE_DESTROY, FuseOpcode::Destroy),
    ];
    for (raw, expected) in opcodes {
        assert_eq!(FuseOpcode::from_u32(raw), Ok(expected));
        assert_eq!(expected.to_u32(), raw);
    }
    assert_eq!(FuseOpcode::from_u32(999), Err(Errno::Einval));

    let in_hdr = FuseInHeader {
        len: 48,
        opcode: FUSE_LOOKUP,
        unique: 0x0102_0304_0506_0708,
        nodeid: 0x1112_1314_1516_1718,
        uid: 1000,
        gid: 1000,
        pid: 4242,
        total_extlen: 4,
        padding: 0,
    };
    let in_bytes = in_hdr.to_le_bytes();
    assert_eq!(in_bytes.len(), FUSE_IN_HEADER_SIZE);
    assert_eq!(FuseInHeader::from_le_bytes(&in_bytes), Ok(in_hdr));

    let mut frame = [0u8; 48];
    if let Some(head) = frame.get_mut(..FUSE_IN_HEADER_SIZE) {
        head.copy_from_slice(&in_bytes);
    }
    if let Some(tail) = frame.get_mut(FUSE_IN_HEADER_SIZE..) {
        tail.copy_from_slice(b"abc\0efgh");
    }
    assert_eq!(
        FuseInHeader::decode_frame(&frame),
        Ok((in_hdr, b"abc\0efgh".as_slice()))
    );

    let out_hdr = FuseOutHeader {
        len: 20,
        error: -2,
        unique: 0x0102_0304_0506_0708,
    };
    let out_bytes = out_hdr.to_le_bytes();
    assert_eq!(out_bytes.len(), FUSE_OUT_HEADER_SIZE);
    assert_eq!(FuseOutHeader::from_le_bytes(&out_bytes), Ok(out_hdr));

    let mut out_frame = [0u8; 20];
    if let Some(head) = out_frame.get_mut(..FUSE_OUT_HEADER_SIZE) {
        head.copy_from_slice(&out_bytes);
    }
    if let Some(tail) = out_frame.get_mut(FUSE_OUT_HEADER_SIZE..) {
        tail.copy_from_slice(&[1, 2, 3, 4]);
    }
    assert_eq!(
        FuseOutHeader::decode_frame(&out_frame),
        Ok((out_hdr, [1u8, 2, 3, 4].as_slice()))
    );
}

#[test]
fn truncation_length_mismatch_and_positive_error_rejected() {
    // Truncated headers.
    assert_eq!(FuseInHeader::from_le_bytes(&[0u8; 39]), Err(Errno::Einval));
    assert_eq!(FuseOutHeader::from_le_bytes(&[0u8; 15]), Err(Errno::Einval));

    // Header len smaller than header size.
    let small_in = FuseInHeader {
        len: 39,
        opcode: FUSE_INIT,
        ..FuseInHeader::default()
    };
    assert_eq!(
        FuseInHeader::from_le_bytes(&small_in.to_le_bytes()),
        Err(Errno::Einval)
    );

    // Extension length exceeds declared frame length.
    let bad_ext = FuseInHeader {
        len: 44,
        opcode: FUSE_OPEN,
        total_extlen: 8,
        ..FuseInHeader::default()
    };
    assert_eq!(
        FuseInHeader::from_le_bytes(&bad_ext.to_le_bytes()),
        Err(Errno::Einval)
    );

    // Frame length mismatch.
    let mismatch_in = FuseInHeader {
        len: 64,
        opcode: FUSE_READ,
        ..FuseInHeader::default()
    };
    assert_eq!(
        FuseInHeader::decode_frame(&mismatch_in.to_le_bytes()),
        Err(Errno::Einval)
    );

    let small_out = FuseOutHeader {
        len: 12,
        error: 0,
        unique: 1,
    };
    assert_eq!(
        FuseOutHeader::from_le_bytes(&small_out.to_le_bytes()),
        Err(Errno::Einval)
    );

    // Positive error rejected.
    let pos_err = FuseOutHeader {
        len: 16,
        error: 1,
        unique: 1,
    };
    assert_eq!(
        FuseOutHeader::from_le_bytes(&pos_err.to_le_bytes()),
        Err(Errno::Einval)
    );

    // Response frame length mismatch.
    let mismatch_out = FuseOutHeader {
        len: 24,
        error: 0,
        unique: 7,
    };
    assert_eq!(
        FuseOutHeader::decode_frame(&mismatch_out.to_le_bytes()),
        Err(Errno::Einval)
    );
}

#[test]
fn tag_validation() {
    assert_eq!(validate_tag(b"myfs"), Ok("myfs"));
    let max_tag = [b'a'; VIRTIO_FS_MAX_TAG_LEN];
    assert!(validate_tag(&max_tag).is_ok());

    assert_eq!(validate_tag(b""), Err(Errno::Einval));
    assert_eq!(
        validate_tag(&[b'a'; VIRTIO_FS_MAX_TAG_LEN + 1]),
        Err(Errno::Einval)
    );
    assert_eq!(validate_tag(b"bad\0tag"), Err(Errno::Einval));
    assert_eq!(validate_tag(&[0xFF, 0xFE]), Err(Errno::Einval));
}

#[test]
fn deterministic_hash_state_is_stable_and_sensitive() {
    let in_hdr = FuseInHeader {
        len: 40,
        opcode: FUSE_GETATTR,
        unique: 9,
        nodeid: 1,
        uid: 0,
        gid: 0,
        pid: 1,
        total_extlen: 0,
        padding: 0,
    };
    let out_hdr = FuseOutHeader {
        len: 16,
        error: 0,
        unique: 9,
    };

    let h1 = hash_state(&in_hdr, &out_hdr, b"root");
    let h2 = hash_state(&in_hdr, &out_hdr, b"root");
    let h3 = hash_state(&in_hdr, &out_hdr, b"data");
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
    assert_ne!(in_hdr.hash_state(), out_hdr.hash_state());
}
