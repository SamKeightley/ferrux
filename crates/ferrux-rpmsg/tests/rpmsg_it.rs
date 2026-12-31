use ferrux_rpmsg::{
    MAX_RPMSG_PAYLOAD, RPMSG_HDR_SIZE, RPMSG_NAME_SIZE, RpmsgEndpointTable, RpmsgHdr,
    validate_rpmsg_name,
};
use ferrux_types::Errno;

#[test]
fn header_and_frame_encode_decode_roundtrip() {
    let hdr = RpmsgHdr {
        src: 0x0400,
        dst: 0x0035,
        reserved: 0,
        len: 5,
        flags: 0x0001,
    };
    let encoded = hdr.to_le_bytes();
    assert_eq!(encoded.len(), RPMSG_HDR_SIZE);
    assert_eq!(RpmsgHdr::from_le_bytes(&encoded), Ok(hdr));

    let mut frame = [0u8; 32];
    let written = hdr.encode_frame(b"hello", &mut frame);
    assert_eq!(written, Ok(21));

    let slice = frame.get(..21).unwrap_or(&[]);
    assert_eq!(
        RpmsgHdr::decode_frame(slice),
        Ok((hdr, b"hello".as_slice()))
    );
}

#[test]
fn payload_reserved_and_truncation_validation() {
    // Truncated header.
    assert_eq!(RpmsgHdr::from_le_bytes(&[0u8; 15]), Err(Errno::Einval));

    // Non-zero reserved field rejected.
    let bad_reserved = RpmsgHdr {
        src: 1,
        dst: 2,
        reserved: 1,
        len: 0,
        flags: 0,
    };
    assert_eq!(
        RpmsgHdr::from_le_bytes(&bad_reserved.to_le_bytes()),
        Err(Errno::Einval)
    );
    assert_eq!(bad_reserved.encode_frame(&[], &mut [0u8; 32]), Err(Errno::Einval));

    // Oversized payload len rejected.
    let too_big = RpmsgHdr {
        src: 1,
        dst: 2,
        reserved: 0,
        len: (MAX_RPMSG_PAYLOAD as u16).saturating_add(1),
        flags: 0,
    };
    assert_eq!(
        RpmsgHdr::from_le_bytes(&too_big.to_le_bytes()),
        Err(Errno::Einval)
    );

    // Payload length mismatch on encode and decode.
    let hdr = RpmsgHdr {
        src: 1,
        dst: 2,
        reserved: 0,
        len: 4,
        flags: 0,
    };
    let mut out = [0u8; 32];
    assert_eq!(hdr.encode_frame(b"ab", &mut out), Err(Errno::Einval));
    assert_eq!(RpmsgHdr::decode_frame(&hdr.to_le_bytes()), Err(Errno::Einval));
    assert_eq!(hdr.encode_frame(b"abcd", &mut [0u8; 19]), Err(Errno::Einval));
}

#[test]
fn endpoint_table_register_lookup_remove_and_errors() {
    assert_eq!(validate_rpmsg_name(b"rpmsg-tty"), Ok("rpmsg-tty"));
    assert_eq!(validate_rpmsg_name(b""), Err(Errno::Einval));
    assert_eq!(
        validate_rpmsg_name(&[b'x'; RPMSG_NAME_SIZE + 1]),
        Err(Errno::Einval)
    );
    assert_eq!(validate_rpmsg_name(b"bad\0ep"), Err(Errno::Einval));
    assert_eq!(validate_rpmsg_name(&[0xC3, 0xA9]), Err(Errno::Einval));

    let mut table: RpmsgEndpointTable<2> = RpmsgEndpointTable::new();
    assert!(table.is_empty());

    assert_eq!(table.register(10, b"ctrl", 53), Ok(()));
    assert_eq!(table.register(10, b"dup", 53), Err(Errno::Eexist));
    assert_eq!(table.register(11, b"", 54), Err(Errno::Einval));
    assert_eq!(table.register(12, b"data", 55), Ok(()));
    assert_eq!(table.register(13, b"full", 56), Err(Errno::Enospc));
    assert_eq!(table.len(), 2);

    assert!(matches!(table.lookup(10), Ok(ep) if ep.name() == "ctrl" && ep.dst == 53));
    assert_eq!(table.lookup(99), Err(Errno::Enoent));

    assert!(matches!(table.remove(10), Ok(ep) if ep.name() == "ctrl"));
    assert_eq!(table.remove(10), Err(Errno::Enoent));
    assert_eq!(table.len(), 1);
}

#[test]
fn deterministic_hash_state_matches_identical_runs() {
    let hdr = RpmsgHdr {
        src: 10,
        dst: 20,
        reserved: 0,
        len: 4,
        flags: 0,
    };
    let mut t1: RpmsgEndpointTable<4> = RpmsgEndpointTable::new();
    let mut t2: RpmsgEndpointTable<4> = RpmsgEndpointTable::new();
    let _ = t1.register(1, b"svc0", 2);
    let _ = t2.register(1, b"svc0", 2);

    assert_eq!(hdr.hash_state(), hdr.hash_state());
    assert_eq!(t1.hash_state(), t2.hash_state());
    let _ = t2.register(3, b"svc1", 4);
    assert_ne!(t1.hash_state(), t2.hash_state());
}
