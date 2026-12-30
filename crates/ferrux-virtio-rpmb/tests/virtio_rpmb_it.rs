use ferrux_types::Errno;
use ferrux_virtio_rpmb::{
    RPMB_FRAME_META_LEN, RpmbCounterValidator, RpmbFrameMeta, RpmbResult,
    VIRTIO_RPMB_REQ_DATA_READ, VIRTIO_RPMB_REQ_DATA_WRITE, VIRTIO_RPMB_REQ_GET_WRITE_COUNTER,
    VIRTIO_RPMB_REQ_PROGRAM_KEY, VIRTIO_RPMB_REQ_RESULT_READ,
};

#[test]
fn be_frame_roundtrip_and_request_constants() -> Result<(), Errno> {
    let reqs = [
        VIRTIO_RPMB_REQ_PROGRAM_KEY,
        VIRTIO_RPMB_REQ_GET_WRITE_COUNTER,
        VIRTIO_RPMB_REQ_DATA_WRITE,
        VIRTIO_RPMB_REQ_DATA_READ,
        VIRTIO_RPMB_REQ_RESULT_READ,
    ];
    let nonce = [0xA5u8; 16];
    for &req in &reqs {
        let frame = RpmbFrameMeta {
            req_resp: req,
            result: RpmbResult::Ok.to_raw(),
            block_count: 2,
            address: 0x0042,
            write_counter: 0x0102_0304,
            nonce,
        };
        let encoded = frame.encode_be();
        assert_eq!(encoded.len(), RPMB_FRAME_META_LEN);
        // Verify big-endian write_counter bytes at offset 16..20.
        assert_eq!(&encoded[16..20], &[0x01, 0x02, 0x03, 0x04]);
        let decoded = RpmbFrameMeta::decode_be(&encoded)?;
        assert_eq!(decoded, frame);
    }

    assert_eq!(
        RpmbFrameMeta::decode_be(&[0u8; RPMB_FRAME_META_LEN - 1]),
        Err(Errno::Einval)
    );
    Ok(())
}

#[test]
fn result_status_decoding() -> Result<(), Errno> {
    let all = [
        (0x0000, RpmbResult::Ok),
        (0x0001, RpmbResult::GeneralFailure),
        (0x0002, RpmbResult::AuthFailure),
        (0x0003, RpmbResult::CounterFailure),
        (0x0004, RpmbResult::AddressFailure),
        (0x0005, RpmbResult::WriteFailure),
        (0x0006, RpmbResult::ReadFailure),
    ];
    for (raw, expected) in all {
        assert_eq!(RpmbResult::from_raw(raw)?, expected);
        assert_eq!(expected.to_raw(), raw);
    }
    assert_eq!(RpmbResult::from_raw(0x0007), Err(Errno::Einval));
    assert_eq!(RpmbResult::from_raw(0x0080), Err(Errno::Einval));
    Ok(())
}

#[test]
fn write_counter_monotonicity_and_nonce_validation() -> Result<(), Errno> {
    let nonce = [0x11u8; 16];
    let bad_nonce = [0x22u8; 16];
    let mut validator = RpmbCounterValidator::new(10);

    let ok_read = RpmbFrameMeta {
        req_resp: VIRTIO_RPMB_REQ_GET_WRITE_COUNTER,
        result: RpmbResult::Ok.to_raw(),
        block_count: 0,
        address: 0,
        write_counter: 10,
        nonce,
    };
    assert_eq!(validator.validate_frame(&ok_read, &nonce)?, RpmbResult::Ok);

    // Mismatched nonce rejected with EINVAL.
    assert_eq!(
        validator.validate_frame(&ok_read, &bad_nonce),
        Err(Errno::Einval)
    );

    // Stale counter rejected with EPERM.
    let stale = RpmbFrameMeta {
        write_counter: 9,
        ..ok_read
    };
    assert_eq!(validator.validate_frame(&stale, &nonce), Err(Errno::Eperm));

    // Non-consecutive write commit rejected with EPERM.
    let skip = RpmbFrameMeta {
        req_resp: VIRTIO_RPMB_REQ_DATA_WRITE,
        write_counter: 12,
        ..ok_read
    };
    assert_eq!(validator.commit_write(&skip, &nonce), Err(Errno::Eperm));
    assert_eq!(validator.write_counter(), 10);

    // Consecutive Ok write commit advances counter.
    let next = RpmbFrameMeta {
        req_resp: VIRTIO_RPMB_REQ_DATA_WRITE,
        write_counter: 11,
        ..ok_read
    };
    assert_eq!(validator.commit_write(&next, &nonce)?, 11);
    assert_eq!(validator.write_counter(), 11);

    // Non-Ok result cannot advance counter.
    let auth_fail = RpmbFrameMeta {
        req_resp: VIRTIO_RPMB_REQ_DATA_WRITE,
        result: RpmbResult::AuthFailure.to_raw(),
        write_counter: 12,
        ..ok_read
    };
    assert_eq!(
        validator.commit_write(&auth_fail, &nonce),
        Err(Errno::Eperm)
    );
    assert_eq!(validator.write_counter(), 11);
    Ok(())
}

#[test]
fn hash_state_is_deterministic() {
    let frame = RpmbFrameMeta {
        req_resp: VIRTIO_RPMB_REQ_DATA_READ,
        result: RpmbResult::Ok.to_raw(),
        block_count: 1,
        address: 7,
        write_counter: 42,
        nonce: [0x33u8; 16],
    };
    let validator = RpmbCounterValidator::new(42);
    assert_eq!(frame.hash_state(), frame.hash_state());
    assert_eq!(validator.hash_state(), validator.hash_state());
    assert_ne!(frame.hash_state(), 0);
    assert_ne!(validator.hash_state(), 0);
}
