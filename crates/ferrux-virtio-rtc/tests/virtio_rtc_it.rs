use ferrux_types::Errno;
use ferrux_virtio_rtc::{
    VIRTIO_RTC_REQ_HEAD_LEN, VIRTIO_RTC_REQ_READ, VIRTIO_RTC_REQ_READ_ALARM,
    VIRTIO_RTC_REQ_READ_CROSS, VIRTIO_RTC_REQ_SET_ALARM, VIRTIO_RTC_REQ_SET_ALARM_ENABLED,
    VIRTIO_RTC_RESP_HEAD_LEN, VIRTIO_RTC_RESP_READ_LEN, VIRTIO_RTC_S_BAD_MSG, VIRTIO_RTC_S_ERR,
    VIRTIO_RTC_S_NODEV, VIRTIO_RTC_S_NOT_SUPP, VIRTIO_RTC_S_OK, VirtioRtcReqHead,
    VirtioRtcRespHead, VirtioRtcRespRead, hash_state,
};

#[test]
fn req_head_roundtrips_and_validation() {
    for msg_type in [
        VIRTIO_RTC_REQ_READ,
        VIRTIO_RTC_REQ_READ_CROSS,
        VIRTIO_RTC_REQ_READ_ALARM,
        VIRTIO_RTC_REQ_SET_ALARM,
        VIRTIO_RTC_REQ_SET_ALARM_ENABLED,
    ] {
        let Ok(req) = VirtioRtcReqHead::new(msg_type, 0) else {
            panic!("expected valid msg_type");
        };
        let bytes = req.encode();
        assert_eq!(bytes.len(), VIRTIO_RTC_REQ_HEAD_LEN);
        assert_eq!(VirtioRtcReqHead::decode(&bytes), Ok(req));
    }

    // Unknown msg_type, non-zero reserved, truncation, and extra bytes.
    assert_eq!(VirtioRtcReqHead::new(0x0000, 0), Err(Errno::Einval));
    assert_eq!(VirtioRtcReqHead::new(0x9999, 0), Err(Errno::Einval));
    assert_eq!(
        VirtioRtcReqHead::new(VIRTIO_RTC_REQ_READ, 1),
        Err(Errno::Einval)
    );
    assert_eq!(VirtioRtcReqHead::decode(&[1, 0, 0]), Err(Errno::Einval));
    assert_eq!(
        VirtioRtcReqHead::decode(&[1, 0, 0, 0, 0]),
        Err(Errno::Einval)
    );
}

#[test]
fn resp_head_roundtrips_and_validation() {
    for status in [
        VIRTIO_RTC_S_OK,
        VIRTIO_RTC_S_ERR,
        VIRTIO_RTC_S_BAD_MSG,
        VIRTIO_RTC_S_NOT_SUPP,
        VIRTIO_RTC_S_NODEV,
    ] {
        let Ok(resp) = VirtioRtcRespHead::new(status, 0) else {
            panic!("expected valid status");
        };
        let bytes = resp.encode();
        assert_eq!(bytes.len(), VIRTIO_RTC_RESP_HEAD_LEN);
        assert_eq!(VirtioRtcRespHead::decode(&bytes), Ok(resp));
    }

    assert_eq!(VirtioRtcRespHead::new(5, 0), Err(Errno::Einval));
    assert_eq!(
        VirtioRtcRespHead::new(VIRTIO_RTC_S_OK, 1),
        Err(Errno::Einval)
    );
    assert_eq!(VirtioRtcRespHead::decode(&[0]), Err(Errno::Einval));
    assert_eq!(VirtioRtcRespHead::decode(&[0, 0, 0]), Err(Errno::Einval));
}

#[test]
fn resp_read_roundtrip_and_strict_reserved_validation() {
    let Ok(head) = VirtioRtcRespHead::new(VIRTIO_RTC_S_OK, 0) else {
        panic!("expected valid resp head");
    };
    let ts: u64 = 1_767_139_200_123_456_789;
    let Ok(resp) = VirtioRtcRespRead::new(head, [0; 6], ts) else {
        panic!("expected valid resp read");
    };
    let bytes = resp.encode();
    assert_eq!(bytes.len(), VIRTIO_RTC_RESP_READ_LEN);
    assert_eq!(VirtioRtcRespRead::decode(&bytes), Ok(resp));

    // Non-zero reserved byte rejected.
    let mut bad_res = bytes;
    bad_res[4] = 1;
    assert_eq!(VirtioRtcRespRead::decode(&bad_res), Err(Errno::Einval));

    // Non-zero head reserved rejected.
    let mut bad_head = bytes;
    bad_head[1] = 1;
    assert_eq!(VirtioRtcRespRead::decode(&bad_head), Err(Errno::Einval));

    // Unknown status rejected.
    let mut bad_status = bytes;
    bad_status[0] = 0xff;
    assert_eq!(VirtioRtcRespRead::decode(&bad_status), Err(Errno::Einval));

    // Truncation and extra bytes rejected.
    assert_eq!(VirtioRtcRespRead::decode(&bytes[..15]), Err(Errno::Einval));
    assert_eq!(VirtioRtcRespRead::decode(&[0; 17]), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let Ok(req) = VirtioRtcReqHead::new(VIRTIO_RTC_REQ_READ, 0) else {
        panic!("expected valid req");
    };
    let Ok(head) = VirtioRtcRespHead::new(VIRTIO_RTC_S_OK, 0) else {
        panic!("expected valid resp head");
    };
    let Ok(r1) = VirtioRtcRespRead::new(head, [0; 6], 1000) else {
        panic!("expected valid resp read");
    };
    let Ok(r2) = VirtioRtcRespRead::new(head, [0; 6], 1001) else {
        panic!("expected valid resp read");
    };

    let h_none = hash_state(&req, None);
    let h1 = hash_state(&req, Some(&r1));
    let h2 = hash_state(&req, Some(&r2));

    assert_eq!(h1, hash_state(&req, Some(&r1)));
    assert_ne!(h_none, h1);
    assert_ne!(h1, h2);
}
