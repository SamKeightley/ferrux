use ferrux_types::Errno;
use ferrux_virtio_input::{
    VIRTIO_INPUT_ABSINFO_LEN, VIRTIO_INPUT_DEVIDS_LEN, VIRTIO_INPUT_EVENT_LEN,
    VirtioInputAbsinfo, VirtioInputConfigSelect, VirtioInputDevids, VirtioInputEvent, hash_state,
};

#[test]
fn event_le_roundtrip_and_length_validation() {
    let event = VirtioInputEvent::new(0x0001, 0x001e, 0x1234_5678);
    let encoded = event.encode();
    assert_eq!(encoded.len(), VIRTIO_INPUT_EVENT_LEN);
    assert_eq!(encoded, [0x01, 0x00, 0x1e, 0x00, 0x78, 0x56, 0x34, 0x12]);

    let decoded = VirtioInputEvent::decode(&encoded);
    assert_eq!(decoded, Ok(event));

    assert_eq!(VirtioInputEvent::decode(&[]), Err(Errno::Einval));
    assert_eq!(VirtioInputEvent::decode(&encoded[..7]), Err(Errno::Einval));
    let mut too_long = [0u8; 9];
    too_long[..8].copy_from_slice(&encoded);
    assert_eq!(VirtioInputEvent::decode(&too_long), Err(Errno::Einval));
}

#[test]
fn absinfo_le_roundtrip_and_length_validation() {
    let info = VirtioInputAbsinfo::new(0, 32767, 16, 128, 400);
    let encoded = info.encode();
    assert_eq!(encoded.len(), VIRTIO_INPUT_ABSINFO_LEN);
    assert_eq!(
        encoded,
        [
            0x00, 0x00, 0x00, 0x00, // min = 0
            0xff, 0x7f, 0x00, 0x00, // max = 32767
            0x10, 0x00, 0x00, 0x00, // fuzz = 16
            0x80, 0x00, 0x00, 0x00, // flat = 128
            0x90, 0x01, 0x00, 0x00, // res = 400
        ]
    );

    assert_eq!(VirtioInputAbsinfo::decode(&encoded), Ok(info));
    assert_eq!(VirtioInputAbsinfo::decode(&[]), Err(Errno::Einval));
    assert_eq!(
        VirtioInputAbsinfo::decode(&encoded[..19]),
        Err(Errno::Einval)
    );
    let mut too_long = [0u8; 21];
    too_long[..20].copy_from_slice(&encoded);
    assert_eq!(VirtioInputAbsinfo::decode(&too_long), Err(Errno::Einval));
}

#[test]
fn devids_le_roundtrip_and_length_validation() {
    let devids = VirtioInputDevids::new(0x0006, 0x0627, 0x0001, 0x0001);
    let encoded = devids.encode();
    assert_eq!(encoded.len(), VIRTIO_INPUT_DEVIDS_LEN);
    assert_eq!(encoded, [0x06, 0x00, 0x27, 0x06, 0x01, 0x00, 0x01, 0x00]);

    assert_eq!(VirtioInputDevids::decode(&encoded), Ok(devids));
    assert_eq!(VirtioInputDevids::decode(&encoded[..7]), Err(Errno::Einval));
    let mut too_long = [0u8; 9];
    too_long[..8].copy_from_slice(&encoded);
    assert_eq!(VirtioInputDevids::decode(&too_long), Err(Errno::Einval));
}

#[test]
fn config_select_validation() {
    let valid = [
        (0x00, VirtioInputConfigSelect::Unset),
        (0x01, VirtioInputConfigSelect::IdName),
        (0x02, VirtioInputConfigSelect::IdSerial),
        (0x03, VirtioInputConfigSelect::IdDevids),
        (0x10, VirtioInputConfigSelect::PropBits),
        (0x11, VirtioInputConfigSelect::EvBits),
        (0x12, VirtioInputConfigSelect::AbsInfo),
    ];

    for (raw, expected) in valid {
        assert_eq!(VirtioInputConfigSelect::from_u8(raw), Ok(expected));
        assert_eq!(expected.as_u8(), raw);
    }

    for invalid in [0x04, 0x0f, 0x13, 0xff] {
        assert_eq!(
            VirtioInputConfigSelect::from_u8(invalid),
            Err(Errno::Einval)
        );
    }
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let devids = VirtioInputDevids::new(0x0006, 0x0627, 0x0001, 0x0001);
    let absinfo = VirtioInputAbsinfo::new(0, 1024, 2, 4, 10);
    let events = [
        VirtioInputEvent::new(0x0001, 0x001e, 1),
        VirtioInputEvent::new(0x0000, 0x0000, 0),
    ];

    let h1 = hash_state(
        VirtioInputConfigSelect::AbsInfo,
        &devids,
        Some(&absinfo),
        &events,
    );
    let h2 = hash_state(
        VirtioInputConfigSelect::AbsInfo,
        &devids,
        Some(&absinfo),
        &events,
    );
    assert_eq!(h1, h2);

    let h_diff_sel = hash_state(
        VirtioInputConfigSelect::IdDevids,
        &devids,
        Some(&absinfo),
        &events,
    );
    assert_ne!(h1, h_diff_sel);

    let h_no_abs = hash_state(VirtioInputConfigSelect::AbsInfo, &devids, None, &events);
    assert_ne!(h1, h_no_abs);

    let h_no_events = hash_state(
        VirtioInputConfigSelect::AbsInfo,
        &devids,
        Some(&absinfo),
        &[],
    );
    assert_ne!(h1, h_no_events);
}
