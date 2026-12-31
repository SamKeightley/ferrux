use ferrux_mqtt::{
    MAX_REMAINING_LEN, PacketType, Publish, decode_remaining_len, encode_remaining_len,
    parse_fixed_header,
};
use ferrux_types::Errno;

#[test]
fn remaining_len_boundary_vectors_and_errors() {
    let cases: [(usize, &[u8]); 8] = [
        (0, &[0x00]),
        (127, &[0x7F]),
        (128, &[0x80, 0x01]),
        (16_383, &[0xFF, 0x7F]),
        (16_384, &[0x80, 0x80, 0x01]),
        (2_097_151, &[0xFF, 0xFF, 0x7F]),
        (2_097_152, &[0x80, 0x80, 0x80, 0x01]),
        (MAX_REMAINING_LEN, &[0xFF, 0xFF, 0xFF, 0x7F]),
    ];

    let mut buf = [0_u8; 4];
    for (value, expected) in cases {
        let written = encode_remaining_len(value, &mut buf).ok().unwrap_or(0);
        assert_eq!(buf.get(..written), Some(expected));
        assert_eq!(decode_remaining_len(expected), Ok(Some((value, expected.len()))));
    }

    // Oversized length rejected.
    assert_eq!(
        encode_remaining_len(MAX_REMAINING_LEN + 1, &mut buf),
        Err(Errno::Einval)
    );
    // 5-byte malformed length rejected.
    assert_eq!(
        decode_remaining_len(&[0x80, 0x80, 0x80, 0x80, 0x01]),
        Err(Errno::Einval)
    );
    // Incomplete length returns Ok(None).
    assert_eq!(decode_remaining_len(&[]), Ok(None));
    assert_eq!(decode_remaining_len(&[0x80, 0x80]), Ok(None));
    assert_eq!(parse_fixed_header(&[0x30, 0x80]), Ok(None));

    // Short output buffer returns Enomem.
    let mut tiny = [0_u8; 1];
    assert_eq!(encode_remaining_len(128, &mut tiny), Err(Errno::Enomem));
}

#[test]
fn publish_round_trip_qos_0_1_2() {
    let cases = [
        Publish {
            dup: false,
            qos: 0,
            retain: true,
            topic: "sensors/temp",
            packet_id: None,
            payload: b"21.5C",
        },
        Publish {
            dup: true,
            qos: 1,
            retain: false,
            topic: "alerts/fan",
            packet_id: Some(0x1234),
            payload: b"high",
        },
        Publish {
            dup: false,
            qos: 2,
            retain: true,
            topic: "cmd/reset",
            packet_id: Some(0xABCD),
            payload: b"",
        },
    ];

    let mut buf = [0_u8; 64];
    for expected in cases {
        let len = expected.encode_publish(&mut buf).ok().unwrap_or(0);
        let pkt = buf.get(..len).unwrap_or(&[]);

        let fh_res = parse_fixed_header(pkt);
        assert!(fh_res.is_ok());
        if let Ok(Some((fh, hdr_len))) = fh_res {
            assert_eq!(fh.packet_type, PacketType::Publish);
            assert_eq!(hdr_len + fh.remaining_len, len);
            let body = pkt.get(hdr_len..len).unwrap_or(&[]);
            assert_eq!(Publish::parse_publish(fh.flags, body), Ok(expected));
        }
    }
}

#[test]
fn publish_rejects_qos3_invalid_utf8_and_enomem() {
    // QoS 3 flags = 0b0110 = 0x06.
    assert_eq!(Publish::parse_publish(0x06, &[0, 1, b'a']), Err(Errno::Einval));
    // Invalid UTF-8 topic.
    assert_eq!(Publish::parse_publish(0x00, &[0, 1, 0xFF]), Err(Errno::Einval));
    // Truncated packet ID for QoS 1.
    assert_eq!(
        Publish::parse_publish(0x02, &[0, 1, b'a', 0x12]),
        Err(Errno::Einval)
    );

    let msg = Publish {
        dup: false,
        qos: 0,
        retain: false,
        topic: "a/b/c",
        packet_id: None,
        payload: b"payload",
    };
    let mut small = [0_u8; 6];
    assert_eq!(msg.encode_publish(&mut small), Err(Errno::Enomem));
}
