use ferrux_http2::{
    CLIENT_PREFACE, DEFAULT_MAX_FRAME_SIZE, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM,
    FLAG_PADDED, FRAME_HEADER_LEN, FT_CONTINUATION, FT_DATA, FT_GOAWAY, FT_HEADERS, FT_PING,
    FT_PRIORITY, FT_PUSH_PROMISE, FT_RST_STREAM, FT_SETTINGS, FT_WINDOW_UPDATE, FrameHeader,
    MAX_FRAME_SIZE_LIMIT, SettingParam, SettingsIter, encode_frame, parse_frame,
};
use ferrux_types::Errno;

#[test]
fn constants_and_preface_check() {
    assert_eq!(CLIENT_PREFACE, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    assert_eq!(CLIENT_PREFACE.len(), 24);
    assert_eq!(DEFAULT_MAX_FRAME_SIZE, 16_384);
    assert_eq!(MAX_FRAME_SIZE_LIMIT, 16_777_215);
    assert_eq!(FT_DATA, 0x0);
    assert_eq!(FT_HEADERS, 0x1);
    assert_eq!(FT_PRIORITY, 0x2);
    assert_eq!(FT_RST_STREAM, 0x3);
    assert_eq!(FT_SETTINGS, 0x4);
    assert_eq!(FT_PUSH_PROMISE, 0x5);
    assert_eq!(FT_PING, 0x6);
    assert_eq!(FT_GOAWAY, 0x7);
    assert_eq!(FT_WINDOW_UPDATE, 0x8);
    assert_eq!(FT_CONTINUATION, 0x9);
    assert_eq!(FLAG_END_STREAM, 0x1);
    assert_eq!(FLAG_ACK, 0x1);
    assert_eq!(FLAG_END_HEADERS, 0x4);
    assert_eq!(FLAG_PADDED, 0x8);
}

#[test]
fn multi_frame_stream_and_settings_iteration() {
    let mut buf = [0u8; 128];

    // Frame 1: SETTINGS with 2 params (12 bytes payload).
    let settings_payload = [
        0x00, 0x03, 0x00, 0x00, 0x00, 0x64, // MAX_CONCURRENT_STREAMS = 100
        0x00, 0x04, 0x00, 0x01, 0x00, 0x00, // INITIAL_WINDOW_SIZE = 65536
    ];
    let f1 = FrameHeader {
        length: 12,
        frame_type: FT_SETTINGS,
        flags: 0,
        stream_id: 0,
    };
    let n1 = encode_frame(&f1, &settings_payload, &mut buf);
    assert_eq!(n1, Ok(FRAME_HEADER_LEN + settings_payload.len()));

    // Frame 2: DATA on stream 1 with END_STREAM.
    let data_payload = b"hello";
    let f2 = FrameHeader {
        length: 5,
        frame_type: FT_DATA,
        flags: FLAG_END_STREAM,
        stream_id: 1,
    };
    let Ok(off1) = n1 else {
        return;
    };
    let Some(tail) = buf.get_mut(off1..) else {
        return;
    };
    let n2 = encode_frame(&f2, data_payload, tail);
    assert_eq!(n2, Ok(FRAME_HEADER_LEN + data_payload.len()));
    let Ok(len2) = n2 else {
        return;
    };

    let Some(stream) = buf.get(..off1 + len2) else {
        return;
    };

    let parsed1 = parse_frame(stream);
    assert!(parsed1.is_ok());
    let Ok((h1, p1, rem)) = parsed1 else {
        return;
    };
    assert_eq!(h1, f1);
    assert_eq!(p1, &settings_payload);

    let iter_res = SettingsIter::new(p1);
    assert!(iter_res.is_ok());
    if let Ok(mut iter) = iter_res {
        assert_eq!(
            iter.next(),
            Some(SettingParam {
                id: 3,
                value: 100,
            })
        );
        assert_eq!(
            iter.next(),
            Some(SettingParam {
                id: 4,
                value: 65_536,
            })
        );
        assert_eq!(iter.next(), None);
    }

    let parsed2 = parse_frame(rem);
    assert_eq!(parsed2, Ok((f2, &data_payload[..], &[][..])));
}

#[test]
fn reserved_bit_masking_and_errors() {
    // Reserved top bit in stream_id is masked off on parse.
    let raw_with_rbit = [
        0x00, 0x00, 0x02, // length = 2
        FT_PING, FLAG_ACK, 0x80, 0x00, 0x00, 0x05, // stream_id = 5 with R bit set
        0xAA, 0xBB, // payload
    ];
    let parsed = parse_frame(&raw_with_rbit);
    assert_eq!(
        parsed,
        Ok((
            FrameHeader {
                length: 2,
                frame_type: FT_PING,
                flags: FLAG_ACK,
                stream_id: 5,
            },
            &[0xAA, 0xBB][..],
            &[][..],
        ))
    );

    // Truncated header & truncated payload.
    assert_eq!(parse_frame(&[0u8; 8]), Err(Errno::Einval));
    assert_eq!(
        parse_frame(&[0x00, 0x00, 0x04, FT_DATA, 0x00, 0x00, 0x00, 0x00, 0x01, 0xAA]),
        Err(Errno::Einval)
    );

    // Unaligned SETTINGS payload.
    assert!(SettingsIter::new(&[0u8; 5]).is_err());
    assert!(SettingsIter::new(&[0u8; 7]).is_err());

    // Invalid stream_id with reserved bit set on encode.
    let mut buf = [0u8; 32];
    let bad_sid = FrameHeader {
        length: 0,
        frame_type: FT_SETTINGS,
        flags: 0,
        stream_id: 0x8000_0001,
    };
    assert_eq!(encode_frame(&bad_sid, &[], &mut buf), Err(Errno::Einval));

    // Buffer too small -> Enomem.
    let ok_hdr = FrameHeader {
        length: 0,
        frame_type: FT_SETTINGS,
        flags: FLAG_ACK,
        stream_id: 0,
    };
    let mut tiny = [0u8; FRAME_HEADER_LEN - 1];
    assert_eq!(encode_frame(&ok_hdr, &[], &mut tiny), Err(Errno::Enomem));
}
