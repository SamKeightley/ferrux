use ferrux_bgp::{
    BGP_HEADER_LEN, BGP_MARKER, BGP_MARKER_LEN, BGP_MAX_MESSAGE_LEN, BgpHeader, BgpNotification,
    BgpOpen, MsgType, encode_keepalive,
};
use ferrux_types::Errno;

#[test]
fn constants_and_keepalive_round_trip() {
    assert_eq!(BGP_MARKER_LEN, 16);
    assert_eq!(BGP_HEADER_LEN, 19);
    assert_eq!(BGP_MAX_MESSAGE_LEN, 4096);
    assert_eq!(BGP_MARKER, [0xFF; 16]);

    let mut buf = [0u8; 32];
    assert_eq!(encode_keepalive(&mut buf), Ok(BGP_HEADER_LEN));
    assert_eq!(
        BgpHeader::parse(&buf),
        Ok(BgpHeader {
            length: 19,
            msg_type: MsgType::Keepalive,
        })
    );
}

#[test]
fn header_open_and_notification_round_trips() {
    let mut buf = [0u8; 64];

    let hdr = BgpHeader {
        length: 29,
        msg_type: MsgType::Open,
    };
    assert_eq!(hdr.encode(&mut buf), Ok(BGP_HEADER_LEN));
    assert_eq!(BgpHeader::parse(&buf), Ok(hdr));

    let open = BgpOpen {
        version: 4,
        my_as: 65001,
        hold_time: 180,
        bgp_id: [192, 0, 2, 1],
        opt_params_len: 0,
    };
    let mut open_buf = [0u8; 16];
    assert_eq!(open.encode_open(&mut open_buf), Ok(10));
    assert_eq!(BgpOpen::parse_open(&open_buf), Ok(open));

    // OPEN with optional parameters length matching trailing bytes.
    let open_with_opts = BgpOpen {
        version: 4,
        my_as: 65002,
        hold_time: 90,
        bgp_id: [198, 51, 100, 7],
        opt_params_len: 2,
    };
    let mut open_opt_buf = [0u8; 12];
    assert_eq!(open_with_opts.encode_open(&mut open_opt_buf), Ok(10));
    assert_eq!(BgpOpen::parse_open(&open_opt_buf), Ok(open_with_opts));

    let notif = BgpNotification {
        error_code: 6,
        error_subcode: 4,
    };
    let mut notif_buf = [0u8; 4];
    assert_eq!(notif.encode_notification(&mut notif_buf), Ok(2));
    assert_eq!(BgpNotification::parse_notification(&notif_buf), Ok(notif));

    assert_eq!(MsgType::from_u8(1), Ok(MsgType::Open));
    assert_eq!(MsgType::from_u8(2), Ok(MsgType::Update));
    assert_eq!(MsgType::from_u8(3), Ok(MsgType::Notification));
    assert_eq!(MsgType::from_u8(4), Ok(MsgType::Keepalive));
    assert_eq!(MsgType::from_u8(5), Err(Errno::Einval));
}

#[test]
fn validation_and_error_cases() {
    // Bad marker.
    let mut bad_marker = [0xFFu8; BGP_HEADER_LEN];
    if let Some(b) = bad_marker.first_mut() {
        *b = 0xFE;
    }
    if let Some(l) = bad_marker.get_mut(17) {
        *l = 19;
    }
    if let Some(t) = bad_marker.get_mut(18) {
        *t = 4;
    }
    assert_eq!(BgpHeader::parse(&bad_marker), Err(Errno::Einval));

    // Short header & out-of-range lengths.
    assert_eq!(BgpHeader::parse(&[0xFF; 18]), Err(Errno::Einval));
    let mut buf = [0u8; 32];
    assert_eq!(
        BgpHeader {
            length: 18,
            msg_type: MsgType::Keepalive,
        }
        .encode(&mut buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        BgpHeader {
            length: 4097,
            msg_type: MsgType::Update,
        }
        .encode(&mut buf),
        Err(Errno::Einval)
    );

    // Invalid BGP OPEN version and truncated opt_params.
    let bad_ver = BgpOpen {
        version: 3,
        my_as: 1,
        hold_time: 180,
        bgp_id: [1, 1, 1, 1],
        opt_params_len: 0,
    };
    assert_eq!(bad_ver.encode_open(&mut buf), Err(Errno::Einval));
    assert_eq!(BgpOpen::parse_open(&[3, 0, 1, 0, 180, 1, 1, 1, 1, 0]), Err(Errno::Einval));
    assert_eq!(BgpOpen::parse_open(&[4, 0, 1, 0, 180, 1, 1, 1, 1, 4]), Err(Errno::Einval));
    assert_eq!(BgpOpen::parse_open(&[4; 9]), Err(Errno::Einval));

    // Short notification payload.
    assert_eq!(BgpNotification::parse_notification(&[6]), Err(Errno::Einval));

    // Buffer too small -> Enomem.
    let mut short_hdr = [0u8; BGP_HEADER_LEN - 1];
    assert_eq!(encode_keepalive(&mut short_hdr), Err(Errno::Enomem));
    let mut short_open = [0u8; 9];
    assert_eq!(
        BgpOpen {
            version: 4,
            my_as: 1,
            hold_time: 180,
            bgp_id: [1, 1, 1, 1],
            opt_params_len: 0,
        }
        .encode_open(&mut short_open),
        Err(Errno::Enomem)
    );
    let mut short_notif = [0u8; 1];
    assert_eq!(
        BgpNotification {
            error_code: 1,
            error_subcode: 1,
        }
        .encode_notification(&mut short_notif),
        Err(Errno::Enomem)
    );
}
