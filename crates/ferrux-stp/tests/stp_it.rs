use ferrux_stp::{
    BPDU_TYPE_CONFIG, BPDU_TYPE_RSTP, BPDU_TYPE_TCN, Bpdu, BridgeId, CONFIG_BPDU_LEN,
    RSTP_BPDU_LEN, RSTP_VERSION, STP_VERSION_CONFIG, TCN_BPDU_LEN, encode_bpdu, parse_bpdu,
};
use ferrux_types::Errno;

#[test]
fn bridge_id_round_trip() {
    let bid = BridgeId {
        priority: 0x8001,
        mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    };
    let raw = bid.to_bytes();
    assert_eq!(raw, [0x80, 0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert_eq!(BridgeId::from_bytes(raw), bid);
}

#[test]
fn config_rstp_and_tcn_bpdu_round_trips() {
    let root_id = BridgeId {
        priority: 0x1000,
        mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
    };
    let bridge_id = BridgeId {
        priority: 0x8000,
        mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02],
    };

    let config = Bpdu::Config {
        flags: 0x01,
        root_id,
        root_path_cost: 20_000,
        bridge_id,
        port_id: 0x8004,
        message_age: 256,
        max_age: 5120,
        hello_time: 512,
        forward_delay: 3840,
    };
    let mut buf = [0u8; RSTP_BPDU_LEN];
    assert_eq!(encode_bpdu(&config, &mut buf), Ok(CONFIG_BPDU_LEN));
    assert_eq!(parse_bpdu(&buf[..CONFIG_BPDU_LEN]), Ok(config));

    let rstp = Bpdu::Rstp {
        flags: 0x3C,
        root_id,
        root_path_cost: 40_000,
        bridge_id,
        port_id: 0x8008,
        message_age: 512,
        max_age: 5120,
        hello_time: 512,
        forward_delay: 3840,
        version1_length: 0,
    };
    assert_eq!(encode_bpdu(&rstp, &mut buf), Ok(RSTP_BPDU_LEN));
    assert_eq!(parse_bpdu(&buf), Ok(rstp));

    let tcn = Bpdu::Tcn;
    assert_eq!(encode_bpdu(&tcn, &mut buf), Ok(TCN_BPDU_LEN));
    assert_eq!(parse_bpdu(&buf[..TCN_BPDU_LEN]), Ok(tcn));
}

#[test]
fn validation_and_short_buffer_errors() {
    let bid = BridgeId {
        priority: 0x8000,
        mac: [0; 6],
    };
    let config = Bpdu::Config {
        flags: 0,
        root_id: bid,
        root_path_cost: 0,
        bridge_id: bid,
        port_id: 0,
        message_age: 0,
        max_age: 0,
        hello_time: 0,
        forward_delay: 0,
    };
    let rstp = Bpdu::Rstp {
        flags: 0,
        root_id: bid,
        root_path_cost: 0,
        bridge_id: bid,
        port_id: 0,
        message_age: 0,
        max_age: 0,
        hello_time: 0,
        forward_delay: 0,
        version1_length: 0,
    };

    // Short output buffers for encode_bpdu -> Errno::Enomem
    let mut short_tcn = [0u8; TCN_BPDU_LEN - 1];
    assert_eq!(encode_bpdu(&Bpdu::Tcn, &mut short_tcn), Err(Errno::Enomem));
    let mut short_cfg = [0u8; CONFIG_BPDU_LEN - 1];
    assert_eq!(encode_bpdu(&config, &mut short_cfg), Err(Errno::Enomem));
    let mut short_rstp = [0u8; RSTP_BPDU_LEN - 1];
    assert_eq!(encode_bpdu(&rstp, &mut short_rstp), Err(Errno::Enomem));

    // Short input buffers for parse_bpdu -> Errno::Einval
    assert_eq!(parse_bpdu(&[0, 0, 0]), Err(Errno::Einval));
    let mut raw_cfg = [0u8; CONFIG_BPDU_LEN - 1];
    raw_cfg[2] = STP_VERSION_CONFIG;
    raw_cfg[3] = BPDU_TYPE_CONFIG;
    assert_eq!(parse_bpdu(&raw_cfg), Err(Errno::Einval));

    let mut raw_rstp = [0u8; RSTP_BPDU_LEN - 1];
    raw_rstp[2] = RSTP_VERSION;
    raw_rstp[3] = BPDU_TYPE_RSTP;
    assert_eq!(parse_bpdu(&raw_rstp), Err(Errno::Einval));

    // Invalid protocol_id
    assert_eq!(
        parse_bpdu(&[0x00, 0x01, STP_VERSION_CONFIG, BPDU_TYPE_TCN]),
        Err(Errno::Einval)
    );
    // Invalid version/type combinations
    assert_eq!(
        parse_bpdu(&[0x00, 0x00, RSTP_VERSION, BPDU_TYPE_TCN]),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_bpdu(&[0x00, 0x00, 0x01, BPDU_TYPE_CONFIG]),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_bpdu(&[0x00, 0x00, STP_VERSION_CONFIG, BPDU_TYPE_RSTP]),
        Err(Errno::Einval)
    );
}
