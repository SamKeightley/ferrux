use ferrux_procnetroute::{ParseError, ProcNetRoute, parse_row};

#[test]
fn parses_routes_ipv4_flags_and_lookups() {
    let input = b"\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\r\n\
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\r\n\
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t1500\t0\t0\r\n\
\r\n\
";
    let table = ProcNetRoute::new(input);
    let default = table.default_route();
    assert!(default.is_some());
    if let Some(r) = default {
        assert_eq!(r.iface, b"eth0");
        assert!(r.is_up());
        assert!(r.is_gateway());
        assert!(r.is_default());
        assert_eq!(r.destination_octets(), [0, 0, 0, 0]);
        assert_eq!(r.gateway_octets(), [192, 168, 1, 1]);
        assert_eq!(r.mask_octets(), [0, 0, 0, 0]);
        assert_eq!(r.metric, 100);
    }

    let wlan = table.find_by_iface(b"wlan0");
    assert!(wlan.is_some());
    if let Some(r) = wlan {
        assert!(r.is_up());
        assert!(!r.is_gateway());
        assert!(!r.is_default());
        assert_eq!(r.destination_octets(), [192, 168, 1, 0]);
        assert_eq!(r.gateway_octets(), [0, 0, 0, 0]);
        assert_eq!(r.mask_octets(), [255, 255, 255, 0]);
        assert_eq!(r.metric, 600);
        assert_eq!(r.mtu, 1500);
    }

    assert_eq!(table.find_by_iface(b"tun0"), None);
}

#[test]
fn rejects_malformed_rows() {
    assert_eq!(
        parse_row(b"eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0"),
        Err(ParseError::MissingField)
    );
    assert_eq!(
        parse_row(b"eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0 extra"),
        Err(ParseError::ExtraFields)
    );
    assert_eq!(
        parse_row(b"eth0 ZZZZ0000 0101A8C0 0003 0 0 100 00000000 0 0 0"),
        Err(ParseError::InvalidHex)
    );
    assert_eq!(
        parse_row(b"eth0 00000000 0101A8C0 0003 0 0 bad 00000000 0 0 0"),
        Err(ParseError::InvalidDecimal)
    );
}
