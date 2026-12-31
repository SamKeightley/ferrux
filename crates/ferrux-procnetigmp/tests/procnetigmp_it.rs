use ferrux_procnetigmp::{
    IgmpDevice, IgmpGroup, IgmpRecord, ParseError, ProcNetIgmp, parse_device_line,
    parse_group_line,
};

#[test]
fn parses_devices_groups_ipv4_and_crlf() {
    let input = b"\
Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\r\n\
1\tlo        :     1      V3\r\n\
\t\t\t\t010000E0     1 0:00000000\t\t0\r\n\
2\teth0      :     1      V2\r\n\
\t\t\t\tFB0000E0     2 0:00000010\t\t1\r\n\
\r\n\
";
    let igmp = ProcNetIgmp::new(input);
    let mut it = igmp.iter();

    assert_eq!(
        it.next(),
        Some(Ok(IgmpRecord::Device(IgmpDevice {
            index: 1,
            device: b"lo",
            count: 1,
            querier: b"V3",
        })))
    );
    let g1 = it.next();
    assert_eq!(
        g1,
        Some(Ok(IgmpRecord::Group(IgmpGroup {
            device: b"lo",
            group_le: 0x0100_00E0,
            users: 1,
            timer: b"0:00000000",
            reporter: 0,
        })))
    );
    if let Some(Ok(IgmpRecord::Group(g))) = g1 {
        assert_eq!(g.group_octets(), [224, 0, 0, 1]);
    }

    assert_eq!(
        it.next(),
        Some(Ok(IgmpRecord::Device(IgmpDevice {
            index: 2,
            device: b"eth0",
            count: 1,
            querier: b"V2",
        })))
    );
    let g2 = it.next();
    if let Some(Ok(IgmpRecord::Group(g))) = g2 {
        assert_eq!(g.device, b"eth0");
        assert_eq!(g.group_octets(), [224, 0, 0, 251]);
        assert_eq!(g.users, 2);
        assert_eq!(g.timer, b"0:00000010");
        assert_eq!(g.reporter, 1);
    } else {
        assert!(matches!(g2, Some(Ok(IgmpRecord::Group(_)))));
    }

    assert_eq!(it.next(), None);
}

#[test]
fn rejects_malformed_lines() {
    assert_eq!(
        parse_device_line(b"1 lo 1 V3"),
        Err(ParseError::MissingColon)
    );
    assert_eq!(
        parse_device_line(b"1 lo : 1 V3 extra"),
        Err(ParseError::ExtraFields)
    );
    assert_eq!(
        parse_group_line(b"0100E0 1 0:0 0", b"lo"),
        Err(ParseError::InvalidGroupHex)
    );
    assert_eq!(
        parse_group_line(b"010000E0 1 0000 0", b"lo"),
        Err(ParseError::InvalidTimer)
    );
    assert_eq!(
        parse_group_line(b"010000E0 bad 0:0 0", b"lo"),
        Err(ParseError::InvalidDecimal)
    );
    let orphan = ProcNetIgmp::new(b"header\n\t010000E0 1 0:0 0\n");
    assert_eq!(
        orphan.iter().next(),
        Some(Err(ParseError::GroupWithoutDevice))
    );
}
