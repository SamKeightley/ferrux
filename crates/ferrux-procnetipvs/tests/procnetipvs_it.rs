use ferrux_procnetipvs::{IpVsDestination, IpVsTable, ParseError};

const IPVS_CRLF: &str = "\r\nIP Virtual Server version 1.2.1 (size=4096)\r\nProt LocalAddress:Port Scheduler Flags\r\n  -> RemoteAddress:Port Forward Weight ActiveConn InActConn\r\n\r\nTCP  CB00710A:01BB wrr\r\n  -> 0A010101:01BB      Tunnel  5      12         3\r\n\r\n";

#[test]
fn parses_crlf_and_blank_lines_with_lookups() {
    let parsed = IpVsTable::parse(IPVS_CRLF);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(
            table.version_line(),
            "IP Virtual Server version 1.2.1 (size=4096)"
        );
        assert_eq!(table.find_by_protocol("TCP").count(), 1);
        let svc = table.find_service("TCP", 443);
        assert!(svc.is_some());
        if let Some(s) = svc {
            assert_eq!(s.address_octets(), [203, 0, 113, 10]);
            assert_eq!(s.scheduler, "wrr");
            let mut dests = s.destinations();
            assert_eq!(
                dests.next(),
                Some(IpVsDestination {
                    address: 0x0a01_0101,
                    port: 443,
                    forward: "Tunnel",
                    weight: 5,
                    active_conn: 12,
                    inact_conn: 3,
                })
            );
            assert_eq!(dests.next(), None);
        }
    }
}

#[test]
fn rejects_bad_header_line_and_bad_port_hex() {
    let bad_h2 = "IP Virtual Server version 1.2.1 (size=4096)\nBad Header\n-> RemoteAddress:Port Forward Weight ActiveConn InActConn\n";
    assert_eq!(
        IpVsTable::parse(bad_h2),
        Err(ParseError::MalformedHeader { line: 2 })
    );

    let hdr = "IP Virtual Server version 1.2.1 (size=4096)\nProt LocalAddress:Port Scheduler Flags\n-> RemoteAddress:Port Forward Weight ActiveConn InActConn\n";
    assert_eq!(
        IpVsTable::parse(&[hdr, "TCP CB00710A:01B wrr\n"].concat()),
        Err(ParseError::InvalidHex { row: 1 })
    );
}
