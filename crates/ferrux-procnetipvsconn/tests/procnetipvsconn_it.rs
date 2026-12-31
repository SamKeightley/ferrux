use ferrux_procnetipvsconn::{IpVsConnTable, ParseError};

const IPVS_CONN_CRLF: &str = "\r\nPro FromIP   FPrt ToIP     TPrt DestIP   DPrt State       Expires PEName PEData\r\n\r\nTCP 0A010203 D431 CB007101 01BB 0A010204 01BB ESTABLISHED     300\r\nTCP 0A010205 D432 CB007101 01BB 0A010206 01BB TIME_WAIT        15 pe1\r\n\r\n";

#[test]
fn parses_crlf_and_blank_lines_with_lookups() {
    let parsed = IpVsConnTable::parse(IPVS_CONN_CRLF);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 2);
        assert_eq!(table.find_by_protocol("TCP").count(), 2);
        assert_eq!(table.find_by_dest_port(443).count(), 2);
        assert_eq!(table.find_by_state("ESTABLISHED").count(), 1);
        let tw = table.find_by_state("TIME_WAIT").next();
        assert!(tw.is_some());
        if let Some(c) = tw {
            assert_eq!(c.from_ip_octets(), [10, 1, 2, 5]);
            assert_eq!(c.to_ip_octets(), [203, 0, 113, 1]);
            assert_eq!(c.dest_ip_octets(), [10, 1, 2, 6]);
            assert_eq!(c.expires, 15);
            assert_eq!(c.pe_name, Some("pe1"));
            assert_eq!(c.pe_data, None);
        }
    }
}

#[test]
fn rejects_bad_port_hex_and_extra_fields() {
    let hdr = "Pro FromIP FPrt ToIP TPrt DestIP DPrt State Expires PEName PEData\n";
    let bad_port = "TCP C0A8010A 1F9 C0A80101 0050 C0A80102 0050 ESTABLISHED 900\n";
    assert_eq!(
        IpVsConnTable::parse(&[hdr, bad_port].concat()),
        Err(ParseError::InvalidHex { row: 1, column: 2 })
    );

    let extra = "TCP C0A8010A 1F90 C0A80101 0050 C0A80102 0050 ESTABLISHED 900 a b c\n";
    assert_eq!(
        IpVsConnTable::parse(&[hdr, extra].concat()),
        Err(ParseError::MalformedRow { row: 1, fields: 12 })
    );
}
