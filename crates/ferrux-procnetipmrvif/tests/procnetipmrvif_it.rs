use ferrux_procnetipmrvif::{IpMrVifTable, ParseError};

const VIF_CRLF: &str = "\r\nInterface      BytesIn  PktsIn  BytesOut PktsOut Flags Local    Remote\r\n\r\n 0 lo                0       0         0       0 00000 0100007F 00000000\r\n 2 gre0           4096      40      8192      80 00004 0A010203 0A010204\r\n\r\n";

#[test]
fn parses_crlf_and_blank_lines_with_totals_and_lookups() {
    let parsed = IpMrVifTable::parse(VIF_CRLF);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 2);
        assert_eq!(table.total_bytes_in(), 4096);
        assert_eq!(table.total_pkts_in(), 40);
        assert_eq!(table.total_bytes_out(), 8192);
        assert_eq!(table.total_pkts_out(), 80);

        let lo = table.find_by_name("lo");
        assert_eq!(lo.map(|v| v.local_addr_le_octets()), Some([127, 0, 0, 1]));

        let gre = table.find_by_index(2);
        assert_eq!(gre.map(|v| v.flags), Some(4));
        assert_eq!(gre.map(|v| v.remote_addr_be_octets()), Some([10, 1, 2, 4]));
    }
}

#[test]
fn rejects_bad_flags_and_bad_bytes() {
    let hdr = "Interface BytesIn PktsIn BytesOut PktsOut Flags Local Remote\n";
    assert_eq!(
        IpMrVifTable::parse(&[hdr, "0 eth0 1 2 3 4 zzz 0101A8C0 00000000\n"].concat()),
        Err(ParseError::InvalidHex { row: 1, column: 6 })
    );
    assert_eq!(
        IpMrVifTable::parse(&[hdr, "0 eth0 nope 2 3 4 00000 0101A8C0 00000000\n"].concat()),
        Err(ParseError::InvalidInteger { row: 1, column: 2 })
    );
}
