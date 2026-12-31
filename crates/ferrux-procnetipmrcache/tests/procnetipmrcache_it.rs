use ferrux_procnetipmrcache::{IpMrCacheTable, Oif, ParseError};

const CACHE_CRLF: &str = "\r\nGroup    Origin   Iif     Pkts    Bytes    Wrong Oifs\r\n\r\n010200E0 0A010203 -1        5      512        0 3:8\r\n010200E0 0A010204 1        15     1536        4\r\n\r\n";

#[test]
fn parses_crlf_and_blank_lines_with_lookups_and_totals() {
    let parsed = IpMrCacheTable::parse(CACHE_CRLF);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 2);
        assert_eq!(table.total_pkts(), 20);
        assert_eq!(table.total_bytes(), 2048);
        assert_eq!(table.total_wrong(), 4);
        assert_eq!(table.find_by_group(0x0102_00e0).count(), 2);

        let e0 = table.find_by_origin(0x0a01_0203).next();
        assert!(e0.is_some());
        if let Some(entry) = e0 {
            assert_eq!(entry.group_be_octets(), [1, 2, 0, 224]);
            assert_eq!(entry.origin_be_octets(), [10, 1, 2, 3]);
            assert_eq!(entry.iif, -1);
            assert_eq!(entry.oifs().next(), Some(Oif { vif: 3, ttl: 8 }));
        }
    }
}

#[test]
fn rejects_bad_oif_ttl_and_bad_origin_hex() {
    let hdr = "Group Origin Iif Pkts Bytes Wrong Oifs\n";
    assert_eq!(
        IpMrCacheTable::parse(&[hdr, "010200E0 0A010203 0 1 2 3 1:999\n"].concat()),
        Err(ParseError::InvalidInteger { row: 1, column: 6 })
    );
    assert_eq!(
        IpMrCacheTable::parse(&[hdr, "010200E0 ZZZZZZZZ 0 1 2 3\n"].concat()),
        Err(ParseError::InvalidHex { row: 1, column: 1 })
    );
}
