use ferrux_procnetip6mrvif::{Ip6MrVifTable, ParseError};

const SAMPLE: &str = "\
Interface      BytesIn  PktsIn  BytesOut PktsOut Flags
 0 eth0           1000      10     2000      20 00000
 1 eth1            500       5     1500      15 00004
 2 pim6reg         250       2      750       7 0000A
";

#[test]
fn parses_sample_and_computes_totals() {
    let parsed = Ip6MrVifTable::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 3);
        assert_eq!(table.total_bytes_in(), 1750);
        assert_eq!(table.total_pkts_in(), 17);
        assert_eq!(table.total_bytes_out(), 4250);
        assert_eq!(table.total_pkts_out(), 42);
        assert_eq!(table.find_by_name("eth1").map(|e| e.mif_index), Some(1));
        assert_eq!(table.find_by_mif_index(2).map(|e| e.flags), Some(0x0a));
        assert_eq!(table.find_by_name("missing"), None);
    }
}

#[test]
fn rejects_extra_column_and_bad_integer() {
    let extra = "Interface BytesIn PktsIn BytesOut PktsOut Flags\n0 eth0 1 2 3 4 0 extra\n";
    assert_eq!(
        Ip6MrVifTable::parse(extra),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );

    let bad_pkts = "Interface BytesIn PktsIn BytesOut PktsOut Flags\n0 eth0 1 bad 3 4 0\n";
    assert_eq!(
        Ip6MrVifTable::parse(bad_pkts),
        Err(ParseError::InvalidInteger {
            line: 2,
            column: "PktsIn",
        })
    );
}
