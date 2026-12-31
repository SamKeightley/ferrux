use ferrux_procnetcmtp::{CmtpTable, ParseError};

const SAMPLE: &str = "\
AA:BB:CC:DD:EE:FF 1 4 00000001 capi0
11:22:33:44:55:66 2 1 00000002 capi1
AA:BB:CC:DD:EE:FF 3 4 00000000 capi2
";

#[test]
fn parses_sample_and_supports_lookups() {
    let parsed = CmtpTable::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        let addr_a = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let addr_b = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

        assert_eq!(table.len(), 3);
        assert_eq!(table.iter_by_dst_addr(addr_a).count(), 2);
        assert_eq!(table.find_by_dst_addr(addr_b).map(|e| e.name), Some("capi1"));
        assert_eq!(table.find_by_num(3).map(|e| e.name), Some("capi2"));
        assert_eq!(table.find_by_name("capi0").map(|e| e.flags), Some(1));
        assert_eq!(table.find_by_num(99), None);
    }
}

#[test]
fn rejects_column_mismatch_and_bad_integer() {
    let short = "AA:BB:CC:DD:EE:FF 1 4\n";
    assert_eq!(
        CmtpTable::parse(short),
        Err(ParseError::ColumnCountMismatch { line: 1 })
    );

    let too_many = "AA:BB:CC:DD:EE:FF 1 4 0 capi0 extra\n";
    assert_eq!(
        CmtpTable::parse(too_many),
        Err(ParseError::ColumnCountMismatch { line: 1 })
    );

    let bad_num = "AA:BB:CC:DD:EE:FF abc 4 0 capi0\n";
    assert_eq!(
        CmtpTable::parse(bad_num),
        Err(ParseError::InvalidInteger {
            line: 1,
            column: "num",
        })
    );
}