use ferrux_procnetsco::{ParseError, ScoTable};

const SAMPLE: &str = "\
0000000000000001 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1
0000000000000002 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 4 00000002 60
0000000000000003 11:22:33:44:55:66 AA:BB:CC:DD:EE:00 4 00000000 64 0060
";

#[test]
fn parses_sample_and_supports_lookups() {
    let parsed = ScoTable::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        let src_a = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let src_b = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let dst_b = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x00];

        assert_eq!(table.len(), 3);
        assert_eq!(table.iter_by_state(4).count(), 2);
        assert_eq!(table.iter_by_src_addr(src_a).count(), 2);
        assert_eq!(table.find_by_src_addr(src_b).map(|e| e.voice), Some(Some(0x0060)));
        assert_eq!(table.find_by_dst_addr(dst_b).map(|e| e.mtu), Some(Some(64)));
        assert_eq!(table.find_by_state(1).map(|e| e.flags), Some(None));
        assert_eq!(table.iter_by_dst_addr([0; 6]).count(), 0);
    }
}

#[test]
fn rejects_column_mismatch_and_bad_integer() {
    let short = "1 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF\n";
    assert_eq!(
        ScoTable::parse(short),
        Err(ParseError::ColumnCountMismatch { line: 1 })
    );

    let too_many = "1 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1 0 64 0060 extra\n";
    assert_eq!(
        ScoTable::parse(too_many),
        Err(ParseError::ColumnCountMismatch { line: 1 })
    );

    let bad_state = "1 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF abc\n";
    assert_eq!(
        ScoTable::parse(bad_state),
        Err(ParseError::InvalidInteger {
            line: 1,
            column: "state",
        })
    );
}
