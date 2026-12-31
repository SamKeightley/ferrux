use ferrux_procnetl2cap::{L2capTable, ParseError};

const SAMPLE: &str = "\
0000000000000001 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1 1 64 65 672 672 1 00000001
0000000000000002 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 4 3 66 67 1024 1024 2 00000004 3
0000000000000003 00:11:22:33:44:55 11:22:33:44:55:66 4 3 68 69 512 512 1 00000000 0 1
";

#[test]
fn parses_sample_and_supports_lookups() {
    let parsed = L2capTable::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        let dst_a = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let dst_b = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

        assert_eq!(table.len(), 3);
        assert_eq!(table.iter_by_psm(3).count(), 2);
        assert_eq!(table.iter_by_dst_addr(dst_a).count(), 2);
        assert_eq!(table.find_by_dst_addr(dst_b).map(|e| e.scid), Some(68));
        assert_eq!(table.find_by_scid(66).map(|e| e.mode), Some(Some(3)));
        assert_eq!(table.find_by_scid(64).map(|e| e.mode), Some(None));
        assert_eq!(table.find_by_scid(68).map(|e| e.chan_state), Some(Some(1)));
        assert_eq!(table.find_by_scid(999), None);
    }
}

#[test]
fn rejects_column_mismatch_and_bad_integer() {
    let short = "1 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1 3\n";
    assert_eq!(
        L2capTable::parse(short),
        Err(ParseError::ColumnCountMismatch { line: 1 })
    );

    let too_many = "1 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1 3 64 65 672 672 2 0 1 2 3\n";
    assert_eq!(
        L2capTable::parse(too_many),
        Err(ParseError::ColumnCountMismatch { line: 1 })
    );

    let bad_psm = "1 00:11:22:33:44:55 AA:BB:CC:DD:EE:FF 1 abc 64 65 672 672 2 0\n";
    assert_eq!(
        L2capTable::parse(bad_psm),
        Err(ParseError::InvalidInteger {
            line: 1,
            column: "psm",
        })
    );
}