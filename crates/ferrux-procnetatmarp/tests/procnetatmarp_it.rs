use ferrux_procnetatmarp::{AtmArpTable, ParseError};

const SAMPLE: &str = "\
IPitf TypeEncp Flags IP address      ATM address
atm0  PVC      0001  10.0.0.1        0.0.32
atm0  SVC      0002  10.0.0.2        39.0001.0000
atm1  PVC      0001  10.1.0.1        0.0.32
";

#[test]
fn parses_sample_and_supports_lookups() {
    let parsed = AtmArpTable::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 3);
        assert_eq!(table.iter_by_ip_itf("atm0").count(), 2);
        assert_eq!(table.iter_by_atm_addr("0.0.32").count(), 2);
        assert_eq!(table.find_by_ip([10, 0, 0, 2]).map(|e| e.type_encp), Some("SVC"));
        assert_eq!(table.find_by_ip_itf("atm1").map(|e| e.ip_addr), Some([10, 1, 0, 1]));
        assert_eq!(table.find_by_atm_addr("39.0001.0000").map(|e| e.flags), Some(2));
        assert_eq!(table.find_by_ip([127, 0, 0, 1]), None);
    }
}

#[test]
fn rejects_column_mismatch_and_bad_hex() {
    let short = "\
IPitf TypeEncp Flags IP address      ATM address
atm0  PVC      0001
";
    assert_eq!(
        AtmArpTable::parse(short),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );

    let too_many = "\
IPitf TypeEncp Flags IP address      ATM address
atm0  PVC      0001  10.0.0.1        0.0.32 extra
";
    assert_eq!(
        AtmArpTable::parse(too_many),
        Err(ParseError::ColumnCountMismatch { line: 2 })
    );

    let bad_flags = "\
IPitf TypeEncp Flags IP address      ATM address
atm0  PVC      ZZZZ  10.0.0.1        0.0.32
";
    assert_eq!(
        AtmArpTable::parse(bad_flags),
        Err(ParseError::InvalidHex {
            line: 2,
            column: "flags",
        })
    );
}
