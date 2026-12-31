use ferrux_procnetnvmectrldif::{CtrlDifEntry, MAX_ENTRIES, parse_ctrl_dif_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() {
    let input = concat!(
        "\r\n",
        "Ctrl  NSID  PiType  MetaBytes  PiLoc  State\r\n",
        "\r\n",
        "10  1  type1  8   first  enabled\r\n",
        "10  2  type3  16  last   enabled\r\n",
        "   \r\n",
        "20  1  type2  64  first  error\r\n",
        "30  3  none   0   none   disabled\r\n",
        "\r\n",
    );

    let table = match parse_ctrl_dif_table(input) {
        Ok(t) => t,
        Err(e) => panic!("expected valid table, got {e:?}"),
    };

    assert!(table.has_header());
    assert_eq!(table.len(), 4);
    assert!(!table.is_empty());

    assert_eq!(
        table.get(0),
        Some(&CtrlDifEntry {
            ctrl_id: 10,
            nsid: 1,
            pi_type: "type1",
            meta_bytes: 8,
            pi_loc: "first",
            state: "enabled",
        })
    );
    assert_eq!(table.find_by_ctrl_id(10).map(|e| e.nsid), Some(1));
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(99), 0);

    assert_eq!(table.find_by_nsid(1).map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.count_by_nsid(1), 2);
    assert_eq!(table.find_by_nsid(3).map(|e| e.pi_loc), Some("none"));
    assert_eq!(table.count_by_nsid(99), 0);

    assert_eq!(table.find_by_state("enabled").map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.count_by_state("enabled"), 2);
    assert_eq!(table.find_by_state("error").map(|e| e.meta_bytes), Some(64));
    assert_eq!(table.count_by_state("unknown"), 0);
}

#[test]
fn parses_headerless_and_empty_inputs() {
    let empty = match parse_ctrl_dif_table("  \r\n\n\t\r\n") {
        Ok(t) => t,
        Err(e) => panic!("expected empty table, got {e:?}"),
    };
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let headerless = "5 2 type3 16 last enabled\n";
    let table = match parse_ctrl_dif_table(headerless) {
        Ok(t) => t,
        Err(e) => panic!("expected headerless table, got {e:?}"),
    };
    assert!(!table.has_header());
    assert_eq!(table.len(), 1);
    assert_eq!(table.find_by_ctrl_id(5).map(|e| e.pi_loc), Some("last"));
}

#[test]
fn enforces_exact_capacity_and_overflow() {
    let mut exact = String::from("Ctrl  NSID  PiType  MetaBytes  PiLoc  State\n");
    for idx in 0..MAX_ENTRIES {
        exact.push_str(&format!("{idx} 1 type1 8 first enabled\n"));
    }

    let table = match parse_ctrl_dif_table(&exact) {
        Ok(t) => t,
        Err(e) => panic!("expected max-capacity table, got {e:?}"),
    };
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.count_by_state("enabled"), MAX_ENTRIES);

    let mut overflow = exact;
    overflow.push_str("64 1 type1 8 first enabled\n");
    assert_eq!(parse_ctrl_dif_table(&overflow), Err(Errno::Eoverflow));
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        // Too few columns
        "1 1 type1 8 first\n",
        // Too many columns
        "1 1 type1 8 first enabled extra\n",
        // Invalid ctrl_id
        "abc 1 type1 8 first enabled\n",
        // Negative nsid
        "1 -1 type1 8 first enabled\n",
        // Invalid meta_bytes
        "1 1 type1 bytes first enabled\n",
        // Signed prefix not allowed
        "+1 1 type1 8 first enabled\n",
        // Duplicate header
        "Ctrl NSID PiType MetaBytes PiLoc State\nCtrl NSID PiType MetaBytes PiLoc State\n",
        // Misplaced header after row
        "1 1 type1 8 first enabled\nCtrl NSID PiType MetaBytes PiLoc State\n",
    ];

    for case in cases {
        assert_eq!(
            parse_ctrl_dif_table(case),
            Err(Errno::Einval),
            "expected Einval for input: {case:?}"
        );
    }
}
