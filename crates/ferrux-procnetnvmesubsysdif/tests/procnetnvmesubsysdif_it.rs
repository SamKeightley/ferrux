use ferrux_procnetnvmesubsysdif::{MAX_ENTRIES, SubsysDifEntry, parse_subsys_dif_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() {
    let input = concat!(
        "\r\n",
        "SubNQN  Ctrl  NSID  PiType  MetaBytes  State\r\n",
        "\r\n",
        "nqn.2026-01.org.ferrux:subsys-a  10  1  type1  8   enabled\r\n",
        "nqn.2026-01.org.ferrux:subsys-a  10  2  type3  16  enabled\r\n",
        "   \r\n",
        "nqn.2026-01.org.ferrux:subsys-b  20  1  type2  64  error\r\n",
        "nqn.2026-01.org.ferrux:subsys-c  30  3  none   0   disabled\r\n",
        "\r\n",
    );

    let table = match parse_subsys_dif_table(input) {
        Ok(t) => t,
        Err(e) => panic!("expected valid table, got {e:?}"),
    };

    assert!(table.has_header());
    assert_eq!(table.len(), 4);
    assert!(!table.is_empty());

    assert_eq!(
        table.get(0),
        Some(&SubsysDifEntry {
            subnqn: "nqn.2026-01.org.ferrux:subsys-a",
            ctrl_id: 10,
            nsid: 1,
            pi_type: "type1",
            meta_bytes: 8,
            state: "enabled",
        })
    );
    assert_eq!(
        table
            .find_by_subnqn("nqn.2026-01.org.ferrux:subsys-a")
            .map(|e| e.nsid),
        Some(1)
    );
    assert_eq!(table.count_by_subnqn("nqn.2026-01.org.ferrux:subsys-a"), 2);
    assert_eq!(table.find_by_subnqn("nqn.missing"), None);
    assert_eq!(table.count_by_subnqn("nqn.missing"), 0);

    assert_eq!(table.find_by_ctrl_id(10).map(|e| e.meta_bytes), Some(8));
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(99), 0);

    assert_eq!(table.find_by_state("enabled").map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.count_by_state("enabled"), 2);
    assert_eq!(table.find_by_state("error").map(|e| e.meta_bytes), Some(64));
    assert_eq!(table.count_by_state("unknown"), 0);
}

#[test]
fn parses_headerless_and_empty_inputs() {
    let empty = match parse_subsys_dif_table("  \r\n\n\t\r\n") {
        Ok(t) => t,
        Err(e) => panic!("expected empty table, got {e:?}"),
    };
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let headerless = "nqn.2026-01.org.ferrux:subsys-z 5 2 type3 16 enabled\n";
    let table = match parse_subsys_dif_table(headerless) {
        Ok(t) => t,
        Err(e) => panic!("expected headerless table, got {e:?}"),
    };
    assert!(!table.has_header());
    assert_eq!(table.len(), 1);
    assert_eq!(table.find_by_ctrl_id(5).map(|e| e.state), Some("enabled"));
}

#[test]
fn enforces_exact_capacity_and_overflow() {
    let mut exact = String::from("SubNQN  Ctrl  NSID  PiType  MetaBytes  State\n");
    for idx in 0..MAX_ENTRIES {
        exact.push_str(&format!(
            "nqn.2026-01.org.ferrux:s{idx} {idx} 1 type1 8 enabled\n"
        ));
    }

    let table = match parse_subsys_dif_table(&exact) {
        Ok(t) => t,
        Err(e) => panic!("expected max-capacity table, got {e:?}"),
    };
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.count_by_state("enabled"), MAX_ENTRIES);

    let mut overflow = exact;
    overflow.push_str("nqn.2026-01.org.ferrux:s64 64 1 type1 8 enabled\n");
    assert_eq!(parse_subsys_dif_table(&overflow), Err(Errno::Eoverflow));
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        // Too few columns
        "nqn.a 1 1 type1 8\n",
        // Too many columns
        "nqn.a 1 1 type1 8 enabled extra\n",
        // Invalid ctrl_id
        "nqn.a abc 1 type1 8 enabled\n",
        // Negative nsid
        "nqn.a 1 -1 type1 8 enabled\n",
        // Invalid meta_bytes
        "nqn.a 1 1 type1 bytes enabled\n",
        // Signed prefix not allowed
        "nqn.a +1 1 type1 8 enabled\n",
        // Duplicate header
        "SubNQN Ctrl NSID PiType MetaBytes State\nSubNQN Ctrl NSID PiType MetaBytes State\n",
        // Misplaced header after row
        "nqn.a 1 1 type1 8 enabled\nSubNQN Ctrl NSID PiType MetaBytes State\n",
    ];

    for case in cases {
        assert_eq!(
            parse_subsys_dif_table(case),
            Err(Errno::Einval),
            "expected Einval for input: {case:?}"
        );
    }
}
