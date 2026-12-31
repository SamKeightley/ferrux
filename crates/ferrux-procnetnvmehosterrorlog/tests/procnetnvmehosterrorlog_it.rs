use ferrux_procnetnvmehosterrorlog::{
    MAX_ENTRIES, NvmeHostErrorLogEntry, NvmeHostErrorLogTable,
};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "HostNQN  Ctrl  ErrorCount  SqId  CmdId  Status\r\n",
        "nqn.2024-01.org.example:host0  10  1  1  42  0x0002\r\n",
        "\r\n",
        "nqn.2024-01.org.example:host1  11  2  2  99  invalid_field\r\n",
        "nqn.2024-01.org.example:host2  12  3  0  7   aborted\r\n",
    );

    let table = NvmeHostErrorLogTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmeHostErrorLogEntry {
                hostnqn: "nqn.2024-01.org.example:host0",
                ctrl_id: 10,
                error_count: 1,
                sq_id: 1,
                cmd_id: 42,
                status_field: "0x0002",
            },
            NvmeHostErrorLogEntry {
                hostnqn: "nqn.2024-01.org.example:host1",
                ctrl_id: 11,
                error_count: 2,
                sq_id: 2,
                cmd_id: 99,
                status_field: "invalid_field",
            },
            NvmeHostErrorLogEntry {
                hostnqn: "nqn.2024-01.org.example:host2",
                ctrl_id: 12,
                error_count: 3,
                sq_id: 0,
                cmd_id: 7,
                status_field: "aborted",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeHostErrorLogTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only =
        NvmeHostErrorLogTable::parse("HostNQN  Ctrl  ErrorCount  SqId  CmdId  Status\n")
            .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmeHostErrorLogTable::parse("nqn.host0 7 12 1 55 0x4004\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_ctrl_id(7).map(|e| e.cmd_id), Some(55));
}

#[test]
fn lookups_and_counts_by_hostnqn_ctrl_id_and_status_field() {
    let input = concat!(
        "HostNQN  Ctrl  ErrorCount  SqId  CmdId  Status\n",
        "nqn.a  10  1  1  10  0x0002\n",
        "nqn.a  11  2  2  11  aborted\n",
        "nqn.b  10  3  1  12  0x0002\n",
    );

    let table = NvmeHostErrorLogTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_hostnqn("nqn.a").map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.find_by_hostnqn("nqn.missing"), None);
    assert_eq!(table.count_by_hostnqn("nqn.a"), 2);
    assert_eq!(table.count_by_hostnqn("nqn.b"), 1);

    assert_eq!(
        table.find_by_ctrl_id(11).map(|e| e.status_field),
        Some("aborted")
    );
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);

    assert_eq!(
        table.find_by_status_field("0x0002").map(|e| e.hostnqn),
        Some("nqn.a")
    );
    assert_eq!(table.find_by_status_field("missing"), None);
    assert_eq!(table.count_by_status_field("0x0002"), 2);
    assert_eq!(table.count_by_status_field("aborted"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "HostNQN  Ctrl  ErrorCount  SqId  CmdId  Status\n",
        "HostNQN  Ctrl  ErrorCount  SqId  CmdId  Status\n",
    );
    assert_eq!(NvmeHostErrorLogTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "nqn.a  10  1  1  10  0x0002\n",
        "HostNQN  Ctrl  ErrorCount  SqId  CmdId  Status\n",
    );
    assert_eq!(NvmeHostErrorLogTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "nqn.a 10 1 1 10\n",
        "nqn.a 10 1 1 10 0x0002 extra\n",
        "nqn.a -1 1 1 10 0x0002\n",
        "nqn.a +1 1 1 10 0x0002\n",
        "nqn.a 70000 1 1 10 0x0002\n",
        "nqn.a 10 -1 1 10 0x0002\n",
        "nqn.a 10 999999999999999999999 1 10 0x0002\n",
        "nqn.a 10 1 70000 10 0x0002\n",
        "nqn.a 10 1 1 70000 0x0002\n",
        "nqn.a 10 1 1 nope 0x0002\n",
    ];

    for case in cases {
        assert_eq!(
            NvmeHostErrorLogTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("nqn.{i} {i} {i} 1 {i} 0x0002\n"));
    }

    let table = NvmeHostErrorLogTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_hostnqn(&format!("nqn.{}", MAX_ENTRIES - 1))
            .map(|e| e.status_field),
        Some("0x0002")
    );

    let mut overflow = exact;
    overflow.push_str("nqn.64 64 64 1 64 0x0002\n");
    assert_eq!(
        NvmeHostErrorLogTable::parse(&overflow),
        Err(Errno::Eoverflow)
    );
}
