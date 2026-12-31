use ferrux_procnetnvmectrltelemetry::{
    MAX_ENTRIES, NvmeCtrlTelemetryEntry, NvmeCtrlTelemetryTable,
};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "  \r\n",
        "Ctrl  LogId  Gen  AreaBytes  Errors  State\r\n",
        "10    7      42   65536      0       ready\r\n",
        "\r\n",
        "11    8      43   131072     3       capturing\r\n",
        "   \n",
    );

    let table = NvmeCtrlTelemetryTable::parse(input).expect("valid table");
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());

    assert_eq!(
        table.get(0),
        Some(&NvmeCtrlTelemetryEntry {
            ctrl_id: 10,
            log_id: 7,
            generation: 42,
            area_bytes: 65_536,
            errors: 0,
            state: "ready",
        })
    );
    assert_eq!(
        table.get(1),
        Some(&NvmeCtrlTelemetryEntry {
            ctrl_id: 11,
            log_id: 8,
            generation: 43,
            area_bytes: 131_072,
            errors: 3,
            state: "capturing",
        })
    );
    assert_eq!(table.get(2), None);
    assert_eq!(table.iter().count(), 2);
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeCtrlTelemetryTable::parse(" \r\n\n\t ").expect("empty ok");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);

    let header_only =
        NvmeCtrlTelemetryTable::parse("ctrl logid gen areabytes errors state\n").expect("header ok");
    assert!(header_only.is_empty());

    let no_header = "20 9 100 4096 1 idle\n21 7 101 8192 5 error\n";
    let table = NvmeCtrlTelemetryTable::parse(no_header).expect("headerless ok");
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0).map(|e| e.ctrl_id), Some(20));
    assert_eq!(table.get(1).map(|e| e.errors), Some(5));
}

#[test]
fn lookups_and_counts_by_ctrl_id_log_id_and_state() {
    let input = concat!(
        "Ctrl  LogId  Gen  AreaBytes  Errors  State\n",
        "10    7      1    1024       0       ready\n",
        "10    8      2    2048       1       capturing\n",
        "11    7      3    4096       0       ready\n",
        "12    7      4    8192       2       idle\n",
    );

    let table = NvmeCtrlTelemetryTable::parse(input).expect("valid table");

    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.find_by_ctrl_id(10).map(|e| e.log_id), Some(7));
    assert_eq!(table.find_by_ctrl_id(99), None);

    assert_eq!(table.count_by_log_id(7), 3);
    assert_eq!(table.count_by_log_id(8), 1);
    assert_eq!(table.count_by_log_id(42), 0);
    assert_eq!(table.find_by_log_id(8).map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.find_by_log_id(42), None);

    assert_eq!(table.count_by_state("ready"), 2);
    assert_eq!(table.count_by_state("capturing"), 1);
    assert_eq!(table.count_by_state("missing"), 0);
    assert_eq!(table.find_by_state("ready").map(|e| e.generation), Some(1));
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let duplicate = concat!(
        "Ctrl  LogId  Gen  AreaBytes  Errors  State\n",
        "Ctrl  LogId  Gen  AreaBytes  Errors  State\n",
        "10    7      1    1024       0       ready\n",
    );
    assert_eq!(
        NvmeCtrlTelemetryTable::parse(duplicate),
        Err(Errno::Einval)
    );

    let misplaced = concat!(
        "10    7      1    1024       0       ready\n",
        "Ctrl  LogId  Gen  AreaBytes  Errors  State\n",
    );
    assert_eq!(
        NvmeCtrlTelemetryTable::parse(misplaced),
        Err(Errno::Einval)
    );
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let bad_rows = [
        "10 7 1 1024 0",
        "10 7 1 1024 0 ready extra",
        "ctrlX 7 1 1024 0 ready",
        "10 256 1 1024 0 ready",
        "10 7 -1 1024 0 ready",
        "10 7 1 nope 0 ready",
        "10 7 1 1024 bad ready",
        "65536 7 1 1024 0 ready",
    ];

    for row in bad_rows {
        assert_eq!(
            NvmeCtrlTelemetryTable::parse(row),
            Err(Errno::Einval),
            "expected Einval for row: {row}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} 7 {i} 4096 0 ready\n"));
    }

    let table = NvmeCtrlTelemetryTable::parse(&exact).expect("exact capacity ok");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.get(MAX_ENTRIES - 1).map(|e| e.ctrl_id), Some(63));

    let mut overflow = exact;
    overflow.push_str("64 7 64 4096 0 ready\n");
    assert_eq!(
        NvmeCtrlTelemetryTable::parse(&overflow),
        Err(Errno::Eoverflow)
    );
}
