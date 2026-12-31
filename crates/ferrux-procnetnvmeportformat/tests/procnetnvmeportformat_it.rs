use ferrux_procnetnvmeportformat::{MAX_ENTRIES, NvmePortFormatEntry, NvmePortFormatTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "Port  Nsid  LBAF  SecureErase  ProgressPct  State\r\n",
        "1  1  0  crypto  100  completed\r\n",
        "\r\n",
        "2  2  1  user_data  55  active\r\n",
        "3  3  2  none  0  failed\r\n",
    );

    let table = NvmePortFormatTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmePortFormatEntry {
                port_id: 1,
                nsid: 1,
                lbaf: 0,
                secure_erase: "crypto",
                progress_pct: 100,
                state: "completed",
            },
            NvmePortFormatEntry {
                port_id: 2,
                nsid: 2,
                lbaf: 1,
                secure_erase: "user_data",
                progress_pct: 55,
                state: "active",
            },
            NvmePortFormatEntry {
                port_id: 3,
                nsid: 3,
                lbaf: 2,
                secure_erase: "none",
                progress_pct: 0,
                state: "failed",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmePortFormatTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only =
        NvmePortFormatTable::parse("Port  Nsid  LBAF  SecureErase  ProgressPct  State\n")
            .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmePortFormatTable::parse("4 7 3 crypto 75 active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_port_id(4).map(|e| e.lbaf), Some(3));
}

#[test]
fn lookups_and_counts_by_port_id_nsid_and_state() {
    let input = concat!(
        "Port  Nsid  LBAF  SecureErase  ProgressPct  State\n",
        "1  1  0  crypto     100  completed\n",
        "1  2  1  user_data  50   active\n",
        "2  1  0  none       100  completed\n",
    );

    let table = NvmePortFormatTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_port_id(1).map(|e| e.nsid), Some(1));
    assert_eq!(table.find_by_port_id(99), None);
    assert_eq!(table.count_by_port_id(1), 2);
    assert_eq!(table.count_by_port_id(2), 1);

    assert_eq!(table.find_by_nsid(2).map(|e| e.state), Some("active"));
    assert_eq!(table.find_by_nsid(99), None);
    assert_eq!(table.count_by_nsid(1), 2);
    assert_eq!(table.count_by_nsid(2), 1);

    assert_eq!(table.find_by_state("completed").map(|e| e.port_id), Some(1));
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("completed"), 2);
    assert_eq!(table.count_by_state("active"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "Port  Nsid  LBAF  SecureErase  ProgressPct  State\n",
        "Port  Nsid  LBAF  SecureErase  ProgressPct  State\n",
    );
    assert_eq!(NvmePortFormatTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "1  1  0  crypto  100  completed\n",
        "Port  Nsid  LBAF  SecureErase  ProgressPct  State\n",
    );
    assert_eq!(NvmePortFormatTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "1 1 0 crypto 50\n",
        "1 1 0 crypto 50 active extra\n",
        "-1 1 0 crypto 50 active\n",
        "+1 1 0 crypto 50 active\n",
        "70000 1 0 crypto 50 active\n",
        "1 4294967296 0 crypto 50 active\n",
        "1 1 256 crypto 50 active\n",
        "1 1 0 crypto 101 active\n",
        "1 1 0 crypto 256 active\n",
        "nope 1 0 crypto 50 active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmePortFormatTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} {i} 0 none 100 completed\n"));
    }

    let table = NvmePortFormatTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table.find_by_nsid((MAX_ENTRIES - 1) as u32).map(|e| e.state),
        Some("completed")
    );

    let mut overflow = exact;
    overflow.push_str("64 64 0 none 100 completed\n");
    assert_eq!(NvmePortFormatTable::parse(&overflow), Err(Errno::Eoverflow));
}
