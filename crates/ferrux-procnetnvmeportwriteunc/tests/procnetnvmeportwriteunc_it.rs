use ferrux_procnetnvmeportwriteunc::{MAX_ENTRIES, NvmePortWriteUncEntry, NvmePortWriteUncTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "Port  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\r\n",
        "1  10  120  960  0  active\r\n",
        "\r\n",
        "2  11  45  360  2  degraded\r\n",
        "3  12  0  0  0  disabled\r\n",
    );

    let table = NvmePortWriteUncTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmePortWriteUncEntry {
                port_id: 1,
                nsid: 10,
                write_unc_ops: 120,
                poisoned_blocks: 960,
                errors: 0,
                state: "active",
            },
            NvmePortWriteUncEntry {
                port_id: 2,
                nsid: 11,
                write_unc_ops: 45,
                poisoned_blocks: 360,
                errors: 2,
                state: "degraded",
            },
            NvmePortWriteUncEntry {
                port_id: 3,
                nsid: 12,
                write_unc_ops: 0,
                poisoned_blocks: 0,
                errors: 0,
                state: "disabled",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmePortWriteUncTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only =
        NvmePortWriteUncTable::parse("Port  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\n")
            .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmePortWriteUncTable::parse("4 7 15 120 1 active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_port_id(4).map(|e| e.nsid), Some(7));
}

#[test]
fn lookups_and_counts_by_port_id_nsid_and_state() {
    let input = concat!(
        "Port  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\n",
        "1  10  100  800  0  active\n",
        "1  11  80  640  3  degraded\n",
        "2  10  120  960  0  active\n",
    );

    let table = NvmePortWriteUncTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_port_id(1).map(|e| e.nsid), Some(10));
    assert_eq!(table.find_by_port_id(99), None);
    assert_eq!(table.count_by_port_id(1), 2);
    assert_eq!(table.count_by_port_id(2), 1);

    assert_eq!(table.find_by_nsid(11).map(|e| e.state), Some("degraded"));
    assert_eq!(table.find_by_nsid(999), None);
    assert_eq!(table.count_by_nsid(10), 2);
    assert_eq!(table.count_by_nsid(11), 1);

    assert_eq!(table.find_by_state("active").map(|e| e.port_id), Some(1));
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("degraded"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "Port  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\n",
        "Port  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\n",
    );
    assert_eq!(NvmePortWriteUncTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "1  10  100  800  0  active\n",
        "Port  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\n",
    );
    assert_eq!(NvmePortWriteUncTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_integers() {
    let cases = [
        "1 2 3 4 5\n",
        "1 2 3 4 5 active extra\n",
        "-1 2 3 4 5 active\n",
        "+1 2 3 4 5 active\n",
        "70000 2 3 4 5 active\n",
        "1 4294967296 3 4 5 active\n",
        "1 2 18446744073709551616 4 5 active\n",
        "1 2 3 18446744073709551616 5 active\n",
        "1 2 3 4 18446744073709551616 active\n",
        "nope 2 3 4 5 active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmePortWriteUncTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} {i} 10 80 0 active\n"));
    }

    let table = NvmePortWriteUncTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_port_id((MAX_ENTRIES - 1) as u16)
            .map(|e| e.state),
        Some("active")
    );

    let mut overflow = exact;
    overflow.push_str("64 64 10 80 0 active\n");
    assert_eq!(NvmePortWriteUncTable::parse(&overflow), Err(Errno::Eoverflow));
}
