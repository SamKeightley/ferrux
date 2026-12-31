use ferrux_procnetnvmehostwriteunc::{MAX_ENTRIES, NvmeHostWriteUncEntry, NvmeHostWriteUncTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "HostNQN  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\r\n",
        "nqn.2026-01.org.ferrux:host-a  1  120  960  0  active\r\n",
        "\r\n",
        "nqn.2026-01.org.ferrux:host-b  2  45  360  2  degraded\r\n",
        "nqn.2026-01.org.ferrux:host-c  3  0  0  0  disabled\r\n",
    );

    let table = NvmeHostWriteUncTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmeHostWriteUncEntry {
                hostnqn: "nqn.2026-01.org.ferrux:host-a",
                nsid: 1,
                write_unc_ops: 120,
                poisoned_blocks: 960,
                errors: 0,
                state: "active",
            },
            NvmeHostWriteUncEntry {
                hostnqn: "nqn.2026-01.org.ferrux:host-b",
                nsid: 2,
                write_unc_ops: 45,
                poisoned_blocks: 360,
                errors: 2,
                state: "degraded",
            },
            NvmeHostWriteUncEntry {
                hostnqn: "nqn.2026-01.org.ferrux:host-c",
                nsid: 3,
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
    let empty = NvmeHostWriteUncTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only = NvmeHostWriteUncTable::parse(
        "HostNQN  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\n",
    )
    .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmeHostWriteUncTable::parse("nqn.ferrux:h0 7 15 120 1 active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(
        no_header.find_by_nsid(7).map(|e| e.hostnqn),
        Some("nqn.ferrux:h0")
    );
}

#[test]
fn lookups_and_counts_by_hostnqn_nsid_and_state() {
    let input = concat!(
        "HostNQN  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\n",
        "nqn.ferrux:alpha  10  100  800  0  active\n",
        "nqn.ferrux:alpha  11  80  640  3  degraded\n",
        "nqn.ferrux:beta   10  120  960  0  active\n",
    );

    let table = NvmeHostWriteUncTable::parse(input).expect("valid table should parse");

    assert_eq!(
        table.find_by_hostnqn("nqn.ferrux:alpha").map(|e| e.nsid),
        Some(10)
    );
    assert_eq!(table.find_by_hostnqn("nqn.ferrux:missing"), None);
    assert_eq!(table.count_by_hostnqn("nqn.ferrux:alpha"), 2);
    assert_eq!(table.count_by_hostnqn("nqn.ferrux:beta"), 1);

    assert_eq!(table.find_by_nsid(11).map(|e| e.state), Some("degraded"));
    assert_eq!(table.find_by_nsid(99), None);
    assert_eq!(table.count_by_nsid(10), 2);
    assert_eq!(table.count_by_nsid(11), 1);

    assert_eq!(
        table.find_by_state("active").map(|e| e.hostnqn),
        Some("nqn.ferrux:alpha")
    );
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("degraded"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "HostNQN  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\n",
        "HostNQN  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\n",
    );
    assert_eq!(NvmeHostWriteUncTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "nqn.ferrux:alpha  1  100  800  0  active\n",
        "HostNQN  Nsid  WriteUncOps  PoisonedBlocks  Errors  State\n",
    );
    assert_eq!(NvmeHostWriteUncTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_integers() {
    let cases = [
        "nqn.ferrux:a 1 2 3 4\n",
        "nqn.ferrux:a 1 2 3 4 active extra\n",
        "nqn.ferrux:a -1 2 3 4 active\n",
        "nqn.ferrux:a +1 2 3 4 active\n",
        "nqn.ferrux:a 4294967296 2 3 4 active\n",
        "nqn.ferrux:a 1 18446744073709551616 3 4 active\n",
        "nqn.ferrux:a 1 2 18446744073709551616 4 active\n",
        "nqn.ferrux:a 1 2 3 18446744073709551616 active\n",
        "nqn.ferrux:a nope 2 3 4 active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmeHostWriteUncTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("nqn.ferrux:h{i} {i} 10 80 0 active\n"));
    }

    let table = NvmeHostWriteUncTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table.find_by_nsid((MAX_ENTRIES - 1) as u32).map(|e| e.state),
        Some("active")
    );

    let mut overflow = exact;
    overflow.push_str("nqn.ferrux:overflow 64 10 80 0 active\n");
    assert_eq!(NvmeHostWriteUncTable::parse(&overflow), Err(Errno::Eoverflow));
}
