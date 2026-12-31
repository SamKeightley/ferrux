use ferrux_procnetnvmehostsanitize::{MAX_ENTRIES, NvmeHostSanitizeEntry, NvmeHostSanitizeTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "HostNQN  Ctrl  Action  ProgressPct  EstSec  State\r\n",
        "nqn.2026-01.org.ferrux:host-a  1  crypto_erase  100  0  completed\r\n",
        "\r\n",
        "nqn.2026-01.org.ferrux:host-b  2  block_erase  42  180  active\r\n",
        "nqn.2026-01.org.ferrux:host-c  3  overwrite  0  3600  failed\r\n",
    );

    let table = NvmeHostSanitizeTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmeHostSanitizeEntry {
                hostnqn: "nqn.2026-01.org.ferrux:host-a",
                ctrl_id: 1,
                action: "crypto_erase",
                progress_pct: 100,
                estimated_sec: 0,
                state: "completed",
            },
            NvmeHostSanitizeEntry {
                hostnqn: "nqn.2026-01.org.ferrux:host-b",
                ctrl_id: 2,
                action: "block_erase",
                progress_pct: 42,
                estimated_sec: 180,
                state: "active",
            },
            NvmeHostSanitizeEntry {
                hostnqn: "nqn.2026-01.org.ferrux:host-c",
                ctrl_id: 3,
                action: "overwrite",
                progress_pct: 0,
                estimated_sec: 3600,
                state: "failed",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeHostSanitizeTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only =
        NvmeHostSanitizeTable::parse("HostNQN  Ctrl  Action  ProgressPct  EstSec  State\n")
            .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmeHostSanitizeTable::parse("nqn.ferrux:h0 7 block_erase 75 60 active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(
        no_header.find_by_ctrl_id(7).map(|e| e.hostnqn),
        Some("nqn.ferrux:h0")
    );
}

#[test]
fn lookups_and_counts_by_hostnqn_ctrl_id_and_state() {
    let input = concat!(
        "HostNQN  Ctrl  Action  ProgressPct  EstSec  State\n",
        "nqn.ferrux:alpha  10  crypto_erase  100  0  completed\n",
        "nqn.ferrux:alpha  11  block_erase   50   90  active\n",
        "nqn.ferrux:beta   10  crypto_erase  100  0  completed\n",
    );

    let table = NvmeHostSanitizeTable::parse(input).expect("valid table should parse");

    assert_eq!(
        table.find_by_hostnqn("nqn.ferrux:alpha").map(|e| e.ctrl_id),
        Some(10)
    );
    assert_eq!(table.find_by_hostnqn("nqn.ferrux:missing"), None);
    assert_eq!(table.count_by_hostnqn("nqn.ferrux:alpha"), 2);
    assert_eq!(table.count_by_hostnqn("nqn.ferrux:beta"), 1);

    assert_eq!(table.find_by_ctrl_id(11).map(|e| e.state), Some("active"));
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);

    assert_eq!(
        table.find_by_state("completed").map(|e| e.hostnqn),
        Some("nqn.ferrux:alpha")
    );
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("completed"), 2);
    assert_eq!(table.count_by_state("active"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "HostNQN  Ctrl  Action  ProgressPct  EstSec  State\n",
        "HostNQN  Ctrl  Action  ProgressPct  EstSec  State\n",
    );
    assert_eq!(NvmeHostSanitizeTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "nqn.ferrux:alpha  1  crypto_erase  100  0  completed\n",
        "HostNQN  Ctrl  Action  ProgressPct  EstSec  State\n",
    );
    assert_eq!(NvmeHostSanitizeTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "nqn.ferrux:a 1 block_erase 50 10\n",
        "nqn.ferrux:a 1 block_erase 50 10 active extra\n",
        "nqn.ferrux:a -1 block_erase 50 10 active\n",
        "nqn.ferrux:a +1 block_erase 50 10 active\n",
        "nqn.ferrux:a 70000 block_erase 50 10 active\n",
        "nqn.ferrux:a 1 block_erase 101 10 active\n",
        "nqn.ferrux:a 1 block_erase 256 10 active\n",
        "nqn.ferrux:a 1 block_erase 50 4294967296 active\n",
        "nqn.ferrux:a nope block_erase 50 10 active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmeHostSanitizeTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("nqn.ferrux:h{i} {i} block_erase 100 0 completed\n"));
    }

    let table = NvmeHostSanitizeTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_ctrl_id((MAX_ENTRIES - 1) as u16)
            .map(|e| e.state),
        Some("completed")
    );

    let mut overflow = exact;
    overflow.push_str("nqn.ferrux:overflow 64 block_erase 100 0 completed\n");
    assert_eq!(NvmeHostSanitizeTable::parse(&overflow), Err(Errno::Eoverflow));
}
