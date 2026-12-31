use ferrux_procnetnvmesubsyswz::{MAX_ENTRIES, NvmeSubsysWzEntry, NvmeSubsysWzTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "SubNQN  Nsid  WZSL  MaxDealloc  AllowDealloc  State\r\n",
        "nqn.2026-01.org.ferrux:subsys-a  1  4096  65536  true  active\r\n",
        "\r\n",
        "nqn.2026-01.org.ferrux:subsys-b  2  2048  32768  0  degraded\r\n",
        "nqn.2026-01.org.ferrux:subsys-c  3  1024  0  no  disabled\r\n",
    );

    let table = NvmeSubsysWzTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmeSubsysWzEntry {
                subnqn: "nqn.2026-01.org.ferrux:subsys-a",
                nsid: 1,
                wzsl: 4096,
                max_dealloc: 65536,
                allow_dealloc: true,
                state: "active",
            },
            NvmeSubsysWzEntry {
                subnqn: "nqn.2026-01.org.ferrux:subsys-b",
                nsid: 2,
                wzsl: 2048,
                max_dealloc: 32768,
                allow_dealloc: false,
                state: "degraded",
            },
            NvmeSubsysWzEntry {
                subnqn: "nqn.2026-01.org.ferrux:subsys-c",
                nsid: 3,
                wzsl: 1024,
                max_dealloc: 0,
                allow_dealloc: false,
                state: "disabled",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeSubsysWzTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only =
        NvmeSubsysWzTable::parse("SubNQN  Nsid  WZSL  MaxDealloc  AllowDealloc  State\n")
            .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmeSubsysWzTable::parse("nqn.ferrux:s0 7 4096 8192 yes active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(
        no_header.find_by_nsid(7).map(|e| e.allow_dealloc),
        Some(true)
    );
}

#[test]
fn lookups_and_counts_by_subnqn_nsid_and_state() {
    let input = concat!(
        "SubNQN  Nsid  WZSL  MaxDealloc  AllowDealloc  State\n",
        "nqn.ferrux:alpha  10  4096  65536  true  active\n",
        "nqn.ferrux:alpha  11  2048  16384  false  degraded\n",
        "nqn.ferrux:beta   10  8192  65536  1  active\n",
    );

    let table = NvmeSubsysWzTable::parse(input).expect("valid table should parse");

    assert_eq!(
        table.find_by_subnqn("nqn.ferrux:alpha").map(|e| e.nsid),
        Some(10)
    );
    assert_eq!(table.find_by_subnqn("nqn.ferrux:missing"), None);
    assert_eq!(table.count_by_subnqn("nqn.ferrux:alpha"), 2);
    assert_eq!(table.count_by_subnqn("nqn.ferrux:beta"), 1);

    assert_eq!(table.find_by_nsid(11).map(|e| e.state), Some("degraded"));
    assert_eq!(table.find_by_nsid(99), None);
    assert_eq!(table.count_by_nsid(10), 2);
    assert_eq!(table.count_by_nsid(11), 1);

    assert_eq!(
        table.find_by_state("active").map(|e| e.subnqn),
        Some("nqn.ferrux:alpha")
    );
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("degraded"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "SubNQN  Nsid  WZSL  MaxDealloc  AllowDealloc  State\n",
        "SubNQN  Nsid  WZSL  MaxDealloc  AllowDealloc  State\n",
    );
    assert_eq!(NvmeSubsysWzTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "nqn.ferrux:alpha  1  4096  65536  true  active\n",
        "SubNQN  Nsid  WZSL  MaxDealloc  AllowDealloc  State\n",
    );
    assert_eq!(NvmeSubsysWzTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "nqn.ferrux:a 1 2 3 true\n",
        "nqn.ferrux:a 1 2 3 true active extra\n",
        "nqn.ferrux:a -1 2 3 true active\n",
        "nqn.ferrux:a +1 2 3 true active\n",
        "nqn.ferrux:a 4294967296 2 3 true active\n",
        "nqn.ferrux:a 1 4294967296 3 true active\n",
        "nqn.ferrux:a 1 2 4294967296 true active\n",
        "nqn.ferrux:a 1 2 3 maybe active\n",
        "nqn.ferrux:a nope 2 3 true active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmeSubsysWzTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("nqn.ferrux:s{i} {i} 4096 65536 true active\n"));
    }

    let table = NvmeSubsysWzTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table.find_by_nsid((MAX_ENTRIES - 1) as u32).map(|e| e.state),
        Some("active")
    );

    let mut overflow = exact;
    overflow.push_str("nqn.ferrux:overflow 64 4096 65536 true active\n");
    assert_eq!(NvmeSubsysWzTable::parse(&overflow), Err(Errno::Eoverflow));
}
