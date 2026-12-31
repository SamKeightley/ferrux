use ferrux_procnetnvmesubsyssanitize::{
    MAX_ENTRIES, NvmeSubsysSanitizeEntry, NvmeSubsysSanitizeTable,
};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "SubNQN  Nsid  Supported  NoDealloc  CryptoErase  State\r\n",
        "nqn.2024-01.io.ferrux:subsys-a  1  true  false  yes  active\r\n",
        "\r\n",
        "nqn.2024-01.io.ferrux:subsys-b  2  1  0  no  restricted\r\n",
        "nqn.2024-01.io.ferrux:subsys-c  3  false  0  false  disabled\r\n",
    );

    let table = NvmeSubsysSanitizeTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmeSubsysSanitizeEntry {
                subnqn: "nqn.2024-01.io.ferrux:subsys-a",
                nsid: 1,
                supported: true,
                no_dealloc: false,
                allow_crypto_erase: true,
                state: "active",
            },
            NvmeSubsysSanitizeEntry {
                subnqn: "nqn.2024-01.io.ferrux:subsys-b",
                nsid: 2,
                supported: true,
                no_dealloc: false,
                allow_crypto_erase: false,
                state: "restricted",
            },
            NvmeSubsysSanitizeEntry {
                subnqn: "nqn.2024-01.io.ferrux:subsys-c",
                nsid: 3,
                supported: false,
                no_dealloc: false,
                allow_crypto_erase: false,
                state: "disabled",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeSubsysSanitizeTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only =
        NvmeSubsysSanitizeTable::parse("SubNQN  Nsid  Supported  NoDealloc  CryptoErase  State\n")
            .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmeSubsysSanitizeTable::parse("nqn.subsys-x 7 yes no 1 active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(
        no_header
            .find_by_subnqn("nqn.subsys-x")
            .map(|e| e.allow_crypto_erase),
        Some(true)
    );
}

#[test]
fn lookups_and_counts_by_subnqn_nsid_and_state() {
    let input = concat!(
        "SubNQN  Nsid  Supported  NoDealloc  CryptoErase  State\n",
        "nqn.a  1  true  false  yes  active\n",
        "nqn.a  2  true  true   no   restricted\n",
        "nqn.b  1  true  false  yes  active\n",
    );

    let table = NvmeSubsysSanitizeTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_subnqn("nqn.a").map(|e| e.nsid), Some(1));
    assert_eq!(table.find_by_subnqn("nqn.missing"), None);
    assert_eq!(table.count_by_subnqn("nqn.a"), 2);
    assert_eq!(table.count_by_subnqn("nqn.b"), 1);

    assert_eq!(table.find_by_nsid(2).map(|e| e.state), Some("restricted"));
    assert_eq!(table.find_by_nsid(99), None);
    assert_eq!(table.count_by_nsid(1), 2);
    assert_eq!(table.count_by_nsid(2), 1);

    assert_eq!(table.find_by_state("active").map(|e| e.subnqn), Some("nqn.a"));
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("restricted"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "SubNQN  Nsid  Supported  NoDealloc  CryptoErase  State\n",
        "SubNQN  Nsid  Supported  NoDealloc  CryptoErase  State\n",
    );
    assert_eq!(NvmeSubsysSanitizeTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "nqn.a  1  true  false  yes  active\n",
        "SubNQN  Nsid  Supported  NoDealloc  CryptoErase  State\n",
    );
    assert_eq!(NvmeSubsysSanitizeTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_booleans() {
    let cases = [
        "nqn.a 1 true false yes\n",
        "nqn.a 1 true false yes active extra\n",
        "nqn.a -1 true false yes active\n",
        "nqn.a +1 true false yes active\n",
        "nqn.a 4294967296 true false yes active\n",
        "nqn.a 1 TRUE false yes active\n",
        "nqn.a 1 true maybe yes active\n",
        "nqn.a 1 true false 2 active\n",
        "nqn.a 1 on off yes active\n",
        "nqn.a nope true false yes active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmeSubsysSanitizeTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("nqn.s{i} {i} true false yes active\n"));
    }

    let table = NvmeSubsysSanitizeTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table.find_by_nsid((MAX_ENTRIES - 1) as u32).map(|e| e.state),
        Some("active")
    );

    let mut overflow = exact;
    overflow.push_str("nqn.s64 64 true false yes active\n");
    assert_eq!(NvmeSubsysSanitizeTable::parse(&overflow), Err(Errno::Eoverflow));
}
