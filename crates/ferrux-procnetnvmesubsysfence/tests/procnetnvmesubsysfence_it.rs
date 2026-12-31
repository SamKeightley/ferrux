use ferrux_procnetnvmesubsysfence::{MAX_ENTRIES, SubsysFenceTable};
use ferrux_types::Errno;

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = SubsysFenceTable::parse("").expect("empty input should parse");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.total_fenced_hosts(), 0);

    let ws_only = SubsysFenceTable::parse("   \r\n\t\n").expect("whitespace should parse");
    assert!(ws_only.is_empty());

    let header_only = SubsysFenceTable::parse("SubNQN  MinEpoch  Quorum  Fenced  GraceMs  State\n")
        .expect("header-only input should parse");
    assert!(header_only.is_empty());
    assert_eq!(header_only.find_by_quorum_req(true), None);
}

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let input = "\
SubNQN                                 MinEpoch  Quorum  Fenced  GraceMs  State
nqn.2024-01.org.example:subsys-alpha   0x100     true    2       5000     enforced
nqn.2024-01.org.example:subsys-beta    42        0       0       1000     open
nqn.2024-01.org.example:subsys-gamma   0X2A0     YES     1       2500     degraded
";
    let table = SubsysFenceTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert_eq!(table.total_fenced_hosts(), 3);

    let first = table
        .find_by_subnqn("nqn.2024-01.org.example:subsys-alpha")
        .expect("subsys-alpha should exist");
    assert_eq!(first.min_epoch, 0x100);
    assert!(first.quorum_req);
    assert_eq!(first.fenced_hosts, 2);
    assert_eq!(first.grace_ms, 5000);
    assert_eq!(first.state, "enforced");

    let by_quorum = table
        .find_by_quorum_req(false)
        .expect("non-quorum entry should exist");
    assert_eq!(by_quorum.subnqn, "nqn.2024-01.org.example:subsys-beta");
    assert_eq!(by_quorum.min_epoch, 42);
    assert_eq!(by_quorum.grace_ms, 1000);

    let by_state = table
        .find_by_state("degraded")
        .expect("degraded state should exist");
    assert_eq!(by_state.subnqn, "nqn.2024-01.org.example:subsys-gamma");
    assert_eq!(by_state.min_epoch, 0x2a0);
    assert_eq!(by_state.fenced_hosts, 1);

    assert_eq!(
        table.count_by_subnqn("nqn.2024-01.org.example:subsys-alpha"),
        1
    );
    assert_eq!(table.count_by_quorum_req(true), 2);
    assert_eq!(table.count_by_state("open"), 1);
    assert_eq!(table.find_by_subnqn("missing"), None);
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  nqn.a  0x10  1  3  500  enforced \r\n\r\n  nqn.b  20  off  0  1500  open\r\n";
    let table = SubsysFenceTable::parse(input).expect("headerless CRLF input should parse");
    assert_eq!(table.len(), 2);
    assert_eq!(table.total_fenced_hosts(), 3);

    let first = table.as_slice().first().copied().expect("first entry");
    assert_eq!(first.subnqn, "nqn.a");
    assert_eq!(first.min_epoch, 16);
    assert!(first.quorum_req);
    assert_eq!(first.fenced_hosts, 3);
    assert_eq!(first.grace_ms, 500);
    assert_eq!(first.state, "enforced");

    let second = table.as_slice().get(1).copied().expect("second entry");
    assert_eq!(second.subnqn, "nqn.b");
    assert_eq!(second.min_epoch, 20);
    assert!(!second.quorum_req);
    assert_eq!(second.fenced_hosts, 0);
    assert_eq!(second.grace_ms, 1500);
    assert_eq!(second.state, "open");
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
SubNQN  MinEpoch  Quorum  Fenced  GraceMs  State
SubNQN  MinEpoch  Quorum  Fenced  GraceMs  State
nqn.a 1 1 0 100 ok
";
    assert_eq!(SubsysFenceTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
nqn.a 1 1 0 100 ok
SubNQN  MinEpoch  Quorum  Fenced  GraceMs  State
";
    assert_eq!(SubsysFenceTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    assert_eq!(
        SubsysFenceTable::parse("nqn.a 1 1 0 100"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysFenceTable::parse("nqn.a 1 1 0 100 ok extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysFenceTable::parse("nqn.a 0x 1 0 100 ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysFenceTable::parse("nqn.a 0xZZ 1 0 100 ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysFenceTable::parse("nqn.a 1 maybe 0 100 ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysFenceTable::parse("nqn.a 1 1 65536 100 ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysFenceTable::parse("nqn.a 1 1 0 bad ok"),
        Err(Errno::Einval)
    );
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let input = "nqn.2024-01.test:sub 0xdeadbeef no 1 3000 fenced\n";
    let table = SubsysFenceTable::parse(input).expect("valid row should parse");
    let entry = table.as_slice().first().copied().expect("entry exists");
    assert_eq!(entry.min_epoch, 0xdead_beef);

    let input_start = input.as_ptr() as usize;
    let input_end = input_start + input.len();
    for field in [entry.subnqn, entry.state] {
        let ptr = field.as_ptr() as usize;
        assert!(ptr >= input_start && ptr + field.len() <= input_end);
    }

    let mut overflow = String::new();
    for i in 0..=MAX_ENTRIES {
        overflow.push_str(&format!("nqn.s{i} 1 0 0 100 ok\n"));
    }
    assert_eq!(SubsysFenceTable::parse(&overflow), Err(Errno::Eoverflow));
}
