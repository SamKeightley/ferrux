use ferrux_procnetnvmehostfused::{HostFusedTable, MAX_ENTRIES};
use ferrux_types::Errno;

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = HostFusedTable::parse("").expect("empty input should parse");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.total_fused_ops(), 0);
    assert_eq!(empty.total_matched(), 0);
    assert_eq!(empty.total_miscompares(), 0);

    let ws_only = HostFusedTable::parse("   \r\n\t\n").expect("whitespace should parse");
    assert!(ws_only.is_empty());

    let header_only =
        HostFusedTable::parse("HostNQN  Nsid  FusedOps  Matched  Miscompares  State\n")
            .expect("header-only input should parse");
    assert!(header_only.is_empty());
    assert_eq!(header_only.find_by_nsid(1), None);
}

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let input = "\
HostNQN                              Nsid  FusedOps  Matched  Miscompares  State
nqn.2024-01.org.example:host-alpha   1     500       498      2            active
nqn.2024-01.org.example:host-beta    1     200       190      10           contention
nqn.2024-01.org.example:host-beta    2     50        50       0            clean
";
    let table = HostFusedTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert_eq!(table.total_fused_ops(), 750);
    assert_eq!(table.total_matched(), 738);
    assert_eq!(table.total_miscompares(), 12);

    let first = table
        .find_by_hostnqn("nqn.2024-01.org.example:host-alpha")
        .expect("host-alpha should exist");
    assert_eq!(first.nsid, 1);
    assert_eq!(first.fused_ops, 500);
    assert_eq!(first.matched, 498);
    assert_eq!(first.miscompares, 2);
    assert_eq!(first.state, "active");

    let by_nsid = table.find_by_nsid(2).expect("nsid 2 should exist");
    assert_eq!(by_nsid.hostnqn, "nqn.2024-01.org.example:host-beta");
    assert_eq!(by_nsid.matched, 50);
    assert_eq!(by_nsid.state, "clean");

    let by_state = table
        .find_by_state("contention")
        .expect("contention state should exist");
    assert_eq!(by_state.hostnqn, "nqn.2024-01.org.example:host-beta");
    assert_eq!(by_state.miscompares, 10);

    assert_eq!(
        table.count_by_hostnqn("nqn.2024-01.org.example:host-beta"),
        2
    );
    assert_eq!(table.count_by_nsid(1), 2);
    assert_eq!(table.count_by_state("active"), 1);
    assert_eq!(table.find_by_hostnqn("missing"), None);
    assert_eq!(table.find_by_nsid(999), None);
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  nqn.h1  1  10  9  1  active \r\n\r\n  nqn.h2  2  20  20  0  clean\r\n";
    let table = HostFusedTable::parse(input).expect("headerless CRLF input should parse");
    assert_eq!(table.len(), 2);

    let first = table.as_slice().first().copied().expect("first entry");
    assert_eq!(first.hostnqn, "nqn.h1");
    assert_eq!(first.nsid, 1);
    assert_eq!(first.fused_ops, 10);
    assert_eq!(first.matched, 9);
    assert_eq!(first.miscompares, 1);
    assert_eq!(first.state, "active");

    let second = table.as_slice().get(1).copied().expect("second entry");
    assert_eq!(second.hostnqn, "nqn.h2");
    assert_eq!(second.nsid, 2);
    assert_eq!(second.fused_ops, 20);
    assert_eq!(second.matched, 20);
    assert_eq!(second.miscompares, 0);
    assert_eq!(second.state, "clean");
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
HostNQN  Nsid  FusedOps  Matched  Miscompares  State
HostNQN  Nsid  FusedOps  Matched  Miscompares  State
nqn.h1 1 1 1 0 clean
";
    assert_eq!(HostFusedTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
nqn.h1 1 1 1 0 clean
HostNQN  Nsid  FusedOps  Matched  Miscompares  State
";
    assert_eq!(HostFusedTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    assert_eq!(
        HostFusedTable::parse("nqn.h1 1 10 9 1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        HostFusedTable::parse("nqn.h1 1 10 9 1 active extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        HostFusedTable::parse("nqn.h1 not_u32 10 9 1 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        HostFusedTable::parse("nqn.h1 1 -1 9 1 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        HostFusedTable::parse("nqn.h1 1 10 bad 1 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        HostFusedTable::parse("nqn.h1 1 10 9 bad active"),
        Err(Errno::Einval)
    );
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let input = "nqn.2024-01.test:host 3 77 75 2 warning\n";
    let table = HostFusedTable::parse(input).expect("valid row should parse");
    let entry = table.as_slice().first().copied().expect("entry exists");

    let input_start = input.as_ptr() as usize;
    let input_end = input_start + input.len();
    for field in [entry.hostnqn, entry.state] {
        let ptr = field.as_ptr() as usize;
        assert!(ptr >= input_start && ptr + field.len() <= input_end);
    }

    let mut overflow = String::new();
    for i in 0..=MAX_ENTRIES {
        overflow.push_str(&format!("nqn.h{i} 1 1 1 0 clean\n"));
    }
    assert_eq!(HostFusedTable::parse(&overflow), Err(Errno::Eoverflow));
}
