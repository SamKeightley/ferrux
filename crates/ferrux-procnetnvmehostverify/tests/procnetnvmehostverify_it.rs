use ferrux_procnetnvmehostverify::{HostVerifyTable, MAX_ENTRIES};
use ferrux_types::Errno;

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = HostVerifyTable::parse("").expect("empty input should parse");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.total_verify_ops(), 0);
    assert_eq!(empty.total_blocks_checked(), 0);
    assert_eq!(empty.total_mismatches(), 0);

    let ws_only = HostVerifyTable::parse("   \r\n\t\n").expect("whitespace should parse");
    assert!(ws_only.is_empty());

    let header_only =
        HostVerifyTable::parse("HostNQN  Nsid  VerifyOps  Blocks  Mismatches  State\n")
            .expect("header-only input should parse");
    assert!(header_only.is_empty());
    assert_eq!(header_only.find_by_nsid(1), None);
}

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let input = "\
HostNQN                              Nsid  VerifyOps  Blocks   Mismatches  State
nqn.2024-01.org.example:host-alpha   1     400        32768    0           clean
nqn.2024-01.org.example:host-beta    1     150        16384    2           error
nqn.2024-01.org.example:host-beta    2     50         4096     1           degraded
";
    let table = HostVerifyTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert_eq!(table.total_verify_ops(), 600);
    assert_eq!(table.total_blocks_checked(), 53_248);
    assert_eq!(table.total_mismatches(), 3);

    let first = table
        .find_by_hostnqn("nqn.2024-01.org.example:host-alpha")
        .expect("host-alpha should exist");
    assert_eq!(first.nsid, 1);
    assert_eq!(first.verify_ops, 400);
    assert_eq!(first.blocks_checked, 32_768);
    assert_eq!(first.mismatches, 0);
    assert_eq!(first.state, "clean");

    let by_nsid = table.find_by_nsid(2).expect("nsid 2 should exist");
    assert_eq!(by_nsid.hostnqn, "nqn.2024-01.org.example:host-beta");
    assert_eq!(by_nsid.mismatches, 1);
    assert_eq!(by_nsid.state, "degraded");

    let by_state = table
        .find_by_state("error")
        .expect("error state should exist");
    assert_eq!(by_state.hostnqn, "nqn.2024-01.org.example:host-beta");
    assert_eq!(by_state.verify_ops, 150);

    assert_eq!(
        table.count_by_hostnqn("nqn.2024-01.org.example:host-beta"),
        2
    );
    assert_eq!(table.count_by_nsid(1), 2);
    assert_eq!(table.count_by_state("clean"), 1);
    assert_eq!(table.find_by_hostnqn("missing"), None);
    assert_eq!(table.find_by_nsid(999), None);
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  nqn.h1  1  10  1024  0  clean \r\n\r\n  nqn.h2  2  20  2048  4  error\r\n";
    let table = HostVerifyTable::parse(input).expect("headerless CRLF input should parse");
    assert_eq!(table.len(), 2);

    let first = table.as_slice().first().copied().expect("first entry");
    assert_eq!(first.hostnqn, "nqn.h1");
    assert_eq!(first.nsid, 1);
    assert_eq!(first.verify_ops, 10);
    assert_eq!(first.blocks_checked, 1024);
    assert_eq!(first.mismatches, 0);
    assert_eq!(first.state, "clean");

    let second = table.as_slice().get(1).copied().expect("second entry");
    assert_eq!(second.hostnqn, "nqn.h2");
    assert_eq!(second.nsid, 2);
    assert_eq!(second.verify_ops, 20);
    assert_eq!(second.blocks_checked, 2048);
    assert_eq!(second.mismatches, 4);
    assert_eq!(second.state, "error");
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
HostNQN  Nsid  VerifyOps  Blocks  Mismatches  State
HostNQN  Nsid  VerifyOps  Blocks  Mismatches  State
nqn.h1 1 1 8 0 clean
";
    assert_eq!(HostVerifyTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
nqn.h1 1 1 8 0 clean
HostNQN  Nsid  VerifyOps  Blocks  Mismatches  State
";
    assert_eq!(HostVerifyTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    assert_eq!(
        HostVerifyTable::parse("nqn.h1 1 10 20 0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        HostVerifyTable::parse("nqn.h1 1 10 20 0 clean extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        HostVerifyTable::parse("nqn.h1 not_u32 10 20 0 clean"),
        Err(Errno::Einval)
    );
    assert_eq!(
        HostVerifyTable::parse("nqn.h1 1 -1 20 0 clean"),
        Err(Errno::Einval)
    );
    assert_eq!(
        HostVerifyTable::parse("nqn.h1 1 10 bad 0 clean"),
        Err(Errno::Einval)
    );
    assert_eq!(
        HostVerifyTable::parse("nqn.h1 1 10 20 bad clean"),
        Err(Errno::Einval)
    );
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let input = "nqn.2024-01.test:host 3 77 7700 2 warning\n";
    let table = HostVerifyTable::parse(input).expect("valid row should parse");
    let entry = table.as_slice().first().copied().expect("entry exists");

    let input_start = input.as_ptr() as usize;
    let input_end = input_start + input.len();
    for field in [entry.hostnqn, entry.state] {
        let ptr = field.as_ptr() as usize;
        assert!(ptr >= input_start && ptr + field.len() <= input_end);
    }

    let mut overflow = String::new();
    for i in 0..=MAX_ENTRIES {
        overflow.push_str(&format!("nqn.h{i} 1 1 8 0 clean\n"));
    }
    assert_eq!(HostVerifyTable::parse(&overflow), Err(Errno::Eoverflow));
}
