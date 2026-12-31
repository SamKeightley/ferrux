use ferrux_procnetnvmesubsysres::{MAX_ENTRIES, SubsysResTable};
use ferrux_types::Errno;

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = SubsysResTable::parse("").expect("empty input should parse");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.ptpl_enabled_count(), 0);

    let ws_only = SubsysResTable::parse("   \r\n\t\n").expect("whitespace should parse");
    assert!(ws_only.is_empty());

    let header_only = SubsysResTable::parse("SubNQN  Nsid  PrType  Ptpl  MaxKeys  State\n")
        .expect("header-only input should parse");
    assert!(header_only.is_empty());
    assert_eq!(header_only.find_by_nsid(1), None);
}

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let input = "\
SubNQN                                 Nsid  PrType           Ptpl  MaxKeys  State
nqn.2024-01.org.example:subsys-alpha   1     write_excl       true  64       active
nqn.2024-01.org.example:subsys-beta    1     excl_access      0     128      active
nqn.2024-01.org.example:subsys-beta    2     write_excl_ro    YES   32       degraded
";
    let table = SubsysResTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert_eq!(table.ptpl_enabled_count(), 2);

    let first = table
        .find_by_subnqn("nqn.2024-01.org.example:subsys-alpha")
        .expect("subsys-alpha should exist");
    assert_eq!(first.nsid, 1);
    assert_eq!(first.pr_type, "write_excl");
    assert!(first.ptpl);
    assert_eq!(first.max_keys, 64);
    assert_eq!(first.state, "active");

    let by_nsid = table.find_by_nsid(2).expect("nsid 2 should exist");
    assert_eq!(by_nsid.subnqn, "nqn.2024-01.org.example:subsys-beta");
    assert!(by_nsid.ptpl);
    assert_eq!(by_nsid.max_keys, 32);
    assert_eq!(by_nsid.state, "degraded");

    let by_pr_type = table
        .find_by_pr_type("excl_access")
        .expect("excl_access should exist");
    assert_eq!(by_pr_type.subnqn, "nqn.2024-01.org.example:subsys-beta");
    assert!(!by_pr_type.ptpl);
    assert_eq!(by_pr_type.max_keys, 128);

    assert_eq!(
        table.count_by_subnqn("nqn.2024-01.org.example:subsys-beta"),
        2
    );
    assert_eq!(table.count_by_nsid(1), 2);
    assert_eq!(table.count_by_pr_type("write_excl_ro"), 1);
    assert_eq!(table.find_by_subnqn("missing"), None);
    assert_eq!(table.find_by_nsid(999), None);
    assert_eq!(table.find_by_pr_type("missing"), None);
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  nqn.a  1  reg_only  1  16  ok \r\n\r\n  nqn.b  2  all_regs  off  256  standby\r\n";
    let table = SubsysResTable::parse(input).expect("headerless CRLF input should parse");
    assert_eq!(table.len(), 2);
    assert_eq!(table.ptpl_enabled_count(), 1);

    let first = table.as_slice().first().copied().expect("first entry");
    assert_eq!(first.subnqn, "nqn.a");
    assert_eq!(first.nsid, 1);
    assert_eq!(first.pr_type, "reg_only");
    assert!(first.ptpl);
    assert_eq!(first.max_keys, 16);
    assert_eq!(first.state, "ok");

    let second = table.as_slice().get(1).copied().expect("second entry");
    assert_eq!(second.subnqn, "nqn.b");
    assert_eq!(second.nsid, 2);
    assert_eq!(second.pr_type, "all_regs");
    assert!(!second.ptpl);
    assert_eq!(second.max_keys, 256);
    assert_eq!(second.state, "standby");
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
SubNQN  Nsid  PrType  Ptpl  MaxKeys  State
SubNQN  Nsid  PrType  Ptpl  MaxKeys  State
nqn.a 1 excl 1 8 ok
";
    assert_eq!(SubsysResTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
nqn.a 1 excl 1 8 ok
SubNQN  Nsid  PrType  Ptpl  MaxKeys  State
";
    assert_eq!(SubsysResTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    assert_eq!(SubsysResTable::parse("nqn.a 1 excl 1 8"), Err(Errno::Einval));
    assert_eq!(
        SubsysResTable::parse("nqn.a 1 excl 1 8 ok extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysResTable::parse("nqn.a not_u32 excl 1 8 ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysResTable::parse("nqn.a 1 excl maybe 8 ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysResTable::parse("nqn.a 1 excl 1 65536 ok"),
        Err(Errno::Einval)
    );
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let input = "nqn.2024-01.test:sub 3 write_excl no 32 ready\n";
    let table = SubsysResTable::parse(input).expect("valid row should parse");
    let entry = table.as_slice().first().copied().expect("entry exists");

    let input_start = input.as_ptr() as usize;
    let input_end = input_start + input.len();
    for field in [entry.subnqn, entry.pr_type, entry.state] {
        let ptr = field.as_ptr() as usize;
        assert!(ptr >= input_start && ptr + field.len() <= input_end);
    }

    let mut overflow = String::new();
    for i in 0..=MAX_ENTRIES {
        overflow.push_str(&format!("nqn.s{i} 1 excl 0 8 ok\n"));
    }
    assert_eq!(SubsysResTable::parse(&overflow), Err(Errno::Eoverflow));
}
