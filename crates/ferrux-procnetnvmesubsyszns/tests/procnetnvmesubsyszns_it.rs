use ferrux_procnetnvmesubsyszns::{MAX_ENTRIES, SubsysZnsTable};
use ferrux_types::Errno;

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = SubsysZnsTable::parse("").expect("empty input should parse");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.total_zone_cap_kb(), 0);

    let ws_only = SubsysZnsTable::parse("   \r\n\t\n").expect("whitespace should parse");
    assert!(ws_only.is_empty());

    let header_only =
        SubsysZnsTable::parse("SubNQN  Nsid  ZoneCapKB  MaxOpen  MaxActive  State\n")
            .expect("header-only input should parse");
    assert!(header_only.is_empty());
    assert_eq!(header_only.find_by_nsid(1), None);
}

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let input = "\
SubNQN                                 Nsid  ZoneCapKB  MaxOpen  MaxActive  State
nqn.2024-01.org.example:subsys-alpha   1     1048576    16       32         active
nqn.2024-01.org.example:subsys-beta    1     524288     8        16         active
nqn.2024-01.org.example:subsys-beta    2     262144     4        8          degraded
";
    let table = SubsysZnsTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert_eq!(table.total_zone_cap_kb(), 1_835_008);

    let first = table
        .find_by_subnqn("nqn.2024-01.org.example:subsys-alpha")
        .expect("subsys-alpha should exist");
    assert_eq!(first.nsid, 1);
    assert_eq!(first.zone_cap_kb, 1_048_576);
    assert_eq!(first.max_open, 16);
    assert_eq!(first.max_active, 32);
    assert_eq!(first.state, "active");

    let by_nsid = table.find_by_nsid(2).expect("nsid 2 should exist");
    assert_eq!(by_nsid.subnqn, "nqn.2024-01.org.example:subsys-beta");
    assert_eq!(by_nsid.zone_cap_kb, 262_144);
    assert_eq!(by_nsid.state, "degraded");

    let by_state = table
        .find_by_state("degraded")
        .expect("degraded state should exist");
    assert_eq!(by_state.subnqn, "nqn.2024-01.org.example:subsys-beta");
    assert_eq!(by_state.max_open, 4);
    assert_eq!(by_state.max_active, 8);

    assert_eq!(
        table.count_by_subnqn("nqn.2024-01.org.example:subsys-beta"),
        2
    );
    assert_eq!(table.count_by_nsid(1), 2);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.find_by_subnqn("missing"), None);
    assert_eq!(table.find_by_nsid(999), None);
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  nqn.a  1  131072  8  16  ok \r\n\r\n  nqn.b  2  65536  4  8  standby\r\n";
    let table = SubsysZnsTable::parse(input).expect("headerless CRLF input should parse");
    assert_eq!(table.len(), 2);

    let first = table.as_slice().first().copied().expect("first entry");
    assert_eq!(first.subnqn, "nqn.a");
    assert_eq!(first.nsid, 1);
    assert_eq!(first.zone_cap_kb, 131_072);
    assert_eq!(first.max_open, 8);
    assert_eq!(first.max_active, 16);
    assert_eq!(first.state, "ok");

    let second = table.as_slice().get(1).copied().expect("second entry");
    assert_eq!(second.subnqn, "nqn.b");
    assert_eq!(second.nsid, 2);
    assert_eq!(second.zone_cap_kb, 65_536);
    assert_eq!(second.max_open, 4);
    assert_eq!(second.max_active, 8);
    assert_eq!(second.state, "standby");
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
SubNQN  Nsid  ZoneCapKB  MaxOpen  MaxActive  State
SubNQN  Nsid  ZoneCapKB  MaxOpen  MaxActive  State
nqn.a 1 1024 4 8 ok
";
    assert_eq!(SubsysZnsTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
nqn.a 1 1024 4 8 ok
SubNQN  Nsid  ZoneCapKB  MaxOpen  MaxActive  State
";
    assert_eq!(SubsysZnsTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    assert_eq!(
        SubsysZnsTable::parse("nqn.a 1 1024 4 8"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysZnsTable::parse("nqn.a 1 1024 4 8 ok extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysZnsTable::parse("nqn.a not_u32 1024 4 8 ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysZnsTable::parse("nqn.a 1 -1024 4 8 ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysZnsTable::parse("nqn.a 1 1024 bad 8 ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        SubsysZnsTable::parse("nqn.a 1 1024 4 bad ok"),
        Err(Errno::Einval)
    );
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let input = "nqn.2024-01.test:sub 3 2048 16 32 ready\n";
    let table = SubsysZnsTable::parse(input).expect("valid row should parse");
    let entry = table.as_slice().first().copied().expect("entry exists");

    let input_start = input.as_ptr() as usize;
    let input_end = input_start + input.len();
    for field in [entry.subnqn, entry.state] {
        let ptr = field.as_ptr() as usize;
        assert!(ptr >= input_start && ptr + field.len() <= input_end);
    }

    let mut overflow = String::new();
    for i in 0..=MAX_ENTRIES {
        overflow.push_str(&format!("nqn.s{i} 1 1024 4 8 ok\n"));
    }
    assert_eq!(SubsysZnsTable::parse(&overflow), Err(Errno::Eoverflow));
}
