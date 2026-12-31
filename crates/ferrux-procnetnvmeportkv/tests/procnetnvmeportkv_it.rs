use ferrux_procnetnvmeportkv::{MAX_ENTRIES, PortKvTable};
use ferrux_types::Errno;

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = PortKvTable::parse("").expect("empty input should parse");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.total_get_iops(), 0);
    assert_eq!(empty.total_put_iops(), 0);

    let ws_only = PortKvTable::parse("   \r\n\t\n").expect("whitespace should parse");
    assert!(ws_only.is_empty());

    let header_only = PortKvTable::parse("Port  Nsid  GetIops  PutIops  AvgUs  State\n")
        .expect("header-only input should parse");
    assert!(header_only.is_empty());
    assert_eq!(header_only.find_by_port_id(1), None);
}

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let input = "\
Port  Nsid  GetIops  PutIops  AvgUs  State
1     1     120000   40000    85     nominal
2     1     90000    30000    140    warm
2     2     15000    5000     420    congested
";
    let table = PortKvTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert_eq!(table.total_get_iops(), 225_000);
    assert_eq!(table.total_put_iops(), 75_000);

    let first = table.find_by_port_id(1).expect("port 1 should exist");
    assert_eq!(first.nsid, 1);
    assert_eq!(first.get_iops, 120_000);
    assert_eq!(first.put_iops, 40_000);
    assert_eq!(first.avg_us, 85);
    assert_eq!(first.state, "nominal");

    let by_nsid = table.find_by_nsid(2).expect("nsid 2 should exist");
    assert_eq!(by_nsid.port_id, 2);
    assert_eq!(by_nsid.avg_us, 420);
    assert_eq!(by_nsid.state, "congested");

    let by_state = table.find_by_state("warm").expect("warm state should exist");
    assert_eq!(by_state.port_id, 2);
    assert_eq!(by_state.nsid, 1);
    assert_eq!(by_state.put_iops, 30_000);

    assert_eq!(table.count_by_port_id(2), 2);
    assert_eq!(table.count_by_nsid(1), 2);
    assert_eq!(table.count_by_state("congested"), 1);
    assert_eq!(table.find_by_port_id(99), None);
    assert_eq!(table.find_by_nsid(999), None);
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  10  4  50000  20000  60  nominal \r\n\r\n  11  5  10000  2000  310  slow\r\n";
    let table = PortKvTable::parse(input).expect("headerless CRLF input should parse");
    assert_eq!(table.len(), 2);

    let first = table.as_slice().first().copied().expect("first entry");
    assert_eq!(first.port_id, 10);
    assert_eq!(first.nsid, 4);
    assert_eq!(first.get_iops, 50_000);
    assert_eq!(first.put_iops, 20_000);
    assert_eq!(first.avg_us, 60);
    assert_eq!(first.state, "nominal");

    let second = table.as_slice().get(1).copied().expect("second entry");
    assert_eq!(second.port_id, 11);
    assert_eq!(second.nsid, 5);
    assert_eq!(second.get_iops, 10_000);
    assert_eq!(second.put_iops, 2_000);
    assert_eq!(second.avg_us, 310);
    assert_eq!(second.state, "slow");
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
Port  Nsid  GetIops  PutIops  AvgUs  State
Port  Nsid  GetIops  PutIops  AvgUs  State
1 1 100 50 10 nominal
";
    assert_eq!(PortKvTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
1 1 100 50 10 nominal
Port  Nsid  GetIops  PutIops  AvgUs  State
";
    assert_eq!(PortKvTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    assert_eq!(PortKvTable::parse("1 2 3 4 5"), Err(Errno::Einval));
    assert_eq!(
        PortKvTable::parse("1 2 3 4 5 nominal extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        PortKvTable::parse("65536 1 1 1 1 nominal"),
        Err(Errno::Einval)
    );
    assert_eq!(
        PortKvTable::parse("1 not_u32 1 1 1 nominal"),
        Err(Errno::Einval)
    );
    assert_eq!(PortKvTable::parse("1 1 -1 1 1 nominal"), Err(Errno::Einval));
    assert_eq!(
        PortKvTable::parse("1 1 1 bad 1 nominal"),
        Err(Errno::Einval)
    );
    assert_eq!(
        PortKvTable::parse("1 1 1 1 bad nominal"),
        Err(Errno::Einval)
    );
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let input = "7 3 8000 4000 95 throttled\n";
    let table = PortKvTable::parse(input).expect("valid row should parse");
    let entry = table.as_slice().first().copied().expect("entry exists");

    let input_start = input.as_ptr() as usize;
    let input_end = input_start + input.len();
    let state_ptr = entry.state.as_ptr() as usize;
    assert!(state_ptr >= input_start && state_ptr + entry.state.len() <= input_end);

    let mut overflow = String::new();
    for i in 0..=MAX_ENTRIES {
        overflow.push_str(&format!("{i} 1 100 50 10 nominal\n"));
    }
    assert_eq!(PortKvTable::parse(&overflow), Err(Errno::Eoverflow));
}
