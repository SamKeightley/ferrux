use ferrux_procnetnvmeportverify::{MAX_ENTRIES, PortVerifyTable};
use ferrux_types::Errno;

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = PortVerifyTable::parse("").expect("empty input should parse");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.total_verify_mbps(), 0);
    assert_eq!(empty.total_timeouts(), 0);

    let ws_only = PortVerifyTable::parse("   \r\n\t\n").expect("whitespace should parse");
    assert!(ws_only.is_empty());

    let header_only = PortVerifyTable::parse("Port  Nsid  VerifyMbps  AvgUs  Timeouts  State\n")
        .expect("header-only input should parse");
    assert!(header_only.is_empty());
    assert_eq!(header_only.find_by_port_id(1), None);
}

#[test]
fn parses_multi_entry_with_header_and_lookups() {
    let input = "\
Port  Nsid  VerifyMbps  AvgUs  Timeouts  State
1     1     3200        75     0         nominal
2     1     1600        180    2         warm
2     2     400         510    5         degraded
";
    let table = PortVerifyTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert_eq!(table.total_verify_mbps(), 5200);
    assert_eq!(table.total_timeouts(), 7);

    let first = table.find_by_port_id(1).expect("port 1 should exist");
    assert_eq!(first.nsid, 1);
    assert_eq!(first.verify_mbps, 3200);
    assert_eq!(first.avg_us, 75);
    assert_eq!(first.timeouts, 0);
    assert_eq!(first.state, "nominal");

    let by_nsid = table.find_by_nsid(2).expect("nsid 2 should exist");
    assert_eq!(by_nsid.port_id, 2);
    assert_eq!(by_nsid.avg_us, 510);
    assert_eq!(by_nsid.state, "degraded");

    let by_state = table
        .find_by_state("warm")
        .expect("warm state should exist");
    assert_eq!(by_state.port_id, 2);
    assert_eq!(by_state.nsid, 1);
    assert_eq!(by_state.timeouts, 2);

    assert_eq!(table.count_by_port_id(2), 2);
    assert_eq!(table.count_by_nsid(1), 2);
    assert_eq!(table.count_by_state("degraded"), 1);
    assert_eq!(table.find_by_port_id(99), None);
    assert_eq!(table.find_by_nsid(999), None);
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn parses_headerless_with_crlf_and_blank_lines() {
    let input = "\r\n  10  4  1200  90  0  nominal \r\n\r\n  11  5  600  240  1  slow\r\n";
    let table = PortVerifyTable::parse(input).expect("headerless CRLF input should parse");
    assert_eq!(table.len(), 2);

    let first = table.as_slice().first().copied().expect("first entry");
    assert_eq!(first.port_id, 10);
    assert_eq!(first.nsid, 4);
    assert_eq!(first.verify_mbps, 1200);
    assert_eq!(first.avg_us, 90);
    assert_eq!(first.timeouts, 0);
    assert_eq!(first.state, "nominal");

    let second = table.as_slice().get(1).copied().expect("second entry");
    assert_eq!(second.port_id, 11);
    assert_eq!(second.nsid, 5);
    assert_eq!(second.verify_mbps, 600);
    assert_eq!(second.avg_us, 240);
    assert_eq!(second.timeouts, 1);
    assert_eq!(second.state, "slow");
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = "\
Port  Nsid  VerifyMbps  AvgUs  Timeouts  State
Port  Nsid  VerifyMbps  AvgUs  Timeouts  State
1 1 100 50 0 nominal
";
    assert_eq!(PortVerifyTable::parse(dup), Err(Errno::Einval));

    let misplaced = "\
1 1 100 50 0 nominal
Port  Nsid  VerifyMbps  AvgUs  Timeouts  State
";
    assert_eq!(PortVerifyTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_and_column_mismatch_rows() {
    assert_eq!(PortVerifyTable::parse("1 2 3 4 5"), Err(Errno::Einval));
    assert_eq!(
        PortVerifyTable::parse("1 2 3 4 5 nominal extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        PortVerifyTable::parse("65536 1 100 50 0 nominal"),
        Err(Errno::Einval)
    );
    assert_eq!(
        PortVerifyTable::parse("1 not_u32 100 50 0 nominal"),
        Err(Errno::Einval)
    );
    assert_eq!(
        PortVerifyTable::parse("1 1 -100 50 0 nominal"),
        Err(Errno::Einval)
    );
    assert_eq!(
        PortVerifyTable::parse("1 1 100 bad 0 nominal"),
        Err(Errno::Einval)
    );
    assert_eq!(
        PortVerifyTable::parse("1 1 100 50 bad nominal"),
        Err(Errno::Einval)
    );
}

#[test]
fn slices_borrow_directly_from_input_buffer() {
    let input = "7 3 2200 110 1 throttled\n";
    let table = PortVerifyTable::parse(input).expect("valid row should parse");
    let entry = table.as_slice().first().copied().expect("entry exists");

    let input_start = input.as_ptr() as usize;
    let input_end = input_start + input.len();
    let state_ptr = entry.state.as_ptr() as usize;
    assert!(state_ptr >= input_start && state_ptr + entry.state.len() <= input_end);

    let mut overflow = String::new();
    for i in 0..=MAX_ENTRIES {
        overflow.push_str(&format!("{i} 1 100 50 0 nominal\n"));
    }
    assert_eq!(PortVerifyTable::parse(&overflow), Err(Errno::Eoverflow));
}
