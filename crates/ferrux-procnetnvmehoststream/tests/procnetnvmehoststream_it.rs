use ferrux_procnetnvmehoststream::{HostStreamEntry, MAX_ENTRIES, parse_host_stream_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() {
    let input = concat!(
        "\r\n",
        "HostNQN  Ctrl  NSID  StreamId  GranBlocks  State\r\n",
        "\r\n",
        "nqn.2026-01.org.ferrux:host-a  10  1  1  64    open\r\n",
        "nqn.2026-01.org.ferrux:host-a  10  2  2  128   open\r\n",
        "   \r\n",
        "nqn.2026-01.org.ferrux:host-b  20  1  3  256   closed\r\n",
        "nqn.2026-01.org.ferrux:host-c  30  3  0  0     disabled\r\n",
        "\r\n",
    );

    let table = match parse_host_stream_table(input) {
        Ok(t) => t,
        Err(e) => panic!("expected valid table, got {e:?}"),
    };

    assert!(table.has_header());
    assert_eq!(table.len(), 4);
    assert!(!table.is_empty());

    assert_eq!(
        table.get(0),
        Some(&HostStreamEntry {
            hostnqn: "nqn.2026-01.org.ferrux:host-a",
            ctrl_id: 10,
            nsid: 1,
            stream_id: 1,
            gran_blocks: 64,
            state: "open",
        })
    );
    assert_eq!(
        table
            .find_by_hostnqn("nqn.2026-01.org.ferrux:host-a")
            .map(|e| e.nsid),
        Some(1)
    );
    assert_eq!(table.count_by_hostnqn("nqn.2026-01.org.ferrux:host-a"), 2);
    assert_eq!(table.find_by_hostnqn("nqn.missing"), None);
    assert_eq!(table.count_by_hostnqn("nqn.missing"), 0);

    assert_eq!(table.find_by_ctrl_id(10).map(|e| e.stream_id), Some(1));
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(99), 0);

    assert_eq!(table.find_by_state("open").map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.count_by_state("open"), 2);
    assert_eq!(table.find_by_state("closed").map(|e| e.gran_blocks), Some(256));
    assert_eq!(table.count_by_state("unknown"), 0);
}

#[test]
fn parses_headerless_and_empty_inputs() {
    let empty = match parse_host_stream_table("  \r\n\n\t\r\n") {
        Ok(t) => t,
        Err(e) => panic!("expected empty table, got {e:?}"),
    };
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let headerless = "nqn.2026-01.org.ferrux:host-z 5 2 4 512 open\n";
    let table = match parse_host_stream_table(headerless) {
        Ok(t) => t,
        Err(e) => panic!("expected headerless table, got {e:?}"),
    };
    assert!(!table.has_header());
    assert_eq!(table.len(), 1);
    assert_eq!(table.find_by_ctrl_id(5).map(|e| e.state), Some("open"));
}

#[test]
fn enforces_exact_capacity_and_overflow() {
    let mut exact = String::from("HostNQN  Ctrl  NSID  StreamId  GranBlocks  State\n");
    for idx in 0..MAX_ENTRIES {
        exact.push_str(&format!(
            "nqn.2026-01.org.ferrux:h{idx} {idx} 1 {idx} 64 open\n"
        ));
    }

    let table = match parse_host_stream_table(&exact) {
        Ok(t) => t,
        Err(e) => panic!("expected max-capacity table, got {e:?}"),
    };
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.count_by_state("open"), MAX_ENTRIES);

    let mut overflow = exact;
    overflow.push_str("nqn.2026-01.org.ferrux:h64 64 1 64 64 open\n");
    assert_eq!(parse_host_stream_table(&overflow), Err(Errno::Eoverflow));
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        // Too few columns
        "nqn.a 1 1 1 64\n",
        // Too many columns
        "nqn.a 1 1 1 64 open extra\n",
        // Invalid ctrl_id
        "nqn.a abc 1 1 64 open\n",
        // Negative nsid
        "nqn.a 1 -1 1 64 open\n",
        // Invalid stream_id
        "nqn.a 1 1 sid 64 open\n",
        // Invalid gran_blocks
        "nqn.a 1 1 1 blocks open\n",
        // Signed prefix not allowed
        "nqn.a +1 1 1 64 open\n",
        // Duplicate header
        "HostNQN Ctrl NSID StreamId GranBlocks State\nHostNQN Ctrl NSID StreamId GranBlocks State\n",
        // Misplaced header after row
        "nqn.a 1 1 1 64 open\nHostNQN Ctrl NSID StreamId GranBlocks State\n",
    ];

    for case in cases {
        assert_eq!(
            parse_host_stream_table(case),
            Err(Errno::Einval),
            "expected Einval for input: {case:?}"
        );
    }
}
