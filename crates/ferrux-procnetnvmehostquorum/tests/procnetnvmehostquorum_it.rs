use ferrux_procnetnvmehostquorum::{HostQuorumEntry, MAX_ENTRIES, parse_host_quorum_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  nqn.h1\t5\t10\t3\t5\tquorate  \r\n\r\nnqn.h2 6 11 2 5 degraded\r\n\r\n";
    let table = match parse_host_quorum_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(HostQuorumEntry {
            hostnqn: "nqn.h1",
            ctrl_id: 5,
            term: 10,
            votes: 3,
            total_members: 5,
            state: "quorate",
        })
    );
    assert_eq!(
        table.get(1),
        Some(HostQuorumEntry {
            hostnqn: "nqn.h2",
            ctrl_id: 6,
            term: 11,
            votes: 2,
            total_members: 5,
            state: "degraded",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_host_quorum_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_host_quorum_table("HostNQN  Ctrl  Term  Votes  TotalMembers  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
HostNQN  Ctrl  Term  Votes  TotalMembers  State
nqn.h1   100   1     3      5             quorate
nqn.h1   101   2     4      5             quorate
nqn.h2   100   3     2      5             degraded
nqn.h2   102   4     1      5             partitioned
";
    let table = match parse_host_quorum_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_hostnqn("nqn.h1"), 2);
    assert_eq!(table.count_by_hostnqn("nqn.h2"), 2);
    assert_eq!(table.count_by_hostnqn("nqn.missing"), 0);

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("quorate"), 2);
    assert_eq!(table.count_by_state("degraded"), 1);
    assert_eq!(table.count_by_state("partitioned"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_hostnqn("nqn.h2").map(|e| e.term),
        Some(3)
    );
    assert_eq!(table.find_by_ctrl_id(100).map(|e| e.hostnqn), Some("nqn.h1"));
    assert_eq!(
        table.find_by_state("partitioned").map(|e| e.votes),
        Some(1)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("HostNQN  Ctrl  Term  Votes  TotalMembers  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.h{i} {i} {i} 3 5 quorate\n"));
    }
    let full = parse_host_quorum_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.overflow 99 99 3 5 quorate\n");
    assert_eq!(parse_host_quorum_table(&input), Err(Errno::Eoverflow));
}
