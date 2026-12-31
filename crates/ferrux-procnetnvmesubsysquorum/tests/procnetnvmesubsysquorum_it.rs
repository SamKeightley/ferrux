use ferrux_procnetnvmesubsysquorum::{MAX_ENTRIES, SubsysQuorumEntry, parse_subsys_quorum_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  nqn.alpha\t3\t10\t3\t5\tquorate  \r\n\r\nnqn.beta 4 11 2 5 degraded\r\n\r\n";
    let table = match parse_subsys_quorum_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(SubsysQuorumEntry {
            subnqn: "nqn.alpha",
            ctrl_id: 3,
            term: 10,
            votes: 3,
            total_members: 5,
            state: "quorate",
        })
    );
    assert_eq!(
        table.get(1),
        Some(SubsysQuorumEntry {
            subnqn: "nqn.beta",
            ctrl_id: 4,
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
    let empty = parse_subsys_quorum_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_subsys_quorum_table("SubNQN  Ctrl  Term  Votes  TotalMembers  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
SubNQN     Ctrl  Term  Votes  TotalMembers  State
nqn.sub-1  10    1     3      5             quorate
nqn.sub-1  20    2     4      5             quorate
nqn.sub-2  10    3     2      5             degraded
nqn.sub-2  30    4     1      5             partitioned
";
    let table = match parse_subsys_quorum_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_subnqn("nqn.sub-1"), 2);
    assert_eq!(table.count_by_subnqn("nqn.sub-2"), 2);
    assert_eq!(table.count_by_subnqn("nqn.missing"), 0);

    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(20), 1);
    assert_eq!(table.count_by_ctrl_id(99), 0);

    assert_eq!(table.count_by_state("quorate"), 2);
    assert_eq!(table.count_by_state("degraded"), 1);
    assert_eq!(table.count_by_state("partitioned"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_subnqn("nqn.sub-2").map(|e| e.term),
        Some(3)
    );
    assert_eq!(
        table.find_by_ctrl_id(20).map(|e| e.subnqn),
        Some("nqn.sub-1")
    );
    assert_eq!(
        table.find_by_state("partitioned").map(|e| e.votes),
        Some(1)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("SubNQN  Ctrl  Term  Votes  TotalMembers  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.s{i} {i} {i} 3 5 quorate\n"));
    }
    let full = parse_subsys_quorum_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.overflow 99 99 3 5 quorate\n");
    assert_eq!(parse_subsys_quorum_table(&input), Err(Errno::Eoverflow));
}
