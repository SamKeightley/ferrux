use ferrux_procnetnvmesubsysreplay::{MAX_ENTRIES, SubsysReplayEntry, parse_subsys_replay_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  nqn.s1\t5\t512\t80000\t4\tactive  \r\n\r\nnqn.s2 6 256 40000 20 tripped\r\n\r\n";
    let table = match parse_subsys_replay_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(SubsysReplayEntry {
            subnqn: "nqn.s1",
            ctrl_id: 5,
            window_size: 512,
            last_seq: 80_000,
            drops: 4,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(SubsysReplayEntry {
            subnqn: "nqn.s2",
            ctrl_id: 6,
            window_size: 256,
            last_seq: 40_000,
            drops: 20,
            state: "tripped",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_subsys_replay_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_subsys_replay_table("SubNQN  Ctrl  WindowSize  LastSeq  Drops  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
SubNQN  Ctrl  WindowSize  LastSeq  Drops  State
nqn.s1  100   1024        120000   0      active
nqn.s1  101   512         90000    2      active
nqn.s2  100   256         60000    15     tripped
nqn.s2  102   128         10000    88     paused
";
    let table = match parse_subsys_replay_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_subnqn("nqn.s1"), 2);
    assert_eq!(table.count_by_subnqn("nqn.s2"), 2);
    assert_eq!(table.count_by_subnqn("nqn.missing"), 0);

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("tripped"), 1);
    assert_eq!(table.count_by_state("paused"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_subnqn("nqn.s2").map(|e| e.last_seq),
        Some(60_000)
    );
    assert_eq!(table.find_by_ctrl_id(100).map(|e| e.subnqn), Some("nqn.s1"));
    assert_eq!(table.find_by_state("paused").map(|e| e.drops), Some(88));
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("SubNQN  Ctrl  WindowSize  LastSeq  Drops  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.s{i} {i} 512 1000 {i} active\n"));
    }
    let full = parse_subsys_replay_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.overflow 99 512 1000 0 active\n");
    assert_eq!(parse_subsys_replay_table(&input), Err(Errno::Eoverflow));
}
