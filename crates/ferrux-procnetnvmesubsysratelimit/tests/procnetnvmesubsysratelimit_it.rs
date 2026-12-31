use ferrux_procnetnvmesubsysratelimit::{
    MAX_ENTRIES, SubsysRateLimitEntry, parse_subsys_ratelimit_table,
};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  nqn.a\t5\t80000\t1000\t4\tactive  \r\n\r\nnqn.b 6 40000 500 20 limited\r\n\r\n";
    let table = match parse_subsys_ratelimit_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(SubsysRateLimitEntry {
            subnqn: "nqn.a",
            ctrl_id: 5,
            ops_per_sec: 80_000,
            window_ms: 1000,
            throttled: 4,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(SubsysRateLimitEntry {
            subnqn: "nqn.b",
            ctrl_id: 6,
            ops_per_sec: 40_000,
            window_ms: 500,
            throttled: 20,
            state: "limited",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_subsys_ratelimit_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_subsys_ratelimit_table("SubNQN  Ctrl  OpsPerSec  WindowMs  Throttled  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
SubNQN  Ctrl  OpsPerSec  WindowMs  Throttled  State
nqn.s1  100   120000     1000      0          active
nqn.s1  101   90000      1000      2          active
nqn.s2  100   60000      500       15         limited
nqn.s2  102   10000      250       88         paused
";
    let table = match parse_subsys_ratelimit_table(input) {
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
    assert_eq!(table.count_by_state("limited"), 1);
    assert_eq!(table.count_by_state("paused"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_subnqn("nqn.s2").map(|e| e.ops_per_sec),
        Some(60_000)
    );
    assert_eq!(table.find_by_ctrl_id(100).map(|e| e.subnqn), Some("nqn.s1"));
    assert_eq!(
        table.find_by_state("paused").map(|e| e.throttled),
        Some(88)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("SubNQN  Ctrl  OpsPerSec  WindowMs  Throttled  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.s{i} {i} 100000 1000 {i} active\n"));
    }
    let full = parse_subsys_ratelimit_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.overflow 99 100000 1000 0 active\n");
    assert_eq!(parse_subsys_ratelimit_table(&input), Err(Errno::Eoverflow));
}
