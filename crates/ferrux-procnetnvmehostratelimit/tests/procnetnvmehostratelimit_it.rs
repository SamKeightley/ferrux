use ferrux_procnetnvmehostratelimit::{
    HostRateLimitEntry, MAX_ENTRIES, parse_host_ratelimit_table,
};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  nqn.2026-12.io.ferrux:h1\t5\t80000\t1000\t4\tactive  \r\n\r\nnqn.2026-12.io.ferrux:h2 6 40000 500 20 limited\r\n\r\n";
    let table = match parse_host_ratelimit_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(HostRateLimitEntry {
            hostnqn: "nqn.2026-12.io.ferrux:h1",
            ctrl_id: 5,
            ops_per_sec: 80_000,
            window_ms: 1000,
            throttled: 4,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(HostRateLimitEntry {
            hostnqn: "nqn.2026-12.io.ferrux:h2",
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
    let empty = parse_host_ratelimit_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_host_ratelimit_table("HostNQN  Ctrl  OpsPerSec  WindowMs  Throttled  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
HostNQN  Ctrl  OpsPerSec  WindowMs  Throttled  State
nqn.2026-12.io.ferrux:alpha  100  120000  1000  0   active
nqn.2026-12.io.ferrux:alpha  101  90000   1000  2   active
nqn.2026-12.io.ferrux:beta   100  60000   500   15  limited
nqn.2026-12.io.ferrux:beta   102  10000   250   88  paused
";
    let table = match parse_host_ratelimit_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_hostnqn("nqn.2026-12.io.ferrux:alpha"), 2);
    assert_eq!(table.count_by_hostnqn("nqn.2026-12.io.ferrux:beta"), 2);
    assert_eq!(table.count_by_hostnqn("nqn.2026-12.io.ferrux:none"), 0);

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("limited"), 1);
    assert_eq!(table.count_by_state("paused"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_hostnqn("nqn.2026-12.io.ferrux:beta").map(|e| e.ops_per_sec),
        Some(60_000)
    );
    assert_eq!(
        table.find_by_ctrl_id(100).map(|e| e.hostnqn),
        Some("nqn.2026-12.io.ferrux:alpha")
    );
    assert_eq!(
        table.find_by_state("paused").map(|e| e.throttled),
        Some(88)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("HostNQN  Ctrl  OpsPerSec  WindowMs  Throttled  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.test:h{i} {i} 100000 1000 {i} active\n"));
    }
    let full = parse_host_ratelimit_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.test:overflow 99 100000 1000 0 active\n");
    assert_eq!(parse_host_ratelimit_table(&input), Err(Errno::Eoverflow));
}
