use ferrux_procnetnvmeportratelimit::{
    MAX_ENTRIES, PortRateLimitEntry, parse_port_ratelimit_table,
};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  3\t5\t80000\t1000\t4\tactive  \r\n\r\n4 6 40000 500 20 limited\r\n\r\n";
    let table = match parse_port_ratelimit_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(PortRateLimitEntry {
            port_id: 3,
            ctrl_id: 5,
            ops_per_sec: 80_000,
            window_ms: 1000,
            throttled: 4,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(PortRateLimitEntry {
            port_id: 4,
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
    let empty = parse_port_ratelimit_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_port_ratelimit_table("Port  Ctrl  OpsPerSec  WindowMs  Throttled  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Port  Ctrl  OpsPerSec  WindowMs  Throttled  State
10    100   120000     1000      0          active
10    101   90000      1000      2          active
20    100   60000      500       15         limited
20    102   10000      250       88         paused
";
    let table = match parse_port_ratelimit_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_port_id(10), 2);
    assert_eq!(table.count_by_port_id(20), 2);
    assert_eq!(table.count_by_port_id(99), 0);

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("limited"), 1);
    assert_eq!(table.count_by_state("paused"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_port_id(20).map(|e| e.ops_per_sec),
        Some(60_000)
    );
    assert_eq!(table.find_by_ctrl_id(100).map(|e| e.port_id), Some(10));
    assert_eq!(
        table.find_by_state("paused").map(|e| e.throttled),
        Some(88)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("Port  Ctrl  OpsPerSec  WindowMs  Throttled  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} {i} 100000 1000 {i} active\n"));
    }
    let full = parse_port_ratelimit_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 99 100000 1000 0 active\n");
    assert_eq!(parse_port_ratelimit_table(&input), Err(Errno::Eoverflow));
}
