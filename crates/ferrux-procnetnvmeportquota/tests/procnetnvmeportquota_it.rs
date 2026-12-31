use ferrux_procnetnvmeportquota::{MAX_ENTRIES, PortQuotaEntry, parse_port_quota_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  3\t5\t100000\t1200\t2048\tenforced  \r\n\r\n4 6 50000 800 512 throttled\r\n\r\n";
    let table = match parse_port_quota_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(PortQuotaEntry {
            port_id: 3,
            ctrl_id: 5,
            max_iops: 100_000,
            max_mbps: 1200,
            burst_kb: 2048,
            state: "enforced",
        })
    );
    assert_eq!(
        table.get(1),
        Some(PortQuotaEntry {
            port_id: 4,
            ctrl_id: 6,
            max_iops: 50_000,
            max_mbps: 800,
            burst_kb: 512,
            state: "throttled",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_port_quota_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_port_quota_table("Port  Ctrl  MaxIOPS  MaxMBps  BurstKB  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Port  Ctrl  MaxIOPS  MaxMBps  BurstKB  State
10    100   200000   2400     4096     enforced
10    101   150000   1800     2048     enforced
20    100   80000    1000     1024     throttled
20    102   20000    250      512      bypassed
";
    let table = match parse_port_quota_table(input) {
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

    assert_eq!(table.count_by_state("enforced"), 2);
    assert_eq!(table.count_by_state("throttled"), 1);
    assert_eq!(table.count_by_state("bypassed"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_port_id(20).map(|e| e.max_iops),
        Some(80_000)
    );
    assert_eq!(table.find_by_ctrl_id(100).map(|e| e.port_id), Some(10));
    assert_eq!(
        table.find_by_state("bypassed").map(|e| e.burst_kb),
        Some(512)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("Port  Ctrl  MaxIOPS  MaxMBps  BurstKB  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} {i} 100000 1024 4096 enforced\n"));
    }
    let full = parse_port_quota_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 99 100000 1024 4096 enforced\n");
    assert_eq!(parse_port_quota_table(&input), Err(Errno::Eoverflow));
}
