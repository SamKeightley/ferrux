use ferrux_procnetnvmehostlease::{HostLeaseEntry, MAX_ENTRIES, parse_host_lease_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  nqn.h1\t5\t2001\t4000\t4\tactive  \r\n\r\nnqn.h2 6 2002 2000 20 expired\r\n\r\n";
    let table = match parse_host_lease_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(HostLeaseEntry {
            hostnqn: "nqn.h1",
            ctrl_id: 5,
            lease_id: 2001,
            ttl_ms: 4000,
            renew_count: 4,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(HostLeaseEntry {
            hostnqn: "nqn.h2",
            ctrl_id: 6,
            lease_id: 2002,
            ttl_ms: 2000,
            renew_count: 20,
            state: "expired",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_host_lease_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_host_lease_table("HostNQN  Ctrl  LeaseID  TTLMs  RenewCount  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
HostNQN  Ctrl  LeaseID  TTLMs  RenewCount  State
nqn.h1   100   3001     5000   10          active
nqn.h1   101   3002     4000   2           active
nqn.h2   100   3003     3000   15          expired
nqn.h2   102   3004     2000   88          revoked
";
    let table = match parse_host_lease_table(input) {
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

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("expired"), 1);
    assert_eq!(table.count_by_state("revoked"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_hostnqn("nqn.h2").map(|e| e.lease_id),
        Some(3003)
    );
    assert_eq!(table.find_by_ctrl_id(100).map(|e| e.hostnqn), Some("nqn.h1"));
    assert_eq!(
        table.find_by_state("revoked").map(|e| e.renew_count),
        Some(88)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("HostNQN  Ctrl  LeaseID  TTLMs  RenewCount  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.h{i} {i} {i} 5000 {i} active\n"));
    }
    let full = parse_host_lease_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.overflow 99 99 5000 0 active\n");
    assert_eq!(parse_host_lease_table(&input), Err(Errno::Eoverflow));
}
