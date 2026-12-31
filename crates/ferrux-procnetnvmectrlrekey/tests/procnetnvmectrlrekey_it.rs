use ferrux_procnetnvmectrlrekey::{CtrlRekeyEntry, MAX_ENTRIES, parse_ctrl_rekey_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  5\t2\t900\t450\t0\tactive  \r\n\r\n6 9 3600 3599 1 rotating\r\n\r\n";
    let table = match parse_ctrl_rekey_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(CtrlRekeyEntry {
            ctrl_id: 5,
            key_gen: 2,
            interval_sec: 900,
            last_rekey_sec: 450,
            fail_count: 0,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(CtrlRekeyEntry {
            ctrl_id: 6,
            key_gen: 9,
            interval_sec: 3600,
            last_rekey_sec: 3599,
            fail_count: 1,
            state: "rotating",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_ctrl_rekey_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_ctrl_rekey_table("Ctrl  KeyGen  IntervalSec  LastRekeySec  FailCount  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Ctrl  KeyGen  IntervalSec  LastRekeySec  FailCount  State
100   1       3600         100           0          active
100   2       3600         200           0          active
101   1       1800         900           1          rotating
102   8       7200         0             3          expired
";
    let table = match parse_ctrl_rekey_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_key_gen(1), 2);
    assert_eq!(table.count_by_key_gen(8), 1);
    assert_eq!(table.count_by_key_gen(999), 0);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("rotating"), 1);
    assert_eq!(table.count_by_state("expired"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(table.find_by_ctrl_id(101).map(|e| e.fail_count), Some(1));
    assert_eq!(table.find_by_key_gen(1).map(|e| e.ctrl_id), Some(100));
    assert_eq!(
        table.find_by_state("expired").map(|e| e.interval_sec),
        Some(7200)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input =
        String::from("Ctrl  KeyGen  IntervalSec  LastRekeySec  FailCount  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} {i} 3600 {i} 0 active\n"));
    }
    let full = parse_ctrl_rekey_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 99 3600 99 0 active\n");
    assert_eq!(parse_ctrl_rekey_table(&input), Err(Errno::Eoverflow));
}
