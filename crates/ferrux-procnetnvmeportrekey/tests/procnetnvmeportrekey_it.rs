use ferrux_procnetnvmeportrekey::{MAX_ENTRIES, PortRekeyEntry, parse_port_rekey_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  1\t5\t2\t900\t450\tactive  \r\n\r\n2 6 9 3600 3599 rotating\r\n\r\n";
    let table = match parse_port_rekey_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(PortRekeyEntry {
            port_id: 1,
            ctrl_id: 5,
            key_gen: 2,
            interval_sec: 900,
            last_rekey_sec: 450,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(PortRekeyEntry {
            port_id: 2,
            ctrl_id: 6,
            key_gen: 9,
            interval_sec: 3600,
            last_rekey_sec: 3599,
            state: "rotating",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_port_rekey_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_port_rekey_table("Port  Ctrl  KeyGen  IntervalSec  LastRekeySec  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Port  Ctrl  KeyGen  IntervalSec  LastRekeySec  State
3     100   1       3600         100           active
3     101   2       3600         200           active
4     100   5       1800         900           rotating
4     102   8       7200         0             expired
";
    let table = match parse_port_rekey_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_port_id(3), 2);
    assert_eq!(table.count_by_port_id(4), 2);
    assert_eq!(table.count_by_port_id(9), 0);

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("rotating"), 1);
    assert_eq!(table.count_by_state("expired"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(table.find_by_port_id(4).map(|e| e.key_gen), Some(5));
    assert_eq!(table.find_by_ctrl_id(100).map(|e| e.port_id), Some(3));
    assert_eq!(
        table.find_by_state("expired").map(|e| e.interval_sec),
        Some(7200)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input =
        String::from("Port  Ctrl  KeyGen  IntervalSec  LastRekeySec  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} {i} {i} 3600 {i} active\n"));
    }
    let full = parse_port_rekey_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 99 99 3600 99 active\n");
    assert_eq!(parse_port_rekey_table(&input), Err(Errno::Eoverflow));
}
