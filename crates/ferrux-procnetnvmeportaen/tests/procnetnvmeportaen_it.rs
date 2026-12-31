use ferrux_procnetnvmeportaen::{
    NvmePortAenEntry, count_by_event_type, count_by_port_id, count_by_state, find_by_event_type,
    find_by_port_id, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
Port  EventType  Masked  Sent  Dropped  State
1  ns-attr  false  120  0  active

1  ana-change  1  50  12  throttled
2  ns-attr  no  80  3  active
";

    let empty = NvmePortAenEntry {
        port_id: 0,
        event_type: "",
        masked: false,
        sent_cnt: 0,
        dropped_cnt: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_port_id(slice, 1).ok_or(Errno::Einval)?;
    assert_eq!(e0.event_type, "ns-attr");
    assert!(!e0.masked);
    assert_eq!(e0.sent_cnt, 120);
    assert_eq!(e0.dropped_cnt, 0);
    assert_eq!(e0.state, "active");

    let e_ev = find_by_event_type(slice, "ana-change").ok_or(Errno::Einval)?;
    assert_eq!(e_ev.port_id, 1);
    assert!(e_ev.masked);
    assert_eq!(e_ev.dropped_cnt, 12);
    assert_eq!(e_ev.state, "throttled");

    let e_st = find_by_state(slice, "throttled").ok_or(Errno::Einval)?;
    assert_eq!(e_st.event_type, "ana-change");

    assert_eq!(count_by_port_id(slice, 1), 2);
    assert_eq!(count_by_port_id(slice, 2), 1);
    assert_eq!(count_by_event_type(slice, "ns-attr"), 2);
    assert_eq!(count_by_state(slice, "active"), 2);
    assert_eq!(count_by_state(slice, "throttled"), 1);
    assert!(find_by_port_id(slice, 99).is_none());
    assert!(find_by_event_type(slice, "discovery").is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("Port  EventType  Masked  Sent  Dropped  State"),
        Ok(None)
    );
    assert_eq!(parse_line("1 ns-attr false 10 0"), Err(Errno::Einval));
    assert_eq!(
        parse_line("1 ns-attr false 10 0 active extra"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("70000 ns-attr false 10 0 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 ns-attr maybe 10 0 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 ns-attr true -1 0 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 ns-attr 0 10 bad active"), Err(Errno::Einval));

    let table = "\
1 ns-attr 0 10 0 active
2 ana-change 1 5 2 throttled
";
    let empty = NvmePortAenEntry {
        port_id: 0,
        event_type: "",
        masked: false,
        sent_cnt: 0,
        dropped_cnt: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
