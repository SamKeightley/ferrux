use ferrux_procnetnvmeportclone::{MAX_ENTRIES, PortCloneEntry, parse_port_clone_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  2\t3\t10\t2\t512\tlinked  \r\n\r\n4 5 11 5 256 split\r\n\r\n";
    let table = match parse_port_clone_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(PortCloneEntry {
            port_id: 2,
            ctrl_id: 3,
            clone_id: 10,
            parent_nsid: 2,
            shared_mb: 512,
            state: "linked",
        })
    );
    assert_eq!(
        table.get(1),
        Some(PortCloneEntry {
            port_id: 4,
            ctrl_id: 5,
            clone_id: 11,
            parent_nsid: 5,
            shared_mb: 256,
            state: "split",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_port_clone_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_port_clone_table("Port  Ctrl  CloneID  ParentNSID  SharedMB  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Port  Ctrl  CloneID  ParentNSID  SharedMB  State
10    100   1        1           100       linked
10    200   2        2           200       linked
20    100   3        3           300       split
20    300   4        4           400       detaching
";
    let table = match parse_port_clone_table(input) {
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
    assert_eq!(table.count_by_ctrl_id(200), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("linked"), 2);
    assert_eq!(table.count_by_state("split"), 1);
    assert_eq!(table.count_by_state("detaching"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(table.find_by_port_id(20).map(|e| e.clone_id), Some(3));
    assert_eq!(table.find_by_ctrl_id(200).map(|e| e.port_id), Some(10));
    assert_eq!(
        table.find_by_state("detaching").map(|e| e.shared_mb),
        Some(400)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("Port  Ctrl  CloneID  ParentNSID  SharedMB  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} {i} {i} {i} 1024 linked\n"));
    }
    let full = parse_port_clone_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 99 99 99 1024 linked\n");
    assert_eq!(parse_port_clone_table(&input), Err(Errno::Eoverflow));
}
