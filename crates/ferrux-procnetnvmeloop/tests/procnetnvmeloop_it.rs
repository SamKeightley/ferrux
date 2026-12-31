use ferrux_procnetnvmeloop::{NvmeLoopEntry, NvmeLoopTable, next_entry, parse_row};
use ferrux_types::Errno;

const WITH_HEADER_CRLF: &str = "\r\nCtrl   SubNQN                                 State       Queues  Namespaces\r\n\
\r\n\
nvme0  nqn.2026-01.org.ferrux:loop0           live        4       2\r\n\
nvme1  nqn.2026-01.org.ferrux:loop1           connecting  2       1\r\n\
nvme2  nqn.2026-01.org.ferrux:loop2           live        8       4\r\n\
\r\n";

const NO_HEADER: &str = "nvme9 nqn.2026-01.org.ferrux:local live 1 1\n";

#[test]
fn nvmeloop_parse_lookup_and_count() -> Result<(), Errno> {
    let table = NvmeLoopTable::parse(WITH_HEADER_CRLF);
    assert_eq!(table.count(), Ok(3));

    let rows: Vec<NvmeLoopEntry<'_>> = table.iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rows,
        vec![
            NvmeLoopEntry {
                ctrl_id: "nvme0",
                subnqn: "nqn.2026-01.org.ferrux:loop0",
                state: "live",
                queue_count: 4,
                namespaces: 2,
            },
            NvmeLoopEntry {
                ctrl_id: "nvme1",
                subnqn: "nqn.2026-01.org.ferrux:loop1",
                state: "connecting",
                queue_count: 2,
                namespaces: 1,
            },
            NvmeLoopEntry {
                ctrl_id: "nvme2",
                subnqn: "nqn.2026-01.org.ferrux:loop2",
                state: "live",
                queue_count: 8,
                namespaces: 4,
            },
        ]
    );

    assert_eq!(table.find_by_ctrl_id("nvme1"), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_ctrl_id("nvme99"), Ok(None));

    assert_eq!(
        table.find_by_subnqn("nqn.2026-01.org.ferrux:loop2"),
        Ok(rows.get(2).copied())
    );
    assert_eq!(table.find_by_subnqn("nqn.missing"), Ok(None));

    assert_eq!(table.find_by_state("connecting"), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_state("live"), Ok(rows.first().copied()));
    assert_eq!(table.find_by_state("dead"), Ok(None));

    // Without optional header line.
    let no_hdr = NvmeLoopTable::parse(NO_HEADER);
    assert_eq!(no_hdr.count(), Ok(1));
    assert_eq!(
        no_hdr.find_by_ctrl_id("nvme9"),
        Ok(Some(NvmeLoopEntry {
            ctrl_id: "nvme9",
            subnqn: "nqn.2026-01.org.ferrux:local",
            state: "live",
            queue_count: 1,
            namespaces: 1,
        }))
    );

    // Empty / blank-only input.
    assert_eq!(NvmeLoopTable::parse("  \r\n  ").count(), Ok(0));
    Ok(())
}

#[test]
fn nvmeloop_rejections() {
    assert_eq!(parse_row(""), Err(Errno::Einval));
    assert_eq!(parse_row("   \t  "), Err(Errno::Einval));
    assert_eq!(
        parse_row("nvme0 nqn.test live 4"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 nqn.test live 4 2 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 nqn.test live abc 2"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 nqn.test live 4 -1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("nvme0 nqn.test live 999999999999999 2"),
        Err(Errno::Einval)
    );
    assert_eq!(next_entry("bad row\n"), Err(Errno::Einval));
}
