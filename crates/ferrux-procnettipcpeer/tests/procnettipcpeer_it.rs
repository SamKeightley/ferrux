use ferrux_procnettipcpeer::{TipcPeerEntry, TipcPeerTable, next_entry, parse_row};
use ferrux_types::Errno;

const WITH_HEADER_CRLF: &str = "\r\nPeer     NodeID    State   Links\r\n\
\r\n\
1.1.2    node-b    UP      2\r\n\
1.1.3    node-c    DOWN    0\r\n\
1.1.4    node-d    UP      1\r\n\
\r\n";

const NO_HEADER: &str = "1.1.10 node-x UP 3\n1.1.11 node-y DOWN 0\n";

#[test]
fn tipc_peer_parse_lookup_and_count() -> Result<(), Errno> {
    let table = TipcPeerTable::parse(WITH_HEADER_CRLF);
    assert_eq!(table.count(), Ok(3));

    let rows: Vec<TipcPeerEntry<'_>> = table.iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rows,
        vec![
            TipcPeerEntry {
                peer_addr: "1.1.2",
                node_id: "node-b",
                state: "UP",
                links: 2,
            },
            TipcPeerEntry {
                peer_addr: "1.1.3",
                node_id: "node-c",
                state: "DOWN",
                links: 0,
            },
            TipcPeerEntry {
                peer_addr: "1.1.4",
                node_id: "node-d",
                state: "UP",
                links: 1,
            },
        ]
    );

    assert_eq!(table.find_by_peer_addr("1.1.3"), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_peer_addr("1.1.99"), Ok(None));

    assert_eq!(table.find_by_node_id("node-d"), Ok(rows.get(2).copied()));
    assert_eq!(table.find_by_node_id("node-z"), Ok(None));

    assert_eq!(table.find_by_state("DOWN"), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_state("UP"), Ok(rows.first().copied()));
    assert_eq!(table.find_by_state("INIT"), Ok(None));

    // Without optional header line.
    let no_hdr = TipcPeerTable::parse(NO_HEADER);
    assert_eq!(no_hdr.count(), Ok(2));
    assert_eq!(
        no_hdr.find_by_peer_addr("1.1.10"),
        Ok(Some(TipcPeerEntry {
            peer_addr: "1.1.10",
            node_id: "node-x",
            state: "UP",
            links: 3,
        }))
    );

    // Empty / blank-only input.
    assert_eq!(TipcPeerTable::parse("  \r\n  ").count(), Ok(0));
    Ok(())
}

#[test]
fn tipc_peer_rejections() {
    assert_eq!(parse_row(""), Err(Errno::Einval));
    assert_eq!(parse_row("   \t  "), Err(Errno::Einval));
    assert_eq!(parse_row("1.1.2 node-b UP"), Err(Errno::Einval));
    assert_eq!(parse_row("1.1.2 node-b UP 2 extra"), Err(Errno::Einval));
    assert_eq!(parse_row("1.1.2 node-b UP abc"), Err(Errno::Einval));
    assert_eq!(parse_row("1.1.2 node-b UP -1"), Err(Errno::Einval));
    assert_eq!(
        parse_row("1.1.2 node-b UP 999999999999999"),
        Err(Errno::Einval)
    );
    assert_eq!(next_entry("bad row\n"), Err(Errno::Einval));
}
