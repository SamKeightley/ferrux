use ferrux_procnetrds::{RdsSocketEntry, RdsSocketTable, next_entry, parse_row};
use ferrux_types::Errno;

const WITH_HEADER_CRLF: &str = "\r\nLocal            Remote           Snd-Q  Rcv-Q  Inode\r\n\
\r\n\
10.0.0.1:4000    10.0.0.2:4001    128    256    1001\r\n\
10.0.0.3:5000    0.0.0.0:0        0      64     1002\r\n\
[::1]:6000       [::2]:6001       512    0      9876543210\r\n\
\r\n";

const NO_HEADER: &str = "127.0.0.1:7000 127.0.0.1:7001 10 20 55\n";

#[test]
fn rds_parse_lookup_counts_and_totals() -> Result<(), Errno> {
    let table = RdsSocketTable::parse(WITH_HEADER_CRLF);
    assert_eq!(table.count(), Ok(3));
    assert_eq!(table.total_snd_q(), Ok(640));
    assert_eq!(table.total_rcv_q(), Ok(320));

    let rows: Vec<RdsSocketEntry<'_>> = table.iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rows,
        vec![
            RdsSocketEntry {
                local_addr: "10.0.0.1",
                local_port: 4000,
                remote_addr: "10.0.0.2",
                remote_port: 4001,
                snd_q: 128,
                rcv_q: 256,
                inode: 1001,
            },
            RdsSocketEntry {
                local_addr: "10.0.0.3",
                local_port: 5000,
                remote_addr: "0.0.0.0",
                remote_port: 0,
                snd_q: 0,
                rcv_q: 64,
                inode: 1002,
            },
            RdsSocketEntry {
                local_addr: "[::1]",
                local_port: 6000,
                remote_addr: "[::2]",
                remote_port: 6001,
                snd_q: 512,
                rcv_q: 0,
                inode: 9_876_543_210,
            },
        ]
    );

    assert_eq!(table.find_by_local_port(5000), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_local_port(9999), Ok(None));

    assert_eq!(table.find_by_inode(9_876_543_210), Ok(rows.get(2).copied()));
    assert_eq!(table.find_by_inode(42), Ok(None));

    assert_eq!(table.find_by_local_addr("10.0.0.1"), Ok(rows.first().copied()));
    assert_eq!(table.find_by_local_addr("192.0.2.1"), Ok(None));

    // Without optional header line.
    let no_hdr = RdsSocketTable::parse(NO_HEADER);
    assert_eq!(no_hdr.count(), Ok(1));
    assert_eq!(no_hdr.total_snd_q(), Ok(10));
    assert_eq!(no_hdr.total_rcv_q(), Ok(20));

    // Empty / blank-only input.
    let empty = RdsSocketTable::parse("  \r\n  ");
    assert_eq!(empty.count(), Ok(0));
    assert_eq!(empty.total_snd_q(), Ok(0));
    assert_eq!(empty.total_rcv_q(), Ok(0));
    Ok(())
}

#[test]
fn rds_rejections() {
    assert_eq!(parse_row(""), Err(Errno::Einval));
    assert_eq!(parse_row("   \t  "), Err(Errno::Einval));
    assert_eq!(parse_row("10.0.0.1:4000 10.0.0.2:4001 0 0"), Err(Errno::Einval));
    assert_eq!(
        parse_row("10.0.0.1:4000 10.0.0.2:4001 0 0 1 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("10.0.0.1 10.0.0.2:4001 0 0 1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row(":4000 10.0.0.2:4001 0 0 1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("10.0.0.1: 10.0.0.2:4001 0 0 1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("10.0.0.1:70000 10.0.0.2:4001 0 0 1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("10.0.0.1:4000 10.0.0.2:abc 0 0 1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("10.0.0.1:4000 10.0.0.2:4001 abc 0 1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("10.0.0.1:4000 10.0.0.2:4001 0 999999999999999 1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_row("10.0.0.1:4000 10.0.0.2:4001 0 0 -5"),
        Err(Errno::Einval)
    );
    assert_eq!(next_entry("bad row\n"), Err(Errno::Einval));
}
