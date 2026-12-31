use ferrux_procnetdecnetdev::{DecnetDevEntry, DecnetDevTable, next_entry, parse_header, parse_row};
use ferrux_types::Errno;

const SAMPLE_CRLF: &str = "\r\nName     Flags T1Timer1 T1Timer2 T2Timer1 T2Timer2 T3Timer1 T3Timer2\r\n\
\r\n\
eth0     B     0003     0000     0001     0000     0010     0000\r\n\
eth1     B     0004     0001     0002     0001     0020     0005  1.1  64\r\n\
\r\n";

#[test]
fn decnet_dev_parse_lookup_and_count() -> Result<(), Errno> {
    let table = DecnetDevTable::parse(SAMPLE_CRLF)?;
    assert_eq!(table.count(), Ok(2));

    let rows: Vec<DecnetDevEntry<'_>> = table.iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rows,
        vec![
            DecnetDevEntry {
                name: "eth0",
                flags: "B",
                t1_timer1: 3,
                t1_timer2: 0,
                t2_timer1: 1,
                t2_timer2: 0,
                t3_timer1: 10,
                t3_timer2: 0,
                extra: "",
            },
            DecnetDevEntry {
                name: "eth1",
                flags: "B",
                t1_timer1: 4,
                t1_timer2: 1,
                t2_timer1: 2,
                t2_timer2: 1,
                t3_timer1: 20,
                t3_timer2: 5,
                extra: "1.1  64",
            },
        ]
    );

    assert_eq!(table.find_by_name("eth1"), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_name("lo"), Ok(None));

    // Empty body after valid header.
    let empty_table =
        DecnetDevTable::parse("Name Flags T1Timer1 T1Timer2 T2Timer1 T2Timer2 T3Timer1 T3Timer2\n")?;
    assert_eq!(empty_table.count(), Ok(0));
    assert_eq!(empty_table.find_by_name("eth0"), Ok(None));
    Ok(())
}

#[test]
fn decnet_dev_rejections() {
    // Missing or malformed header.
    assert_eq!(parse_header(""), Err(Errno::Einval));
    assert_eq!(parse_header("   \r\n  "), Err(Errno::Einval));
    assert_eq!(
        parse_header("Name Flags T1Timer1 T1Timer2 T2Timer1 T2Timer2 T3Timer1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_header("Name Flags T1Timer1 T1Timer2 T2Timer1 T2Timer2 T3Timer1 T3Timer2 Extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_header("Dev Flags T1Timer1 T1Timer2 T2Timer1 T2Timer2 T3Timer1 T3Timer2"),
        Err(Errno::Einval)
    );

    // Too few columns / invalid integers.
    assert_eq!(parse_row("eth0 B 1 2 3 4 5"), Err(Errno::Einval));
    assert_eq!(parse_row("eth0 B 1 2 3 4 5 abc"), Err(Errno::Einval));
    assert_eq!(
        parse_row("eth0 B 999999999999999 0 0 0 0 0"),
        Err(Errno::Einval)
    );
    assert_eq!(next_entry("bad row\n"), Err(Errno::Einval));
}