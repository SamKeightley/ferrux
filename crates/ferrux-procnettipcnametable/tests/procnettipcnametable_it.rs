use ferrux_procnettipcnametable::{
    TipcNameEntry, TipcNameTable, next_entry, parse_header, parse_row,
};
use ferrux_types::Errno;

const SAMPLE_CRLF: &str = "\r\nType       Lower      Upper      Scope   Port                 Node\r\n\
\r\n\
18888      10         20         cluster 1001                 1.1.1\r\n\
18888      100        200        node    2002                 1.1.2\r\n\
42         5          5          zone    3003                 1.1.3\r\n\
\r\n";

#[test]
fn tipc_name_table_parse_lookup_and_count() -> Result<(), Errno> {
    let table = TipcNameTable::parse(SAMPLE_CRLF)?;
    assert_eq!(table.count(), Ok(3));

    let rows: Vec<TipcNameEntry<'_>> = table.iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rows,
        vec![
            TipcNameEntry {
                svc_type: 18888,
                lower: 10,
                upper: 20,
                scope: "cluster",
                port: 1001,
                node: "1.1.1",
            },
            TipcNameEntry {
                svc_type: 18888,
                lower: 100,
                upper: 200,
                scope: "node",
                port: 2002,
                node: "1.1.2",
            },
            TipcNameEntry {
                svc_type: 42,
                lower: 5,
                upper: 5,
                scope: "zone",
                port: 3003,
                node: "1.1.3",
            },
        ]
    );

    assert_eq!(table.find_by_type(42), Ok(rows.get(2).copied()));
    assert_eq!(table.find_by_type(999), Ok(None));
    assert_eq!(table.find_by_instance(18888, 10), Ok(rows.first().copied()));
    assert_eq!(table.find_by_instance(18888, 150), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_instance(18888, 200), Ok(rows.get(1).copied()));
    assert_eq!(table.find_by_instance(18888, 50), Ok(None));
    assert_eq!(table.find_by_instance(42, 5), Ok(rows.get(2).copied()));

    // Empty body after valid header.
    let empty_table = TipcNameTable::parse("Type Lower Upper Scope Port Node\n")?;
    assert_eq!(empty_table.count(), Ok(0));
    Ok(())
}

#[test]
fn tipc_name_table_rejections() {
    assert_eq!(parse_header(""), Err(Errno::Einval));
    assert_eq!(parse_header("   \r\n  "), Err(Errno::Einval));
    assert_eq!(
        parse_header("Type Lower Upper Scope Port"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_header("Type Lower Upper Scope Port Node Extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_header("Svc Lower Upper Scope Port Node"),
        Err(Errno::Einval)
    );

    // Too few / too many columns / lower > upper / invalid integer.
    assert_eq!(parse_row("1 2 3 cluster 4"), Err(Errno::Einval));
    assert_eq!(parse_row("1 2 3 cluster 4 1.1.1 extra"), Err(Errno::Einval));
    assert_eq!(parse_row("1 20 10 cluster 4 1.1.1"), Err(Errno::Einval));
    assert_eq!(parse_row("abc 2 3 cluster 4 1.1.1"), Err(Errno::Einval));
    assert_eq!(
        parse_row("1 2 3 cluster 999999999999999 1.1.1"),
        Err(Errno::Einval)
    );
    assert_eq!(next_entry("bad row\n"), Err(Errno::Einval));
}
