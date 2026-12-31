use ferrux_procnetdevsnmp6::{DevSnmp6Entry, DevSnmp6Table, ParseError};

const SAMPLE: &str = "\
ifIndex                         3
Ip6InReceives                   120
Ip6InOctets                     4096
Ip6OutOctets                    2048
Icmp6InMsgs                     10
Icmp6OutMsgs                    12
Icmp6InErrors                   1
";

#[test]
fn parses_sample_and_computes_prefix_totals() {
    let parsed = DevSnmp6Table::parse(SAMPLE);
    assert!(parsed.is_ok());
    if let Ok(table) = parsed {
        assert_eq!(table.len(), 7);
        assert_eq!(table.if_index(), Some(3));
        assert_eq!(table.get("Ip6OutOctets"), Some(2048));
        assert_eq!(table.get("Icmp6InErrors"), Some(1));
        assert_eq!(table.get("Missing"), None);
        assert_eq!(table.prefix_total("Ip6"), 6264);
        assert_eq!(table.prefix_total("Icmp6"), 23);
        assert_eq!(table.total(), 6290);

        assert_eq!(
            table.iter().next(),
            Some(DevSnmp6Entry {
                name: "ifIndex",
                value: 3,
            })
        );
    }
}

#[test]
fn handles_empty_and_overflow_error() {
    let empty = DevSnmp6Table::parse("\r\n  \t \r\n");
    assert!(empty.is_ok());
    if let Ok(table) = empty {
        assert!(table.is_empty());
        assert_eq!(table.if_index(), None);
        assert_eq!(table.total(), 0);
    }

    let overflow = "ifIndex 1\nIp6InOctets 999999999999999999999999999999\n";
    assert_eq!(
        DevSnmp6Table::parse(overflow),
        Err(ParseError::InvalidValue { line: 2 })
    );
}
