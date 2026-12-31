use ferrux_procnetsnmp6::{ProcNetSnmp6, Snmp6Entry, Snmp6Error};

#[test]
fn parses_snmp6_crlf_lookup_and_prefix_filter() -> Result<(), Snmp6Error> {
    let input = concat!(
        "\r\n",
        "Ip6InReceives                   1000\r\n",
        "Ip6OutRequests                   950\r\n",
        "\r\n",
        "Icmp6InMsgs                       12\r\n",
        "Udp6InDatagrams                  345"
    );

    let snmp6 = ProcNetSnmp6::new(input);
    let all: Vec<_> = snmp6.iter().collect::<Result<_, _>>()?;
    assert_eq!(all.len(), 4);

    assert_eq!(snmp6.get("Ip6InReceives")?, Some(1000));
    assert_eq!(snmp6.get("Icmp6InMsgs")?, Some(12));
    assert_eq!(snmp6.get("Udp6InDatagrams")?, Some(345));
    assert_eq!(snmp6.get("Missing")?, None);

    let ip6: Vec<_> = snmp6.by_prefix("Ip6").collect::<Result<_, _>>()?;
    assert_eq!(
        ip6,
        vec![
            Snmp6Entry {
                key: "Ip6InReceives",
                value: 1000
            },
            Snmp6Entry {
                key: "Ip6OutRequests",
                value: 950
            },
        ]
    );
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_overflow() {
    assert_eq!(
        ProcNetSnmp6::new("OnlyOneToken\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(Snmp6Error::InvalidRow)
    );
    assert_eq!(
        ProcNetSnmp6::new("Ip6InReceives 1 extra\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(Snmp6Error::InvalidRow)
    );
    assert_eq!(
        ProcNetSnmp6::new("Ip6InReceives -1\n").get("Ip6InReceives"),
        Err(Snmp6Error::InvalidValue)
    );
    assert_eq!(
        ProcNetSnmp6::new("Ip6InReceives 18446744073709551616\n").get("Ip6InReceives"),
        Err(Snmp6Error::InvalidValue)
    );
}
