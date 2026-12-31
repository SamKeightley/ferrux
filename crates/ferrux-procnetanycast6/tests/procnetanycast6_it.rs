use ferrux_procnetanycast6::{Anycast6, Anycast6Error};

#[test]
fn parses_anycast6_crlf_and_lookups() -> Result<(), Anycast6Error> {
    let input = concat!(
        "\r\n",
        "2    eth0            fe800000000000000000000000000000     1\r\n",
        "\r\n",
        "2    eth0            20010db8000000000000000000000000     3\r\n",
        "3    wlan0           fe800000000000000000000000000000     2"
    );

    let table = Anycast6::new(input);
    let all: Vec<_> = table.iter().collect::<Result<_, _>>()?;
    assert_eq!(all.len(), 3);

    let eth0: Vec<_> = table.by_ifname("eth0").collect::<Result<_, _>>()?;
    assert_eq!(eth0.len(), 2);

    let idx3 = table
        .by_ifindex(3)
        .next()
        .ok_or(Anycast6Error::InvalidRow)??;
    assert_eq!(idx3.ifname, "wlan0");
    assert_eq!(idx3.users, 2);

    let subnet_router = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let matched: Vec<_> = table.by_addr(subnet_router).collect::<Result<_, _>>()?;
    assert_eq!(matched.len(), 2);
    assert_eq!(
        table.by_ifname("lo").collect::<Result<Vec<_>, _>>()?.len(),
        0
    );
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_invalid_hex() {
    assert_eq!(
        Anycast6::new("2 eth0 fe800000000000000000000000000000\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(Anycast6Error::InvalidRow)
    );
    assert_eq!(
        Anycast6::new("2 eth0 fe800000000000000000000000000000 1 extra\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(Anycast6Error::InvalidRow)
    );
    assert_eq!(
        Anycast6::new("2 eth0 fe80 1\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(Anycast6Error::InvalidAddress)
    );
    assert_eq!(
        Anycast6::new("x eth0 fe800000000000000000000000000000 1\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(Anycast6Error::InvalidNumber)
    );
}
