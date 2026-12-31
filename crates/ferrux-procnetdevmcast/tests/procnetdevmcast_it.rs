use ferrux_procnetdevmcast::{DevMcast, DevMcastError};

#[test]
fn parses_dev_mcast_crlf_mac_and_lookups() -> Result<(), DevMcastError> {
    let input = concat!(
        "\r\n",
        "2    eth0            1     0     01005e000001\r\n",
        "\r\n",
        "2    eth0            1     1     333300000001\r\n",
        "3    wlan0           2     0     01005e0000fb"
    );

    let dm = DevMcast::new(input);
    let all: Vec<_> = dm.iter().collect::<Result<_, _>>()?;
    assert_eq!(all.len(), 3);

    let eth0: Vec<_> = dm.by_ifname("eth0").collect::<Result<_, _>>()?;
    assert_eq!(eth0.len(), 2);

    let first = eth0.first().ok_or(DevMcastError::InvalidRow)?;
    assert_eq!(first.ifindex, 2);
    assert_eq!(first.dmi_u, 1);
    assert_eq!(first.dmi_g, 0);
    assert_eq!(first.addr_hex, "01005e000001");
    assert_eq!(first.addr_len(), 6);
    assert_eq!(first.as_mac6(), Some([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]));

    let idx3: Vec<_> = dm.by_ifindex(3).collect::<Result<_, _>>()?;
    assert_eq!(idx3.len(), 1);
    assert_eq!(
        idx3.first().ok_or(DevMcastError::InvalidRow)?.ifname,
        "wlan0"
    );

    assert_eq!(dm.by_ifname("lo").collect::<Result<Vec<_>, _>>()?.len(), 0);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_hex() {
    assert_eq!(
        DevMcast::new("2 eth0 1 0\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DevMcastError::InvalidRow)
    );
    assert_eq!(
        DevMcast::new("2 eth0 1 0 01005e000001 extra\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DevMcastError::InvalidRow)
    );
    assert_eq!(
        DevMcast::new("bad eth0 1 0 01005e000001\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DevMcastError::InvalidNumber)
    );
    assert_eq!(
        DevMcast::new("2 eth0 1 0 abc\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DevMcastError::InvalidHex)
    );
    assert_eq!(
        DevMcast::new("2 eth0 1 0 zzzz\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DevMcastError::InvalidHex)
    );
}
