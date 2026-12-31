use ferrux_proczoneinfo::{ZoneInfo, ZoneInfoError};

#[test]
fn parses_zones_metrics_protection_crlf_and_lookups() -> Result<(), ZoneInfoError> {
    let input = concat!(
        "\r\n",
        "Node 0, zone      DMA\r\n",
        "  pages free     3976\r\n",
        "        min      32\r\n",
        "        low      40\r\n",
        "        high     48\r\n",
        "        scanned  0\r\n",
        "        spanned  4095\r\n",
        "        present  3999\r\n",
        "        managed  3976\r\n",
        "        protection: (0, 1966, 1966, 1966)\r\n",
        "  pagesets\r\n",
        "    cpu: 0\r\n",
        "              count: 0\r\n",
        "\r\n",
        "Node 1, zone   Normal\r\n",
        "  pages free     102400\r\n",
        "        min      1024\r\n",
        "        protection: (0, 0, 0)",
    );

    let info = ZoneInfo::new(input);
    let zones: Vec<_> = info.zones().collect::<Result<_, _>>()?;
    assert_eq!(zones.len(), 2);

    assert_eq!(info.metric(0, "DMA", "pages free")?, Some(3976));
    assert_eq!(info.metric(0, "DMA", "min")?, Some(32));
    assert_eq!(info.metric(0, "DMA", "low")?, Some(40));
    assert_eq!(info.metric(0, "DMA", "high")?, Some(48));
    assert_eq!(info.metric(0, "DMA", "scanned")?, Some(0));
    assert_eq!(info.metric(0, "DMA", "spanned")?, Some(4095));
    assert_eq!(info.metric(0, "DMA", "present")?, Some(3999));
    assert_eq!(info.metric(0, "DMA", "managed")?, Some(3976));
    assert_eq!(info.metric(0, "DMA", "cpu")?, Some(0));
    assert_eq!(info.metric(0, "DMA", "missing")?, None);
    assert_eq!(info.metric(9, "DMA", "min")?, None);

    let prot = info.protection(0, "DMA")?.ok_or(ZoneInfoError::InvalidProtection)?;
    assert_eq!(prot.len(), 4);
    assert!(!prot.is_empty());
    assert_eq!(prot.iter().collect::<Vec<_>>(), vec![0, 1966, 1966, 1966]);

    assert_eq!(info.metric(1, "Normal", "pages free")?, Some(102400));
    let nprot = info
        .protection(1, "Normal")?
        .ok_or(ZoneInfoError::InvalidProtection)?;
    assert_eq!(nprot.iter().collect::<Vec<_>>(), vec![0, 0, 0]);
    Ok(())
}

#[test]
fn rejects_malformed_headers_and_lines() {
    assert_eq!(
        ZoneInfo::new("  min 10\n").zones().collect::<Result<Vec<_>, _>>(),
        Err(ZoneInfoError::MissingHeader)
    );
    assert_eq!(
        ZoneInfo::new("Node abc, zone DMA\n")
            .zones()
            .collect::<Result<Vec<_>, _>>(),
        Err(ZoneInfoError::InvalidHeader)
    );
    assert_eq!(
        ZoneInfo::new("Node 0 DMA\n")
            .zones()
            .collect::<Result<Vec<_>, _>>(),
        Err(ZoneInfoError::InvalidHeader)
    );
    assert_eq!(
        ZoneInfo::new("Node 0, zone \n")
            .zones()
            .collect::<Result<Vec<_>, _>>(),
        Err(ZoneInfoError::InvalidHeader)
    );
    assert_eq!(
        ZoneInfo::new("Node 0, zone DMA\n  badline\n").metric(0, "DMA", "min"),
        Err(ZoneInfoError::InvalidLine)
    );
    assert_eq!(
        ZoneInfo::new("Node 0, zone DMA\n  min notnum\n").metric(0, "DMA", "min"),
        Err(ZoneInfoError::InvalidValue)
    );
    assert_eq!(
        ZoneInfo::new("Node 0, zone DMA\n  protection: 0, 1\n").protection(0, "DMA"),
        Err(ZoneInfoError::InvalidProtection)
    );
    assert_eq!(
        ZoneInfo::new("Node 0, zone DMA\n  protection: (0, bad)\n").protection(0, "DMA"),
        Err(ZoneInfoError::InvalidProtection)
    );
}
