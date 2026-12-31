use ferrux_procdiskstats::{DiscardStats, DiskStat, DiskStats, DiskStatsError, FlushStats};

#[test]
fn parses_core_discard_flush_rows_crlf_and_lookups() -> Result<(), DiskStatsError> {
    let input = concat!(
        "\r\n",
        "   8       0 sda 100 10 2000 50 200 20 4000 80 1 120 130\r\n",
        "\r\n",
        "   8       1 sda1 10 1 200 5 20 2 400 8 0 12 13 3 0 64 2\r\n",
        " 259       0 nvme0n1 500 0 10000 100 600 0 12000 120 2 200 220 7 1 512 9 42 15",
    );

    let stats = DiskStats::new(input);
    let rows: Vec<_> = stats.iter().collect::<Result<_, _>>()?;
    assert_eq!(rows.len(), 3);

    let sda = stats.find_by_name("sda")?.ok_or(DiskStatsError::InvalidRow)?;
    assert_eq!(
        sda,
        DiskStat {
            major: 8,
            minor: 0,
            name: "sda",
            reads_completed: 100,
            reads_merged: 10,
            sectors_read: 2000,
            read_time_ms: 50,
            writes_completed: 200,
            writes_merged: 20,
            sectors_written: 4000,
            write_time_ms: 80,
            ios_in_progress: 1,
            io_time_ms: 120,
            weighted_io_time_ms: 130,
            discard: None,
            flush: None,
        }
    );

    let sda1 = stats
        .find_by_dev(8, 1)?
        .ok_or(DiskStatsError::InvalidRow)?;
    assert_eq!(
        sda1.discard,
        Some(DiscardStats {
            completed: 3,
            merged: 0,
            sectors: 64,
            time_ms: 2,
        })
    );
    assert_eq!(sda1.flush, None);

    let nvme = stats
        .find_by_name("nvme0n1")?
        .ok_or(DiskStatsError::InvalidRow)?;
    assert_eq!(nvme.major, 259);
    assert_eq!(nvme.minor, 0);
    assert_eq!(
        nvme.discard,
        Some(DiscardStats {
            completed: 7,
            merged: 1,
            sectors: 512,
            time_ms: 9,
        })
    );
    assert_eq!(
        nvme.flush,
        Some(FlushStats {
            completed: 42,
            time_ms: 15,
        })
    );

    assert_eq!(stats.find_by_name("missing")?, None);
    assert_eq!(stats.find_by_dev(99, 99)?, None);
    Ok(())
}

#[test]
fn rejects_malformed_rows() {
    assert_eq!(
        DiskStats::new("8 0 sda 1 2 3\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DiskStatsError::InvalidRow)
    );
    assert_eq!(
        DiskStats::new("x 0 sda 1 2 3 4 5 6 7 8 9 10 11\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DiskStatsError::InvalidNumber)
    );
    assert_eq!(
        DiskStats::new("8 0 sda 1 2 3 4 5 6 7 8 9 10 bad\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DiskStatsError::InvalidNumber)
    );
    // Truncated discard section (only 2 of 4 fields).
    assert_eq!(
        DiskStats::new("8 0 sda 1 2 3 4 5 6 7 8 9 10 11 12 13\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DiskStatsError::InvalidRow)
    );
    // Truncated flush section (only 1 of 2 fields).
    assert_eq!(
        DiskStats::new("8 0 sda 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DiskStatsError::InvalidRow)
    );
    // Extra trailing token.
    assert_eq!(
        DiskStats::new("8 0 sda 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DiskStatsError::InvalidRow)
    );
}
