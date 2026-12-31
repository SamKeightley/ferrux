use ferrux_procschedstat::{SchedStat, SchedStatError};

#[test]
fn parses_schedstat_v15_crlf_and_lookups() -> Result<(), SchedStatError> {
    let input = concat!(
        "\r\n",
        "version 15\r\n",
        "timestamp 4294967296\r\n",
        "\r\n",
        "cpu0 10 0 200 50 120 80 999999 12345 300\r\n",
        "domain0 0000,000f 1 2 3 4 5 6\r\n",
        "cpu1 20 0 400 70 240 160 888888 54321 600\r\n",
        "domain0 0000,00f0 7 8 9 10 11 12"
    );

    let ss = SchedStat::new(input)?;
    assert_eq!(ss.version(), 15);
    assert_eq!(ss.timestamp(), 4_294_967_296);

    let cpu0 = ss.find_cpu(0)?.ok_or(SchedStatError::InvalidRow)?;
    assert_eq!(cpu0.yld_count(), Some(10));
    assert_eq!(cpu0.sched_count(), Some(200));
    assert_eq!(cpu0.sched_goidle(), Some(50));
    assert_eq!(cpu0.ttwu_count(), Some(120));
    assert_eq!(cpu0.ttwu_local(), Some(80));
    assert_eq!(cpu0.rq_cpu_time(), Some(999_999));
    assert_eq!(cpu0.run_delay(), Some(12_345));
    assert_eq!(cpu0.pcount(), Some(300));
    assert_eq!(cpu0.counter(9), None);

    assert_eq!(ss.find_cpu(99)?, None);

    let dom0 = ss.find_domain(0)?.ok_or(SchedStatError::InvalidRow)?;
    assert_eq!(dom0.cpu, Some(0));
    assert_eq!(dom0.cpumask, "0000,000f");
    assert_eq!(dom0.counters().collect::<Vec<_>>(), vec![1, 2, 3, 4, 5, 6]);

    let cpu1_dom0 = ss
        .find_cpu_domain(1, 0)?
        .ok_or(SchedStatError::InvalidRow)?;
    assert_eq!(cpu1_dom0.cpumask, "0000,00f0");
    assert_eq!(cpu1_dom0.counter(0), Some(7));
    assert_eq!(ss.find_cpu_domain(1, 5)?, None);
    Ok(())
}

#[test]
fn rejects_malformed_headers_and_rows() {
    assert_eq!(
        SchedStat::new("  \r\n"),
        Err(SchedStatError::MissingHeader)
    );
    assert_eq!(
        SchedStat::new("version abc\ntimestamp 1\n"),
        Err(SchedStatError::InvalidHeader)
    );
    assert_eq!(
        SchedStat::new("version 15\n"),
        Err(SchedStatError::MissingHeader)
    );
    assert_eq!(
        SchedStat::new("version 15\ntimestamp xyz\n"),
        Err(SchedStatError::InvalidHeader)
    );

    let hdr = "version 16\ntimestamp 100\n";
    assert_eq!(
        SchedStat::new(&format!("{hdr}unknown 1 2 3\n"))
            .and_then(|s| s.records().collect::<Result<Vec<_>, _>>()),
        Err(SchedStatError::InvalidRow)
    );
    assert_eq!(
        SchedStat::new(&format!("{hdr}cpu0 bad 2\n"))
            .and_then(|s| s.records().collect::<Result<Vec<_>, _>>()),
        Err(SchedStatError::InvalidCounter)
    );
    assert_eq!(
        SchedStat::new(&format!("{hdr}domain0 zzzz 1 2\n"))
            .and_then(|s| s.records().collect::<Result<Vec<_>, _>>()),
        Err(SchedStatError::InvalidRow)
    );
}
