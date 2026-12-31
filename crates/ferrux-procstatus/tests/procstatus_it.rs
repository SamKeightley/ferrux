use ferrux_procstatus::{IdQuad, ProcStatus, ProcStatusError};

#[test]
fn parses_status_fields_crlf_and_helpers() -> Result<(), ProcStatusError> {
    let input = concat!(
        "\r\n",
        "Name:\tsystemd\r\n",
        "State:\tS (sleeping)\r\n",
        "Pid:\t1\r\n",
        "PPid:\t0\r\n",
        "Uid:\t1000\t1001\t1002\t1003\r\n",
        "Gid:\t2000\t2001\t2002\t2003\r\n",
        "\r\n",
        "VmPeak:\t   24576 kB\r\n",
        "VmSize:\t   16384 kB\r\n",
        "VmRSS:\t    8192 kB\r\n",
        "Threads:\t4\r\n",
        "CapInh:\t0000000000000001\r\n",
        "CapPrm:\t0000000000000003\r\n",
        "CapEff:\t000001ffffffffff"
    );

    let status = ProcStatus::new(input);
    assert_eq!(status.name()?, Some("systemd"));
    assert_eq!(status.state_code()?, Some('S'));
    assert_eq!(status.pid()?, Some(1));
    assert_eq!(status.ppid()?, Some(0));
    assert_eq!(status.threads()?, Some(4));
    assert_eq!(
        status.uid()?,
        Some(IdQuad {
            real: 1000,
            effective: 1001,
            saved: 1002,
            filesystem: 1003,
        })
    );
    assert_eq!(
        status.gid()?,
        Some(IdQuad {
            real: 2000,
            effective: 2001,
            saved: 2002,
            filesystem: 2003,
        })
    );
    assert_eq!(status.vm_peak_kb()?, Some(24_576));
    assert_eq!(status.vm_size_kb()?, Some(16_384));
    assert_eq!(status.vm_rss_kb()?, Some(8_192));
    assert_eq!(status.cap_inh()?, Some(0x1));
    assert_eq!(status.cap_prm()?, Some(0x3));
    assert_eq!(status.cap_eff()?, Some(0x0000_01ff_ffff_ffff));
    assert_eq!(status.get("Missing")?, None);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_values() {
    assert_eq!(
        ProcStatus::new("no_colon_here\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcStatusError::InvalidRow)
    );
    assert_eq!(
        ProcStatus::new(": value\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcStatusError::InvalidRow)
    );
    assert_eq!(
        ProcStatus::new("Pid:\tabc\n").pid(),
        Err(ProcStatusError::InvalidValue)
    );
    assert_eq!(
        ProcStatus::new("Uid:\t1000 1000 1000\n").uid(),
        Err(ProcStatusError::InvalidValue)
    );
    assert_eq!(
        ProcStatus::new("VmRSS:\t123 MB\n").vm_rss_kb(),
        Err(ProcStatusError::InvalidValue)
    );
    assert_eq!(
        ProcStatus::new("CapEff:\tzzzz\n").cap_eff(),
        Err(ProcStatusError::InvalidValue)
    );
    assert_eq!(
        ProcStatus::new("State:\t\n").state_code(),
        Err(ProcStatusError::InvalidValue)
    );
}
