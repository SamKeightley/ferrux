use ferrux_procpidio::{ProcPidIo, ProcPidIoError};

#[test]
fn parses_io_counters_crlf_and_net_write() -> Result<(), ProcPidIoError> {
    let input = concat!(
        "\r\n",
        "rchar: 123456\r\n",
        "wchar: 654321\r\n",
        "syscr: 42\r\n",
        "syscw: 24\r\n",
        "\r\n",
        "read_bytes: 8192\r\n",
        "write_bytes: 16384\r\n",
        "cancelled_write_bytes: 4096"
    );

    let io = ProcPidIo::new(input);
    assert_eq!(io.rchar()?, Some(123_456));
    assert_eq!(io.wchar()?, Some(654_321));
    assert_eq!(io.syscr()?, Some(42));
    assert_eq!(io.syscw()?, Some(24));
    assert_eq!(io.read_bytes()?, Some(8_192));
    assert_eq!(io.write_bytes()?, Some(16_384));
    assert_eq!(io.cancelled_write_bytes()?, Some(4_096));
    assert_eq!(io.net_write_bytes()?, Some(12_288));
    assert_eq!(io.get("unknown")?, None);

    // Saturating subtraction when cancelled > write_bytes.
    let sat = ProcPidIo::new("write_bytes: 100\ncancelled_write_bytes: 500\n");
    assert_eq!(sat.net_write_bytes()?, Some(0));

    // Missing write_bytes yields None.
    assert_eq!(ProcPidIo::new("rchar: 1\n").net_write_bytes()?, None);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_values() {
    assert_eq!(
        ProcPidIo::new("bad_row\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcPidIoError::InvalidRow)
    );
    assert_eq!(
        ProcPidIo::new(": 123\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcPidIoError::InvalidRow)
    );
    assert_eq!(
        ProcPidIo::new("rchar: -5\n").rchar(),
        Err(ProcPidIoError::InvalidValue)
    );
    assert_eq!(
        ProcPidIo::new("wchar: nope\n").wchar(),
        Err(ProcPidIoError::InvalidValue)
    );
}
