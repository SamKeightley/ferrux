use ferrux_procstatm::{ProcStatm, ProcStatmError};

#[test]
fn parses_statm_crlf_and_checked_byte_conversions() -> Result<(), ProcStatmError> {
    let statm = ProcStatm::parse("100 50 20 10 0 30 0\r\n")?;
    assert_eq!(statm.size, 100);
    assert_eq!(statm.resident, 50);
    assert_eq!(statm.shared, 20);
    assert_eq!(statm.text, 10);
    assert_eq!(statm.lib, 0);
    assert_eq!(statm.data, 30);
    assert_eq!(statm.dt, 0);

    let page_size = 4096;
    assert_eq!(statm.size_bytes(page_size), Some(409_600));
    assert_eq!(statm.resident_bytes(page_size), Some(204_800));
    assert_eq!(statm.shared_bytes(page_size), Some(81_920));
    assert_eq!(statm.text_bytes(page_size), Some(40_960));
    assert_eq!(statm.lib_bytes(page_size), Some(0));
    assert_eq!(statm.data_bytes(page_size), Some(122_880));
    assert_eq!(statm.dt_bytes(page_size), Some(0));

    let overflow = ProcStatm::parse("18446744073709551615 0 0 0 0 0 0\n")?;
    assert_eq!(overflow.size_bytes(4096), None);
    Ok(())
}

#[test]
fn rejects_malformed_field_counts_and_values() {
    assert_eq!(ProcStatm::parse(" \r\n"), Err(ProcStatmError::Empty));
    assert_eq!(
        ProcStatm::parse("1 2 3 4 5 6\n"),
        Err(ProcStatmError::FieldCount)
    );
    assert_eq!(
        ProcStatm::parse("1 2 3 4 5 6 7 8\n"),
        Err(ProcStatmError::FieldCount)
    );
    assert_eq!(
        ProcStatm::parse("1 2 bad 4 5 6 7\n"),
        Err(ProcStatmError::InvalidValue)
    );
    assert_eq!(
        ProcStatm::parse("18446744073709551616 0 0 0 0 0 0\n"),
        Err(ProcStatmError::InvalidValue)
    );
}
