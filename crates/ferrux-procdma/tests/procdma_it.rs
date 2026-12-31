use ferrux_procdma::{Dma, DmaEntry, DmaError};

#[test]
fn parses_entries_crlf_and_lookups() -> Result<(), DmaError> {
    let input = concat!(
        "\r\n",
        " 2: floppy\r\n",
        "\r\n",
        " 4: cascade\r\n",
        "12: sound blaster",
    );

    let dma = Dma::new(input);
    let rows: Vec<_> = dma.iter().collect::<Result<_, _>>()?;
    assert_eq!(rows.len(), 3);

    assert_eq!(
        dma.find_by_channel(4)?,
        Some(DmaEntry {
            channel: 4,
            driver: "cascade",
        })
    );
    assert_eq!(
        dma.find_by_driver("sound blaster")?,
        Some(DmaEntry {
            channel: 12,
            driver: "sound blaster",
        })
    );
    assert_eq!(dma.find_by_channel(99)?, None);
    assert_eq!(dma.find_by_driver("missing")?, None);
    Ok(())
}

#[test]
fn rejects_malformed_lines() {
    assert_eq!(
        Dma::new("4 cascade\n").iter().collect::<Result<Vec<_>, _>>(),
        Err(DmaError::InvalidLine)
    );
    assert_eq!(
        Dma::new("4:   \n").iter().collect::<Result<Vec<_>, _>>(),
        Err(DmaError::InvalidLine)
    );
    assert_eq!(
        Dma::new("abc: cascade\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DmaError::InvalidChannel)
    );
}
