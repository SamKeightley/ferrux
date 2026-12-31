use ferrux_procdevices::{Device, DeviceClass, Devices, DevicesError};

#[test]
fn parses_sections_entries_crlf_and_lookups() -> Result<(), DevicesError> {
    let input = concat!(
        "\r\n",
        "Character devices:\r\n",
        "  1 mem\r\n",
        "  4 tty\r\n",
        "136 pts\r\n",
        "\r\n",
        "Block devices:\r\n",
        "  8 sd\r\n",
        "259 blkext",
    );

    let devs = Devices::new(input);
    let all: Vec<_> = devs.iter().collect::<Result<_, _>>()?;
    assert_eq!(all.len(), 5);

    assert_eq!(
        devs.find_by_major(DeviceClass::Char, 1)?,
        Some(Device {
            class: DeviceClass::Char,
            major: 1,
            name: "mem",
        })
    );
    assert_eq!(
        devs.find_by_name(DeviceClass::Char, "pts")?,
        Some(Device {
            class: DeviceClass::Char,
            major: 136,
            name: "pts",
        })
    );
    assert_eq!(
        devs.find_by_major(DeviceClass::Block, 8)?,
        Some(Device {
            class: DeviceClass::Block,
            major: 8,
            name: "sd",
        })
    );
    assert_eq!(
        devs.find_by_name(DeviceClass::Block, "blkext")?,
        Some(Device {
            class: DeviceClass::Block,
            major: 259,
            name: "blkext",
        })
    );
    assert_eq!(devs.find_by_name(DeviceClass::Block, "mem")?, None);
    assert_eq!(devs.find_by_major(DeviceClass::Char, 8)?, None);
    Ok(())
}

#[test]
fn rejects_malformed_headers_and_rows() {
    assert_eq!(
        Devices::new("  1 mem\n").iter().collect::<Result<Vec<_>, _>>(),
        Err(DevicesError::MissingSection)
    );
    assert_eq!(
        Devices::new("Other devices:\n  1 foo\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DevicesError::InvalidHeader)
    );
    assert_eq!(
        Devices::new("Character devices:\n  1\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DevicesError::InvalidRow)
    );
    assert_eq!(
        Devices::new("Character devices:\n  1 mem extra\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DevicesError::InvalidRow)
    );
    assert_eq!(
        Devices::new("Block devices:\n  bad sd\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(DevicesError::InvalidMajor)
    );
}
