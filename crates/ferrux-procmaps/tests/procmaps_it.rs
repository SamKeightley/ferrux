use ferrux_procmaps::{ProcMaps, ProcMapsError};

#[test]
fn parses_maps_crlf_perms_and_lookups() -> Result<(), ProcMapsError> {
    let input = concat!(
        "\r\n",
        "55b0a2c00000-55b0a2c04000 r-xp 00001000 fc:02 131072 /usr/bin/my app\r\n",
        "7f2a10000000-7f2a10020000 rw-s 00000000 00:05 42\r\n",
        "\r\n",
        "7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0                          [stack]"
    );

    let maps = ProcMaps::new(input);
    let entries: Vec<_> = maps.iter().collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 3);

    let text = maps
        .find_by_addr(0x55b0_a2c0_1234)?
        .ok_or(ProcMapsError::InvalidRange)?;
    assert_eq!(text.start, 0x55b0_a2c0_0000);
    assert_eq!(text.end, 0x55b0_a2c0_4000);
    assert_eq!(text.len_bytes(), Some(0x4000));
    assert!(text.perms.read);
    assert!(!text.perms.write);
    assert!(text.perms.execute);
    assert!(text.perms.is_private());
    assert!(!text.perms.shared);
    assert_eq!(text.offset, 0x1000);
    assert_eq!(text.dev_major, 0xfc);
    assert_eq!(text.dev_minor, 0x02);
    assert_eq!(text.inode, 131_072);
    assert_eq!(text.pathname, Some("/usr/bin/my app"));

    // End address is exclusive.
    assert_eq!(maps.find_by_addr(0x55b0_a2c0_4000)?, None);

    let shared = maps
        .find_by_addr(0x7f2a_1000_0000)?
        .ok_or(ProcMapsError::InvalidRange)?;
    assert!(shared.perms.shared);
    assert!(!shared.perms.is_private());
    assert_eq!(shared.pathname, None);

    let stack_matches: Vec<_> = maps.by_pathname("stack").collect::<Result<_, _>>()?;
    assert_eq!(stack_matches.len(), 1);
    Ok(())
}

#[test]
fn rejects_malformed_rows() {
    assert_eq!(
        ProcMaps::new("bad r-xp 00000000 00:00 0\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcMapsError::InvalidRange)
    );
    assert_eq!(
        ProcMaps::new("2000-1000 r-xp 00000000 00:00 0\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcMapsError::InvalidRange)
    );
    assert_eq!(
        ProcMaps::new("1000-2000 rwxz 00000000 00:00 0\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcMapsError::InvalidPerms)
    );
    assert_eq!(
        ProcMaps::new("1000-2000 r-xp zzzz 00:00 0\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcMapsError::InvalidOffset)
    );
    assert_eq!(
        ProcMaps::new("1000-2000 r-xp 0 00 0\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcMapsError::InvalidDevice)
    );
    assert_eq!(
        ProcMaps::new("1000-2000 r-xp 0 00:00 bad\n")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcMapsError::InvalidInode)
    );
}