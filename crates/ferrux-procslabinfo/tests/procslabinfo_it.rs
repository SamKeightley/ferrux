use ferrux_procslabinfo::{SlabEntry, SlabInfo, SlabInfoError};

#[test]
fn parses_header_comments_rows_crlf_and_lookup() -> Result<(), SlabInfoError> {
    let input = concat!(
        "\r\n",
        "slabinfo - version: 2.1\r\n",
        "# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> : tunables <limit> <batchcount> <sharedfactor> : slabdata <active_slabs> <num_slabs> <sharedavail>\r\n",
        "\r\n",
        "ext4_inode_cache    1200   1280   1088   30    8 : tunables    0    0    0 : slabdata     43     43      0\r\n",
        "dentry             4096   4200    192   21    1 : tunables  120   60    8 : slabdata    200    200      4",
    );

    let info = SlabInfo::new(input)?;
    let entries: Vec<_> = info.iter().collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 2);

    let dentry = info.find("dentry")?.ok_or(SlabInfoError::InvalidRow)?;
    assert_eq!(
        dentry,
        SlabEntry {
            name: "dentry",
            active_objs: 4096,
            num_objs: 4200,
            objsize: 192,
            objperslab: 21,
            pagesperslab: 1,
            limit: 120,
            batchcount: 60,
            sharedfactor: 8,
            active_slabs: 200,
            num_slabs: 200,
            sharedavail: 4,
        }
    );

    assert_eq!(info.find("missing")?, None);
    Ok(())
}

#[test]
fn rejects_malformed_headers_and_rows() {
    assert_eq!(SlabInfo::new("  \r\n\n"), Err(SlabInfoError::MissingHeader));
    assert_eq!(
        SlabInfo::new("slabinfo - version: 2.0\n"),
        Err(SlabInfoError::UnsupportedVersion)
    );

    let bad_marker = "slabinfo - version: 2.1\ncache 1 2 3 4 5 : bad 6 7 8 : slabdata 9 10 11\n";
    assert_eq!(
        SlabInfo::new(bad_marker).and_then(|s| s.iter().collect::<Result<Vec<_>, _>>()),
        Err(SlabInfoError::InvalidRow)
    );

    let bad_num = "slabinfo - version: 2.1\ncache 1 abc 3 4 5 : tunables 6 7 8 : slabdata 9 10 11\n";
    assert_eq!(
        SlabInfo::new(bad_num).and_then(|s| s.iter().collect::<Result<Vec<_>, _>>()),
        Err(SlabInfoError::InvalidNumber)
    );

    let short_row = "slabinfo - version: 2.1\ncache 1 2 3 4 5 : tunables 6 7 8 : slabdata 9 10\n";
    assert_eq!(
        SlabInfo::new(short_row).and_then(|s| s.iter().collect::<Result<Vec<_>, _>>()),
        Err(SlabInfoError::InvalidRow)
    );

    let extra_tok =
        "slabinfo - version: 2.1\ncache 1 2 3 4 5 : tunables 6 7 8 : slabdata 9 10 11 extra\n";
    assert_eq!(
        SlabInfo::new(extra_tok).and_then(|s| s.iter().collect::<Result<Vec<_>, _>>()),
        Err(SlabInfoError::InvalidRow)
    );
}
