use ferrux_procnetnvmectrldgst::{
    NvmeCtrlDgstEntry, count_by_ctrl_id, count_by_hdr_digest, count_by_qid, find_by_ctrl_id,
    find_by_hdr_digest, find_by_qid, parse_line, parse_table,
};
use ferrux_types::Errno;

const EMPTY_ENTRY: NvmeCtrlDgstEntry<'static> = NvmeCtrlDgstEntry {
    ctrl_id: "",
    qid: 0,
    hdr_digest: false,
    data_digest: false,
    bad_hdr_cnt: 0,
    bad_data_cnt: 0,
};

#[test]
fn nvmectrldgst_parse_lookup_and_count() -> Result<(), Errno> {
    let table = "\
Ctrl  Qid  HdrDgst  DataDgst  BadHdr  BadData
nvme0  0  true   true   0  0
nvme0  1  on     off    2  5

nvme1  1  0      0      0  0
";

    let mut entries = [EMPTY_ENTRY; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;

    let by_ctrl = find_by_ctrl_id(slice, "nvme1").ok_or(Errno::Einval)?;
    assert_eq!(by_ctrl.qid, 1);
    assert!(!by_ctrl.hdr_digest);
    assert!(!by_ctrl.data_digest);
    assert_eq!(by_ctrl.bad_hdr_cnt, 0);
    assert_eq!(by_ctrl.bad_data_cnt, 0);

    let by_qid = find_by_qid(slice, 1).ok_or(Errno::Einval)?;
    assert_eq!(by_qid.ctrl_id, "nvme0");
    assert_eq!(by_qid.bad_hdr_cnt, 2);
    assert_eq!(by_qid.bad_data_cnt, 5);

    let by_hdr = find_by_hdr_digest(slice, false).ok_or(Errno::Einval)?;
    assert_eq!(by_hdr.ctrl_id, "nvme1");

    assert!(find_by_ctrl_id(slice, "nvme9").is_none());
    assert!(find_by_qid(slice, 99).is_none());

    assert_eq!(count_by_ctrl_id(slice, "nvme0"), 2);
    assert_eq!(count_by_qid(slice, 1), 2);
    assert_eq!(count_by_hdr_digest(slice, true), 2);

    Ok(())
}

#[test]
fn nvmectrldgst_rejections() {
    assert_eq!(parse_line(""), Ok(None));
    assert_eq!(
        parse_line("  Ctrl  Qid  HdrDgst  DataDgst  BadHdr  BadData  "),
        Ok(None)
    );
    assert_eq!(parse_line("nvme0 0 true false 0"), Err(Errno::Einval));
    assert_eq!(
        parse_line("nvme0 0 true false 0 0 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 70000 true false 0 0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 0 maybe false 0 0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 0 true false -1 0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 0 true false 0 abc"),
        Err(Errno::Einval)
    );

    let table = "nvme0 0 true true 0 0\nnvme1 1 off off 1 2\n";
    let mut small = [EMPTY_ENTRY; 1];
    assert_eq!(parse_table(table, &mut small), Err(Errno::Enomem));
}
