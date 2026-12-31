use ferrux_procnetnvmedrive::{
    NvmeDriveEntry, count_entries, find_by_bdf, find_by_dev, find_by_serial, parse_into,
    parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Dev  BDF  Model  Serial  FWRev  SizeGB
nvme0n1  0000:01:00.0  SAMSUNG_MZVL21T0  S64GNE0R123456  GXA7601Q  1024
nvme1n1  0000:02:00.0  KIOXIA_CM7  Y21A0001KXYZ  0104  3840
nvme2n1  0000:41:00.0  WD_SN850X  WDS200T2X0E  620361WD  2048
";

#[test]
fn nvmedrive_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmeDriveEntry {
        dev: "",
        bdf: "",
        model: "",
        serial: "",
        fw_rev: "",
        size_gb: 0,
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_dev = find_by_dev(SAMPLE, "nvme1n1")?;
    assert_eq!(
        by_dev,
        Some(NvmeDriveEntry {
            dev: "nvme1n1",
            bdf: "0000:02:00.0",
            model: "KIOXIA_CM7",
            serial: "Y21A0001KXYZ",
            fw_rev: "0104",
            size_gb: 3840,
        })
    );
    assert_eq!(find_by_dev(SAMPLE, "nvme9n1")?, None);

    let by_bdf = find_by_bdf(SAMPLE, "0000:41:00.0")?;
    assert_eq!(by_bdf.map(|e| e.size_gb), Some(2048));
    assert_eq!(find_by_bdf(SAMPLE, "0000:99:00.0")?, None);

    let by_serial = find_by_serial(SAMPLE, "S64GNE0R123456")?;
    assert_eq!(by_serial.map(|e| e.dev), Some("nvme0n1"));
    assert_eq!(find_by_serial(SAMPLE, "UNKNOWN")?, None);

    let single = parse_line("nvme3n1 0000:81:00.0 MICRON_7450 MIC001 E2MU200 7680")?;
    assert_eq!(single.size_gb, 7680);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Dev  BDF  Model  Serial  FWRev  SizeGB\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmedrive_rejections() {
    // Missing field
    assert_eq!(
        parse_line("nvme0n1 0000:01:00.0 MODEL SER FW"),
        Err(Errno::Einval)
    );
    // Extra field
    assert_eq!(
        parse_line("nvme0n1 0000:01:00.0 MODEL SER FW 1024 extra"),
        Err(Errno::Einval)
    );
    // Invalid size_gb
    assert_eq!(
        parse_line("nvme0n1 0000:01:00.0 MODEL SER FW notanumber"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0n1 0000:01:00.0 MODEL SER FW -1"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "nvme0n1 0000:01:00.0 MODEL SER FW 512\nDev BDF Model Serial FWRev SizeGB\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmeDriveEntry {
        dev: "",
        bdf: "",
        model: "",
        serial: "",
        fw_rev: "",
        size_gb: 0,
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
