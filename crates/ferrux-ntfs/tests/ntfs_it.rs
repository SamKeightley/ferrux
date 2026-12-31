#![forbid(unsafe_code)]

use ferrux_ntfs::{NTFS_BOOT_SIG_OFFSET, NTFS_SECTOR_LEN, NtfsBootSector};
use ferrux_types::Errno;

fn sample_bpb() -> NtfsBootSector {
    NtfsBootSector {
        bytes_per_sector: 512,
        sectors_per_cluster: 8,
        total_sectors: 2_097_152,
        mft_lcn: 786_432,
        mft_mirr_lcn: 2,
        clusters_per_file_record: -10, // 2^10 = 1024 bytes
        clusters_per_index_block: 1,   // 1 * 4096 = 4096 bytes
        volume_serial: 0x1234_5678_9abc_def0,
    }
}

#[test]
fn boot_sector_roundtrip_and_lba_math() -> Result<(), Errno> {
    let bpb = sample_bpb();
    let mut sector = [0u8; NTFS_SECTOR_LEN];
    assert_eq!(bpb.encode_into_sector(&mut sector)?, NTFS_SECTOR_LEN);
    let decoded = NtfsBootSector::decode(&sector)?;
    assert_eq!(decoded, bpb);

    assert_eq!(decoded.bytes_per_cluster()?, 4096);
    assert_eq!(decoded.file_record_size()?, 1024);
    assert_eq!(decoded.index_block_size()?, 4096);
    assert_eq!(decoded.cluster_to_lba(10)?, 80);
    assert_eq!(decoded.mft_lba()?, 786_432 * 8);

    // Negative shift for sectors_per_cluster: -12 => 4096 bytes.
    let mut neg_spc = sample_bpb();
    neg_spc.sectors_per_cluster = (-12i8) as u8;
    assert_eq!(neg_spc.bytes_per_cluster()?, 4096);
    assert_eq!(neg_spc.cluster_to_lba(10)?, 80);

    // Overflowing LCN multiplication.
    assert_eq!(decoded.cluster_to_lba(u64::MAX), Err(Errno::Eoverflow));
    Ok(())
}

#[test]
fn oem_signature_and_shift_rejection() -> Result<(), Errno> {
    let bpb = sample_bpb();
    let mut sector = [0u8; NTFS_SECTOR_LEN];
    let _ = bpb.encode_into_sector(&mut sector)?;

    let mut bad_oem = sector;
    if let Some(b) = bad_oem.get_mut(3) {
        *b = b'X';
    }
    assert_eq!(NtfsBootSector::decode(&bad_oem), Err(Errno::Einval));

    let mut bad_sig = sector;
    if let Some(b) = bad_sig.get_mut(NTFS_BOOT_SIG_OFFSET) {
        *b = 0;
    }
    assert_eq!(NtfsBootSector::decode(&bad_sig), Err(Errno::Einval));

    let mut bad_bps = sample_bpb();
    bad_bps.bytes_per_sector = 300;
    assert_eq!(bad_bps.validate(), Err(Errno::Einval));

    let mut bad_spc = sample_bpb();
    bad_spc.sectors_per_cluster = 3;
    assert_eq!(bad_spc.validate(), Err(Errno::Einval));

    let mut zero_mft = sample_bpb();
    zero_mft.mft_lcn = 0;
    assert_eq!(zero_mft.validate(), Err(Errno::Einval));

    let mut bad_cfr = sample_bpb();
    bad_cfr.clusters_per_file_record = -70;
    assert_eq!(bad_cfr.validate(), Err(Errno::Eoverflow));

    assert_eq!(bpb.encode_into_sector(&mut [0u8; 64]), Err(Errno::Enospc));
    assert_eq!(NtfsBootSector::decode(&[0u8; 64]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn deterministic_hash_state() {
    let b1 = sample_bpb();
    let b2 = sample_bpb();
    let mut b3 = sample_bpb();
    b3.mft_lcn += 1;

    assert_eq!(b1.hash_state(), b2.hash_state());
    assert_ne!(b1.hash_state(), b3.hash_state());
}
