#![forbid(unsafe_code)]

use ferrux_fat32::{
    FAT32_BOOT_SIG_OFFSET, FAT32_SECTOR_LEN, FSINFO_TRAIL_SIG_OFFSET, Fat32Bpb, Fat32EntryKind,
    FsInfo, classify_entry,
};
use ferrux_types::Errno;

fn sample_bpb() -> Fat32Bpb {
    Fat32Bpb {
        bytes_per_sector: 512,
        sectors_per_cluster: 8,
        reserved_sectors: 32,
        num_fats: 2,
        total_sectors_32: 1_048_576,
        sectors_per_fat_32: 1024,
        root_cluster: 2,
        fsinfo_sector: 1,
        backup_boot_sector: 6,
    }
}

#[test]
fn bpb_roundtrip_validation_and_lba_math() -> Result<(), Errno> {
    let bpb = sample_bpb();
    let mut sector = [0u8; FAT32_SECTOR_LEN];
    assert_eq!(bpb.encode_into_sector(&mut sector)?, FAT32_SECTOR_LEN);
    let decoded = Fat32Bpb::decode(&sector)?;
    assert_eq!(decoded, bpb);

    assert_eq!(decoded.fat_start_lba(), 32);
    assert_eq!(decoded.data_start_lba()?, 32 + 2 * 1024);
    assert_eq!(decoded.cluster_to_lba(2)?, 2080);
    assert_eq!(decoded.cluster_to_lba(5)?, 2080 + 3 * 8);
    assert_eq!(decoded.cluster_to_lba(1), Err(Errno::Einval));

    // Invalid boot signature rejected.
    let mut bad_sig = sector;
    if let Some(b) = bad_sig.get_mut(FAT32_BOOT_SIG_OFFSET) {
        *b = 0;
    }
    assert_eq!(Fat32Bpb::decode(&bad_sig), Err(Errno::Einval));

    // Invalid geometry rejected.
    let mut bad_bps = sample_bpb();
    bad_bps.bytes_per_sector = 300;
    assert_eq!(bad_bps.validate(), Err(Errno::Einval));
    let mut bad_root = sample_bpb();
    bad_root.root_cluster = 1;
    assert_eq!(bad_root.validate(), Err(Errno::Einval));
    let mut bad_fats = sample_bpb();
    bad_fats.num_fats = 0;
    assert_eq!(bad_fats.validate(), Err(Errno::Einval));

    // Overflowing LBA math.
    let mut huge = sample_bpb();
    huge.sectors_per_fat_32 = u32::MAX;
    assert_eq!(huge.data_start_lba(), Err(Errno::Eoverflow));
    Ok(())
}

#[test]
fn entry_classification_ignores_top_four_bits() {
    assert_eq!(classify_entry(0x0000_0000), Fat32EntryKind::Free);
    assert_eq!(classify_entry(0xf000_0000), Fat32EntryKind::Free);
    assert_eq!(classify_entry(0x0000_0001), Fat32EntryKind::Reserved);
    assert_eq!(classify_entry(0x0fff_fff3), Fat32EntryKind::Reserved);
    assert_eq!(classify_entry(0x0000_0042), Fat32EntryKind::Data(0x42));
    assert_eq!(classify_entry(0x0fff_fff7), Fat32EntryKind::Bad);
    assert_eq!(classify_entry(0x0fff_fff8), Fat32EntryKind::EndOfChain);
    assert_eq!(classify_entry(0xffff_ffff), Fat32EntryKind::EndOfChain);
}

#[test]
fn fsinfo_roundtrip_sig_validation_and_hash_state() -> Result<(), Errno> {
    let info = FsInfo {
        free_count: 123_456,
        next_free: 42,
    };
    let mut sector = [0u8; FAT32_SECTOR_LEN];
    assert_eq!(info.encode_into_sector(&mut sector)?, FAT32_SECTOR_LEN);
    assert_eq!(FsInfo::decode(&sector)?, info);

    let mut bad = sector;
    if let Some(b) = bad.get_mut(FSINFO_TRAIL_SIG_OFFSET) {
        *b = 0xff;
    }
    assert_eq!(FsInfo::decode(&bad), Err(Errno::Einval));

    let b1 = sample_bpb();
    let b2 = sample_bpb();
    let mut b3 = sample_bpb();
    b3.root_cluster = 3;
    assert_eq!(b1.hash_state(), b2.hash_state());
    assert_ne!(b1.hash_state(), b3.hash_state());

    assert_eq!(info.hash_state(), info.hash_state());
    assert_ne!(
        info.hash_state(),
        FsInfo {
            free_count: 123_457,
            next_free: 42
        }
        .hash_state()
    );
    Ok(())
}
