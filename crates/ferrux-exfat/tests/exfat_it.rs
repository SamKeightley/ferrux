// SPDX-License-Identifier: GPL-2.0-only

use ferrux_exfat::{EXFAT_BOOT_SECTOR_LEN, ExfatBootSector, exfat_boot_checksum};
use ferrux_types::Errno;

fn sample_sector() -> ExfatBootSector {
    ExfatBootSector {
        partition_offset: 2048,
        volume_length: 131_072,
        fat_offset: 24,
        fat_length: 128,
        cluster_heap_offset: 256,
        cluster_count: 16_000,
        first_cluster_of_root_dir: 4,
        volume_serial_number: 0x1234_5678,
        fs_revision: 0x0100,
        volume_flags: 0,
        bytes_per_sector_shift: 9,
        sectors_per_cluster_shift: 3, // 8 sectors / cluster = 4 KiB
        number_of_fats: 1,
        drive_select: 0x80,
        percent_in_use: 12,
    }
}

#[test]
fn boot_sector_roundtrip_and_signature_validation() {
    let sector = sample_sector();
    let mut buf = [0u8; EXFAT_BOOT_SECTOR_LEN];
    assert_eq!(sector.encode(&mut buf), Ok(EXFAT_BOOT_SECTOR_LEN));
    assert_eq!(ExfatBootSector::decode(&buf), Ok(sector));

    // Truncated buffer rejected
    assert_eq!(
        ExfatBootSector::decode(&[0u8; EXFAT_BOOT_SECTOR_LEN - 1]),
        Err(Errno::Einval)
    );

    // Bad jump boot rejected
    let mut bad_jump = buf;
    if let Some(b) = bad_jump.get_mut(0) {
        *b = 0x00;
    }
    assert_eq!(ExfatBootSector::decode(&bad_jump), Err(Errno::Einval));

    // Bad fs_name rejected
    let mut bad_name = buf;
    if let Some(b) = bad_name.get_mut(3) {
        *b = b'F';
    }
    assert_eq!(ExfatBootSector::decode(&bad_name), Err(Errno::Einval));

    // Bad boot signature rejected
    let mut bad_sig = buf;
    if let Some(b) = bad_sig.get_mut(511) {
        *b = 0x00;
    }
    assert_eq!(ExfatBootSector::decode(&bad_sig), Err(Errno::Einval));
}

#[test]
fn shift_and_root_cluster_validation() {
    let mut s = sample_sector();
    s.bytes_per_sector_shift = 8;
    assert_eq!(s.validate(), Err(Errno::Einval));

    s = sample_sector();
    s.bytes_per_sector_shift = 13;
    assert_eq!(s.validate(), Err(Errno::Einval));

    s = sample_sector();
    s.first_cluster_of_root_dir = 1;
    assert_eq!(s.validate(), Err(Errno::Einval));

    s = sample_sector();
    s.sectors_per_cluster_shift = 20; // 9 + 20 > 25
    assert_eq!(s.validate(), Err(Errno::Einval));
}

#[test]
fn checksum_skips_flags_and_detects_tampering() {
    let sector = sample_sector();
    let mut buf = [0u8; EXFAT_BOOT_SECTOR_LEN];
    assert_eq!(sector.encode(&mut buf), Ok(EXFAT_BOOT_SECTOR_LEN));

    let c0 = exfat_boot_checksum(&buf);
    // Changing offsets 106, 107, or 112 must NOT alter the boot checksum
    for off in [106usize, 107, 112] {
        if let Some(b) = buf.get_mut(off) {
            *b ^= 0xff;
        }
    }
    assert_eq!(exfat_boot_checksum(&buf), c0);

    // Changing any other byte (e.g., volume_serial_number at offset 100) changes checksum
    if let Some(b) = buf.get_mut(100) {
        *b ^= 0x01;
    }
    assert_ne!(exfat_boot_checksum(&buf), c0);
}

#[test]
fn cluster_to_lba_calculation() {
    let s = sample_sector();
    assert_eq!(s.cluster_to_lba(0), Err(Errno::Einval));
    assert_eq!(s.cluster_to_lba(1), Err(Errno::Einval));
    assert_eq!(s.cluster_to_lba(2), Ok(256));
    assert_eq!(s.cluster_to_lba(4), Ok(256 + 16));
    assert_eq!(s.cluster_to_lba(16_002), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic() {
    let s1 = sample_sector();
    let s2 = sample_sector();
    let mut s3 = sample_sector();
    s3.cluster_count = 32_000;
    assert_eq!(s1.hash_state(), s2.hash_state());
    assert_ne!(s1.hash_state(), s3.hash_state());
}
