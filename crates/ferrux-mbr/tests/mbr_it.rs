#![forbid(unsafe_code)]

use ferrux_mbr::{
    MBR_SECTOR_LEN, MBR_SIG_OFFSET, MBR_STATUS_BOOTABLE, MBR_TYPE_EXTENDED_CHS,
    MBR_TYPE_EXTENDED_LBA, MBR_TYPE_PROTECTIVE_GPT, Mbr, MbrPartEntry,
};
use ferrux_types::Errno;

fn sample_mbr() -> Mbr {
    let p0 = MbrPartEntry {
        status: MBR_STATUS_BOOTABLE,
        chs_first: [0, 32, 33],
        part_type: 0x83,
        chs_last: [255, 255, 255],
        lba_first: 2048,
        sector_count: 1024,
    };
    let p1 = MbrPartEntry {
        status: 0,
        chs_first: [0, 0, 0],
        part_type: MBR_TYPE_EXTENDED_LBA,
        chs_last: [0, 0, 0],
        lba_first: 3072,
        sector_count: 4096,
    };
    Mbr {
        entries: [p0, p1, MbrPartEntry::default(), MbrPartEntry::default()],
    }
}

#[test]
fn sector_roundtrip_and_signature_validation() -> Result<(), Errno> {
    let mbr = sample_mbr();
    let mut sector = [0u8; MBR_SECTOR_LEN];
    assert_eq!(mbr.encode_into_sector(&mut sector)?, MBR_SECTOR_LEN);
    let decoded = Mbr::decode(&sector)?;
    assert_eq!(decoded, mbr);

    // Bad signature rejected.
    let mut bad_sig = sector;
    if let Some(slot) = bad_sig.get_mut(MBR_SIG_OFFSET) {
        *slot = 0x00;
    }
    assert_eq!(Mbr::decode(&bad_sig), Err(Errno::Einval));

    // Short buffers rejected.
    assert_eq!(mbr.encode_into_sector(&mut [0u8; 100]), Err(Errno::Enospc));
    assert_eq!(Mbr::decode(&[0u8; 100]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn helpers_protective_gpt_extended_and_overflow() -> Result<(), Errno> {
    let gpt = MbrPartEntry {
        status: 0,
        chs_first: [0, 2, 0],
        part_type: MBR_TYPE_PROTECTIVE_GPT,
        chs_last: [0xff, 0xff, 0xff],
        lba_first: 1,
        sector_count: 100,
    };
    assert!(gpt.is_active());
    assert!(!gpt.is_bootable());
    assert!(gpt.is_protective_gpt());
    assert!(!gpt.is_extended());
    assert_eq!(gpt.lba_end()?, 101);

    let ext_chs = MbrPartEntry {
        part_type: MBR_TYPE_EXTENDED_CHS,
        ..Default::default()
    };
    let ext_lba = MbrPartEntry {
        part_type: MBR_TYPE_EXTENDED_LBA,
        ..Default::default()
    };
    assert!(ext_chs.is_extended());
    assert!(ext_lba.is_extended());

    let overflow = MbrPartEntry {
        part_type: 0x83,
        lba_first: u32::MAX,
        sector_count: 2,
        ..Default::default()
    };
    assert_eq!(overflow.lba_end(), Err(Errno::Eoverflow));
    Ok(())
}

#[test]
fn overlap_detection_and_hash_state() -> Result<(), Errno> {
    let overlapping = Mbr {
        entries: [
            MbrPartEntry {
                part_type: 0x83,
                lba_first: 100,
                sector_count: 50,
                ..Default::default()
            },
            MbrPartEntry {
                part_type: 0x83,
                lba_first: 149,
                sector_count: 10,
                ..Default::default()
            },
            MbrPartEntry::default(),
            MbrPartEntry::default(),
        ],
    };
    assert_eq!(overlapping.validate_no_overlap(), Err(Errno::Ebusy));

    let m1 = sample_mbr();
    let m2 = sample_mbr();
    let mut m3 = sample_mbr();
    if let Some(slot) = m3.entries.first_mut() {
        slot.lba_first = 4096;
    }
    assert_eq!(m1.hash_state(), m2.hash_state());
    assert_ne!(m1.hash_state(), m3.hash_state());
    Ok(())
}
