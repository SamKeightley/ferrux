use ferrux_minix::{
    MINIX_SUPER_OFFSET, MINIX1_MAGIC, MINIX1_MAGIC2, MINIX2_MAGIC, MINIX2_MAGIC2, MINIX3_MAGIC,
    MINIX3_SUPER_LEN, Minix3Superblock, MinixVersion, classify_magic,
};
use ferrux_types::Errno;

#[test]
fn v3_superblock_roundtrip_and_offset() {
    assert_eq!(MINIX_SUPER_OFFSET, 1024);

    let sb = Minix3Superblock {
        ninodes: 2048,
        imap_blocks: 2,
        zmap_blocks: 4,
        firstdatazone: 10,
        log_zone_size: 1,
        max_size: 16_777_216,
        zones: 65_536,
        magic: MINIX3_MAGIC,
        blocksize: 65_536,
        disk_version: 3,
    };

    let encoded = sb.encode_le();
    assert!(encoded.is_ok());
    let Ok(bytes) = encoded else {
        return;
    };
    assert_eq!(bytes.len(), MINIX3_SUPER_LEN);
    assert_eq!(Minix3Superblock::decode_le(&bytes), Ok(sb));
}

#[test]
fn magic_classification_and_rejection() {
    assert_eq!(classify_magic(MINIX1_MAGIC), Some(MinixVersion::V1));
    assert_eq!(classify_magic(MINIX1_MAGIC2), Some(MinixVersion::V1Long));
    assert_eq!(classify_magic(MINIX2_MAGIC), Some(MinixVersion::V2));
    assert_eq!(classify_magic(MINIX2_MAGIC2), Some(MinixVersion::V2Long));
    assert_eq!(classify_magic(MINIX3_MAGIC), Some(MinixVersion::V3));
    assert_eq!(classify_magic(0xFFFF), None);

    let base = Minix3Superblock::default();
    assert_eq!(
        Minix3Superblock {
            magic: MINIX2_MAGIC,
            ..base
        }
        .encode_le(),
        Err(Errno::Einval)
    );
    assert_eq!(
        Minix3Superblock {
            magic: 0x0000,
            ..base
        }
        .encode_le(),
        Err(Errno::Einval)
    );
}

#[test]
fn blocksize_ninodes_zones_and_length_validation() {
    let base = Minix3Superblock::default();
    assert_eq!(
        Minix3Superblock {
            blocksize: 512,
            ..base
        }
        .encode_le(),
        Err(Errno::Einval)
    );
    assert_eq!(
        Minix3Superblock {
            blocksize: 3000,
            ..base
        }
        .encode_le(),
        Err(Errno::Einval)
    );
    assert_eq!(
        Minix3Superblock {
            blocksize: 131_072,
            ..base
        }
        .encode_le(),
        Err(Errno::Einval)
    );
    assert_eq!(
        Minix3Superblock { ninodes: 0, ..base }.encode_le(),
        Err(Errno::Einval)
    );
    assert_eq!(
        Minix3Superblock { zones: 0, ..base }.encode_le(),
        Err(Errno::Einval)
    );
    assert_eq!(
        Minix3Superblock::decode_le(&[0u8; MINIX3_SUPER_LEN - 1]),
        Err(Errno::Einval)
    );
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let s1 = Minix3Superblock::default();
    let s2 = s1;
    let s3 = Minix3Superblock {
        disk_version: 2,
        ..s1
    };
    assert_eq!(s1.hash_state(), s2.hash_state());
    assert_ne!(s1.hash_state(), s3.hash_state());
}
