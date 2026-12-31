#![forbid(unsafe_code)]

use ferrux_cramfs::{
    CRAMFS_MAGIC, CRAMFS_SIGNATURE, CRAMFS_SUPER_LEN, CramfsFsid, CramfsSuperblock, FLAG_HOLES,
    FLAG_FSID_VERSION_2, FLAG_SORTED_DIRS, FLAG_WRONG_SIGNATURE,
};
use ferrux_types::Errno;

fn sample_sb() -> CramfsSuperblock {
    CramfsSuperblock {
        magic: CRAMFS_MAGIC,
        size: 4096,
        flags: FLAG_FSID_VERSION_2 | FLAG_SORTED_DIRS | FLAG_HOLES,
        future: 0,
        signature: CRAMFS_SIGNATURE,
        fsid: CramfsFsid {
            crc: 0xdead_beef,
            edition: 1,
            blocks: 16,
            files: 42,
        },
        name: *b"Compressed\0\0\0\0\0\0",
        root: [0u8; 12],
    }
}

#[test]
fn roundtrip_and_flags() -> Result<(), Errno> {
    let sb = sample_sb();
    let mut raw = [0u8; CRAMFS_SUPER_LEN];
    assert_eq!(sb.encode(&mut raw)?, CRAMFS_SUPER_LEN);
    let decoded = CramfsSuperblock::decode(&raw)?;
    assert_eq!(decoded, sb);

    assert!(decoded.is_fsid_v2());
    assert!(decoded.has_sorted_dirs());
    assert!(decoded.has_holes());
    assert!(!decoded.has_flag(FLAG_WRONG_SIGNATURE));
    assert!(!decoded.has_shifted_root_offset());
    Ok(())
}

#[test]
fn magic_signature_and_size_validation() {
    let mut raw = [0u8; CRAMFS_SUPER_LEN];
    let bad_magic = CramfsSuperblock {
        magic: 0x1234_5678,
        ..sample_sb()
    };
    assert_eq!(bad_magic.encode(&mut raw), Err(Errno::Einval));

    let bad_size = CramfsSuperblock {
        size: 75,
        ..sample_sb()
    };
    assert_eq!(bad_size.encode(&mut raw), Err(Errno::Einval));

    let mut bad_sig = sample_sb();
    bad_sig.signature = *b"BAD_SIGNATURE!!!";
    assert_eq!(bad_sig.encode(&mut raw), Err(Errno::Einval));

    assert_eq!(sample_sb().encode(&mut [0u8; 32]), Err(Errno::Enospc));
    assert_eq!(CramfsSuperblock::decode(&[0u8; 32]), Err(Errno::Einval));
}

#[test]
fn deterministic_hash_state() {
    let s1 = sample_sb();
    let s2 = sample_sb();
    let s3 = CramfsSuperblock {
        fsid: CramfsFsid {
            files: 43,
            ..s1.fsid
        },
        ..sample_sb()
    };
    assert_eq!(s1.hash_state(), s2.hash_state());
    assert_ne!(s1.hash_state(), s3.hash_state());
}
