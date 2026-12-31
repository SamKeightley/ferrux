use ferrux_dm_verity::{
    DM_VERITY_HASH_TYPE_CHROMEOS, DM_VERITY_HASH_TYPE_NORMAL, DM_VERITY_MAX_BLOCK_SIZE,
    DM_VERITY_MAX_SALT_SIZE, DM_VERITY_MIN_BLOCK_SIZE, DM_VERITY_SIGNATURE,
    DM_VERITY_SUPERBLOCK_SIZE, DM_VERITY_VERSION, DmVeritySuperblock,
};
use ferrux_types::Errno;

fn sample_superblock() -> DmVeritySuperblock {
    let mut algorithm = [0u8; 32];
    if let Some(dst) = algorithm.get_mut(0..6) {
        dst.copy_from_slice(b"sha256");
    }
    let mut salt = [0u8; 256];
    if let Some(dst) = salt.get_mut(0..4) {
        dst.copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    }
    DmVeritySuperblock {
        signature: DM_VERITY_SIGNATURE,
        version: DM_VERITY_VERSION,
        hash_type: DM_VERITY_HASH_TYPE_NORMAL,
        uuid: [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ],
        algorithm,
        data_block_size: 4096,
        hash_block_size: 4096,
        data_blocks: 16384,
        salt_size: 4,
        salt,
    }
}

#[test]
fn superblock_roundtrip_and_algorithm_trim() {
    let sb = sample_superblock();
    assert_eq!(sb.algorithm_name(), b"sha256");

    let encoded_res = sb.encode();
    assert!(encoded_res.is_ok());
    let Ok(encoded) = encoded_res else {
        return;
    };
    assert_eq!(encoded.len(), DM_VERITY_SUPERBLOCK_SIZE);

    let decoded_res = DmVeritySuperblock::decode(&encoded);
    assert_eq!(decoded_res, Ok(sb));

    // Short buffer rejected
    if let Some(short) = encoded.get(0..DM_VERITY_SUPERBLOCK_SIZE.saturating_sub(1)) {
        assert_eq!(DmVeritySuperblock::decode(short), Err(Errno::Einval));
    }
}

#[test]
fn validates_signature_version_hash_type_blocks_and_salt() {
    let base = sample_superblock();

    // Bad signature
    let mut bad_sig = base;
    bad_sig.signature = *b"verity\0x";
    assert_eq!(bad_sig.encode(), Err(Errno::Einval));

    // Bad version
    let mut bad_ver = base;
    bad_ver.version = 2;
    assert_eq!(bad_ver.validate(), Err(Errno::Einval));

    // Hash types
    let mut chromeos = base;
    chromeos.hash_type = DM_VERITY_HASH_TYPE_CHROMEOS;
    assert!(chromeos.validate().is_ok());

    let mut bad_hash_type = base;
    bad_hash_type.hash_type = 2;
    assert_eq!(bad_hash_type.validate(), Err(Errno::Einval));

    // Boundary block sizes
    let mut min_bs = base;
    min_bs.data_block_size = DM_VERITY_MIN_BLOCK_SIZE;
    min_bs.hash_block_size = DM_VERITY_MIN_BLOCK_SIZE;
    assert!(min_bs.validate().is_ok());

    let mut max_bs = base;
    max_bs.data_block_size = DM_VERITY_MAX_BLOCK_SIZE;
    max_bs.hash_block_size = DM_VERITY_MAX_BLOCK_SIZE;
    assert!(max_bs.validate().is_ok());

    // Invalid block sizes
    for invalid in [0u32, 256, 3000, 131_072] {
        let mut s_data = base;
        s_data.data_block_size = invalid;
        assert_eq!(s_data.validate(), Err(Errno::Einval));

        let mut s_hash = base;
        s_hash.hash_block_size = invalid;
        assert_eq!(s_hash.validate(), Err(Errno::Einval));
    }

    // Zero data_blocks rejected
    let mut zero_blocks = base;
    zero_blocks.data_blocks = 0;
    assert_eq!(zero_blocks.validate(), Err(Errno::Einval));

    // Salt size boundaries
    let mut max_salt = base;
    max_salt.salt_size = DM_VERITY_MAX_SALT_SIZE;
    assert!(max_salt.validate().is_ok());

    let mut over_salt = base;
    over_salt.salt_size = DM_VERITY_MAX_SALT_SIZE.saturating_add(1);
    assert_eq!(over_salt.validate(), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let base = sample_superblock();
    let h1 = base.hash_state();
    let h2 = base.hash_state();
    assert_eq!(h1, h2);

    let mut changed = base;
    changed.data_blocks = changed.data_blocks.saturating_add(1);
    assert_ne!(h1, changed.hash_state());
}
