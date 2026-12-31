use ferrux_qnx4::{
    QNX4_INODE_SIZE, QNX4_MAGIC_OFFSET, QNX4_NAME_MAX, QNX4_SUPER_MAGIC, QNX4_SUPER_SIZE,
    Qnx4InodeEntry, Qnx4SuperBlock,
};
use ferrux_types::Errno;

fn sample_sb() -> Qnx4SuperBlock {
    Qnx4SuperBlock {
        num_inodes: 4096,
        num_blocks: 65_536,
        first_blk: 64,
        magic: QNX4_SUPER_MAGIC,
    }
}

fn sample_inode(name: &[u8]) -> Qnx4InodeEntry {
    let mut di_fname = [0u8; QNX4_NAME_MAX];
    if let Some(dst) = di_fname.get_mut(..name.len()) {
        dst.copy_from_slice(name);
    }
    Qnx4InodeEntry {
        di_fname,
        di_size: 12_345,
        di_first_xtnt: 128,
        di_num_xtnts: 1,
        di_mode: 0o100_644,
        di_uid: 1000,
        di_gid: 42,
        di_status: 0x01,
    }
}

#[test]
fn superblock_roundtrip_and_magic_offset() {
    let sb = sample_sb();
    let mut buf = [0u8; QNX4_SUPER_SIZE];
    assert_eq!(sb.encode(&mut buf), Ok(()));
    assert_eq!(
        buf.get(QNX4_MAGIC_OFFSET..QNX4_MAGIC_OFFSET + 2),
        Some(&[0x2F, 0x00][..])
    );
    assert_eq!(Qnx4SuperBlock::decode(&buf), Ok(sb));

    let short = [0u8; QNX4_SUPER_SIZE - 1];
    assert_eq!(Qnx4SuperBlock::decode(&short), Err(Errno::Einval));
}

#[test]
fn superblock_validation_rejects_bad_magic_and_bounds() {
    let base = sample_sb();
    let mut buf = [0u8; QNX4_SUPER_SIZE];

    let mut bad_magic = base;
    bad_magic.magic = 0x1234;
    assert_eq!(bad_magic.encode(&mut buf), Err(Errno::Einval));

    let mut zero_inodes = base;
    zero_inodes.num_inodes = 0;
    assert_eq!(zero_inodes.validate(), Err(Errno::Einval));

    let mut zero_blocks = base;
    zero_blocks.num_blocks = 0;
    assert_eq!(zero_blocks.validate(), Err(Errno::Einval));

    let mut bad_first_blk = base;
    bad_first_blk.first_blk = base.num_blocks.wrapping_add(1);
    assert_eq!(bad_first_blk.validate(), Err(Errno::Einval));
}

#[test]
fn inode_entry_roundtrip_and_fname_trimming() {
    let entry = sample_inode(b"hello.txt");
    let mut buf = [0u8; QNX4_INODE_SIZE];
    assert_eq!(entry.encode(&mut buf), Ok(()));
    let decoded = Qnx4InodeEntry::decode(&buf);
    assert_eq!(decoded, Ok(entry));
    if let Ok(d) = decoded {
        assert_eq!(d.fname_trimmed(), b"hello.txt");
    }

    let full = sample_inode(&[b'a'; QNX4_NAME_MAX]);
    assert_eq!(full.fname_trimmed().len(), QNX4_NAME_MAX);

    let short = [0u8; QNX4_INODE_SIZE - 1];
    assert_eq!(Qnx4InodeEntry::decode(&short), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let sb = sample_sb();
    assert_eq!(sb.hash_state(), sb.hash_state());
    assert_ne!(sb.hash_state(), 0);

    let mut changed_sb = sb;
    changed_sb.first_blk = sb.first_blk.wrapping_add(1);
    assert_ne!(sb.hash_state(), changed_sb.hash_state());

    let entry = sample_inode(b"init");
    assert_eq!(entry.hash_state(), entry.hash_state());
    assert_ne!(entry.hash_state(), 0);

    let mut changed_entry = entry;
    changed_entry.di_status = 0x02;
    assert_ne!(entry.hash_state(), changed_entry.hash_state());
}
