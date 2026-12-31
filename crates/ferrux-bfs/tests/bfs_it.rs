#![forbid(unsafe_code)]

use ferrux_bfs::{BFS_INODE_LEN, BFS_MAGIC, BFS_SB_LEN, BfsInode, BfsSuperblock};
use ferrux_types::Errno;

fn sample_sb() -> BfsSuperblock {
    BfsSuperblock {
        s_magic: BFS_MAGIC,
        s_start: 512,
        s_end: 65_536,
    }
}

fn sample_inode() -> BfsInode {
    BfsInode {
        i_ino: 2,
        i_vtype: 1, // regular file
        i_mode: 0o644,
        i_uid: 0,
        i_gid: 0,
        i_nlink: 1,
        i_atime: 1_700_000_001,
        i_mtime: 1_700_000_002,
        i_ctime: 1_700_000_003,
        i_sblock: 4,
        i_eblock: 12,
        i_eoffset: 6144,
    }
}

#[test]
fn superblock_roundtrip_and_validation() -> Result<(), Errno> {
    let sb = sample_sb();
    let mut raw = [0u8; BFS_SB_LEN];
    assert_eq!(sb.encode(&mut raw)?, BFS_SB_LEN);
    assert_eq!(BfsSuperblock::decode(&raw)?, sb);

    let bad_magic = BfsSuperblock {
        s_magic: 0xDEAD_BEEF,
        ..sb
    };
    assert_eq!(bad_magic.encode(&mut raw), Err(Errno::Einval));

    let zero_end = BfsSuperblock {
        s_start: 0,
        s_end: 0,
        ..sb
    };
    assert_eq!(zero_end.encode(&mut raw), Err(Errno::Einval));

    let bad_bounds = BfsSuperblock {
        s_start: 4096,
        s_end: 4096,
        ..sb
    };
    assert_eq!(bad_bounds.encode(&mut raw), Err(Errno::Einval));

    assert_eq!(sb.encode(&mut [0u8; 4]), Err(Errno::Enospc));
    assert_eq!(BfsSuperblock::decode(&[0u8; 4]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn inode_roundtrip_and_validation() -> Result<(), Errno> {
    let inode = sample_inode();
    let mut raw = [0u8; BFS_INODE_LEN];
    assert_eq!(inode.encode(&mut raw)?, BFS_INODE_LEN);
    assert_eq!(BfsInode::decode(&raw)?, inode);

    let zero_ino = BfsInode { i_ino: 0, ..inode };
    assert_eq!(zero_ino.encode(&mut raw), Err(Errno::Einval));

    let bad_blocks = BfsInode {
        i_sblock: 20,
        i_eblock: 10,
        ..inode
    };
    assert_eq!(bad_blocks.encode(&mut raw), Err(Errno::Einval));

    assert_eq!(inode.encode(&mut [0u8; 32]), Err(Errno::Enospc));
    assert_eq!(BfsInode::decode(&[0u8; 32]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn deterministic_hash_state() {
    let sb1 = sample_sb();
    let sb2 = sample_sb();
    let sb3 = BfsSuperblock {
        s_end: 131_072,
        ..sb1
    };
    assert_eq!(sb1.hash_state(), sb2.hash_state());
    assert_ne!(sb1.hash_state(), sb3.hash_state());

    let in1 = sample_inode();
    let in2 = sample_inode();
    let in3 = BfsInode {
        i_eblock: 13,
        ..in1
    };
    assert_eq!(in1.hash_state(), in2.hash_state());
    assert_ne!(in1.hash_state(), in3.hash_state());
}
