#![forbid(unsafe_code)]

use ferrux_sysfs::{
    KERNFS_S_IFDIR, KERNFS_S_IFLNK, KERNFS_S_IFREG, KernfsTree,
};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn kernfs_creates_dirs_attrs_links_and_reports_stat() -> Result<(), Errno> {
    let mut tree = KernfsTree::new();
    let root = tree.root();
    let kernel = tree.create_dir(root, "kernel", 0o755)?;
    let devices = tree.create_dir(root, "devices", 0o755)?;
    let ostype = tree.create_attr(kernel, "ostype", 0o444, "Linux\n", false)?;
    let hostname = tree.create_attr(kernel, "hostname", 0o644, "ferrux\n", true)?;
    let link = tree.create_link(devices, "os", "../kernel/ostype")?;

    // Root nlink = 2 + 2 child dirs (kernel, devices).
    let root_st = tree.stat(root)?;
    assert_eq!(root_st.mode, KERNFS_S_IFDIR | 0o755);
    assert_eq!(root_st.nlink, 4);

    let os_st = tree.stat(ostype)?;
    assert_eq!(os_st.mode, KERNFS_S_IFREG | 0o444);
    assert_eq!(os_st.size, 6);

    let host_st = tree.stat(hostname)?;
    assert_eq!(host_st.mode, KERNFS_S_IFREG | 0o644);

    let link_st = tree.stat(link)?;
    assert_eq!(link_st.mode, KERNFS_S_IFLNK | 0o777);
    assert_eq!(tree.read_link(link)?, "../kernel/ostype");

    // Path lookup supports /sys prefix and . / .. normalization.
    assert_eq!(tree.lookup_path("/sys/kernel/./ostype")?, ostype);
    assert_eq!(tree.lookup_path("devices/../kernel/hostname")?, hostname);

    assert_eq!(tree.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn kernfs_enforces_rw_permissions_and_offset_reads() -> Result<(), Errno> {
    let mut tree = KernfsTree::new();
    let root = tree.root();
    let ro = tree.create_attr(root, "ro_attr", 0o644, "immutable\n", false)?;
    let rw = tree.create_attr(root, "rw_attr", 0o644, "old\n", true)?;

    // Read-only attribute strips write bits and rejects write_attr with EACCES.
    assert_eq!(tree.write_attr(ro, "nope\n"), Err(Errno::Eacces));
    assert_eq!(tree.stat(ro)?.mode, KERNFS_S_IFREG | 0o444);

    // Writable attribute updates cleanly and supports offset reads.
    assert_eq!(tree.write_attr(rw, "updated\n")?, 8);
    let mut buf = [0u8; 16];
    let n = tree.read_attr(rw, 2, &mut buf)?;
    assert_eq!(n, 6);
    assert_eq!(buf.get(..n), Some(b"dated\n".as_slice()));
    assert_eq!(tree.read_attr(rw, 99, &mut buf)?, 0);

    // Non-attr errors.
    assert_eq!(tree.read_attr(root, 0, &mut buf), Err(Errno::Eisdir));
    assert_eq!(tree.write_attr(root, "x"), Err(Errno::Eisdir));

    assert_eq!(tree.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn kernfs_active_refs_and_nonempty_dirs_block_removal() -> Result<(), Errno> {
    let mut tree = KernfsTree::new();
    let root = tree.root();
    let dir = tree.create_dir(root, "bus", 0o755)?;
    let attr = tree.create_attr(dir, "uevent", 0o644, "\n", true)?;

    // Non-empty directory cannot be removed.
    assert_eq!(tree.remove_node(dir), Err(Errno::Ebusy));
    // Root directory cannot be removed.
    assert_eq!(tree.remove_node(root), Err(Errno::Ebusy));

    // Active ref blocks removal until released.
    tree.get_active(attr)?;
    assert_eq!(tree.remove_node(attr), Err(Errno::Ebusy));
    tree.put_active(attr)?;

    assert_eq!(tree.remove_node(attr), Ok(()));
    assert_eq!(tree.remove_node(dir), Ok(()));
    assert_eq!(tree.len(), 1);
    assert_eq!(tree.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn kernfs_hash_is_deterministic() -> Result<(), Errno> {
    fn build_hash() -> Result<u64, Errno> {
        let mut tree = KernfsTree::new();
        let k = tree.create_dir(tree.root(), "kernel", 0o755)?;
        let h = tree.create_attr(k, "hostname", 0o644, "ferrux\n", true)?;
        let _ = tree.write_attr(h, "node1\n")?;
        let mut hasher = DeterministicHasher::new();
        tree.hash_into(&mut hasher);
        Ok(hasher.finish())
    }

    assert_eq!(build_hash()?, build_hash()?);
    Ok(())
}
