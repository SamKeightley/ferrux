use ferrux_pseudofs::sysfs::{DEFAULT_OSRELEASE, MAX_NET_DEVICES, SysDir, SysFile, SysNode, Sysfs};
use ferrux_types::Errno;

fn read_all_chunked(
    sysfs: &Sysfs,
    path: &str,
    is_dir: bool,
    chunk_size: usize,
) -> Result<Vec<u8>, Errno> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; chunk_size];
    let mut offset = 0usize;
    loop {
        let n = if is_dir {
            sysfs.list_path(path, offset, &mut buf)?
        } else {
            sysfs.read_path(path, offset, &mut buf)?
        };
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            out.extend_from_slice(slice);
        }
        offset = offset.saturating_add(n);
    }
    Ok(out)
}

#[test]
fn standard_paths_lookup_and_prefixes() -> Result<(), Errno> {
    let sysfs = Sysfs::new();

    assert_eq!(
        sysfs.lookup("kernel/ostype")?,
        SysNode::File(SysFile::KernelOstype)
    );
    assert_eq!(
        sysfs.lookup("/sys/kernel/osrelease")?,
        SysNode::File(SysFile::KernelOsrelease)
    );
    assert_eq!(
        sysfs.lookup("/kernel/hostname")?,
        SysNode::File(SysFile::KernelHostname)
    );
    assert_eq!(
        sysfs.lookup("devices/system/cpu/online")?,
        SysNode::File(SysFile::CpuOnline)
    );
    assert_eq!(
        sysfs.lookup("/sys/devices/system/cpu/possible")?,
        SysNode::File(SysFile::CpuPossible)
    );

    assert_eq!(sysfs.lookup("")?, SysNode::Dir(SysDir::Root));
    assert_eq!(sysfs.lookup("/")?, SysNode::Dir(SysDir::Root));
    assert_eq!(sysfs.lookup("/sys")?, SysNode::Dir(SysDir::Root));
    assert_eq!(sysfs.lookup("/sys/")?, SysNode::Dir(SysDir::Root));
    assert_eq!(sysfs.lookup("class/net")?, SysNode::Dir(SysDir::ClassNet));
    assert_eq!(
        sysfs.lookup("/sys/class/net/")?,
        SysNode::Dir(SysDir::ClassNet)
    );
    assert_eq!(sysfs.lookup("block")?, SysNode::Dir(SysDir::Block));
    assert_eq!(sysfs.lookup("fs/cgroup")?, SysNode::Dir(SysDir::FsCgroup));

    for file in SysFile::ALL {
        assert_eq!(SysFile::from_path(file.path())?, file);
    }
    for dir in SysDir::ALL {
        assert_eq!(SysDir::from_path(dir.path())?, dir);
    }

    Ok(())
}

#[test]
fn default_file_contents_and_osrelease() -> Result<(), Errno> {
    let sysfs = Sysfs::new();
    let mut buf = [0u8; 128];

    let n = sysfs.read_path("kernel/ostype", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"Linux\n".as_slice()));

    let n = sysfs.read_path("kernel/osrelease", 0, &mut buf)?;
    let expected = format!("{DEFAULT_OSRELEASE}\n");
    assert_eq!(DEFAULT_OSRELEASE, "7.4.0-ferrux");
    assert_eq!(buf.get(..n), Some(expected.as_bytes()));

    let n = sysfs.read_path("kernel/hostname", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"ferrux\n".as_slice()));

    let n = sysfs.read_path("devices/system/cpu/online", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"0\n".as_slice()));

    let n = sysfs.read_path("devices/system/cpu/possible", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"0\n".as_slice()));

    Ok(())
}

#[test]
fn directory_listings_and_dynamic_entries() -> Result<(), Errno> {
    let mut sysfs = Sysfs::new();
    sysfs.add_net_device("eth0")?;
    sysfs.add_block_device("vda")?;
    sysfs.add_block_device("vdb")?;
    sysfs.add_cgroup("system.slice")?;
    sysfs.add_cgroup("user.slice")?;
    sysfs.set_cpu_counts(4, 8)?;
    sysfs.set_hostname("node-01")?;

    let mut buf = [0u8; 256];

    let n = sysfs.list_path("/", 0, &mut buf)?;
    assert_eq!(
        buf.get(..n),
        Some(b"block\nclass\ndevices\nfs\nkernel\n".as_slice())
    );

    let n = sysfs.list_path("class/net", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"lo\neth0\n".as_slice()));

    let n = sysfs.list_path("block", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"vda\nvdb\n".as_slice()));

    let n = sysfs.list_path("fs/cgroup", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"system.slice\nuser.slice\n".as_slice()));

    let n = sysfs.read_path("devices/system/cpu/online", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"0-3\n".as_slice()));

    let n = sysfs.read_path("devices/system/cpu/possible", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"0-7\n".as_slice()));

    let n = sysfs.read_path("kernel/hostname", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"node-01\n".as_slice()));

    assert_eq!(sysfs.net_device_count(), 2);
    assert_eq!(sysfs.block_device_count(), 2);
    assert_eq!(sysfs.cgroup_count(), 2);

    Ok(())
}

#[test]
fn offset_clamping_eof_and_small_buffers() -> Result<(), Errno> {
    let mut sysfs = Sysfs::new();
    sysfs.add_net_device("eth0")?;
    sysfs.add_net_device("wlan0")?;

    let full_file = read_all_chunked(&sysfs, "kernel/osrelease", false, 64)?;
    let expected_file_len = sysfs.file_len(SysFile::KernelOsrelease)?;
    assert_eq!(full_file.len(), expected_file_len);

    // Byte-by-byte and 3-byte chunked reads match the full read exactly.
    for chunk in [1usize, 2, 3, 5] {
        let chunked = read_all_chunked(&sysfs, "kernel/osrelease", false, chunk)?;
        assert_eq!(chunked, full_file);
    }

    // Offset at or beyond EOF clamps cleanly to Ok(0).
    let mut buf = [0u8; 16];
    assert_eq!(
        sysfs.read_path("kernel/osrelease", expected_file_len, &mut buf)?,
        0
    );
    assert_eq!(
        sysfs.read_path(
            "kernel/osrelease",
            expected_file_len.saturating_add(10),
            &mut buf
        )?,
        0
    );
    assert_eq!(
        sysfs.read_path("kernel/osrelease", usize::MAX, &mut buf)?,
        0
    );

    // Empty caller buffer returns Ok(0).
    let mut empty = [];
    assert_eq!(sysfs.read_path("kernel/osrelease", 0, &mut empty)?, 0);
    assert_eq!(sysfs.list_path("class/net", 0, &mut empty)?, 0);

    // Directory listing chunked reads and EOF clamping.
    let full_dir = read_all_chunked(&sysfs, "class/net", true, 64)?;
    let expected_dir_len = sysfs.dir_len(SysDir::ClassNet)?;
    assert_eq!(full_dir.len(), expected_dir_len);
    assert_eq!(read_all_chunked(&sysfs, "class/net", true, 2)?, full_dir);
    assert_eq!(sysfs.list_path("class/net", expected_dir_len, &mut buf)?, 0);
    assert_eq!(sysfs.list_path("class/net", usize::MAX, &mut buf)?, 0);

    Ok(())
}

#[test]
fn unknown_path_and_type_mismatch_errors() {
    let sysfs = Sysfs::new();
    let mut buf = [0u8; 32];

    assert_eq!(sysfs.lookup("does/not/exist"), Err(Errno::Enoent));
    assert_eq!(sysfs.lookup("kernel/unknown"), Err(Errno::Enoent));
    assert_eq!(sysfs.lookup("kernel/../kernel/ostype"), Err(Errno::Enoent));
    assert_eq!(sysfs.read_path("missing", 0, &mut buf), Err(Errno::Enoent));
    assert_eq!(sysfs.list_path("missing", 0, &mut buf), Err(Errno::Enoent));

    assert_eq!(
        sysfs.read_path("class/net", 0, &mut buf),
        Err(Errno::Eisdir)
    );
    assert_eq!(sysfs.read_path("block", 0, &mut buf), Err(Errno::Eisdir));
    assert_eq!(
        sysfs.read_path("fs/cgroup", 0, &mut buf),
        Err(Errno::Eisdir)
    );
    assert_eq!(
        sysfs.list_path("kernel/ostype", 0, &mut buf),
        Err(Errno::Enotdir)
    );
    assert_eq!(
        sysfs.list_path("devices/system/cpu/online", 0, &mut buf),
        Err(Errno::Enotdir)
    );
}

#[test]
fn hash_state_determinism_and_validation() -> Result<(), Errno> {
    let a = Sysfs::new();
    let mut b = Sysfs::new();
    assert_eq!(a.hash_state(), b.hash_state());

    b.set_hostname("ferrux-2")?;
    assert_ne!(a.hash_state(), b.hash_state());

    let mut c = Sysfs::new();
    c.add_block_device("sda")?;
    assert_ne!(a.hash_state(), c.hash_state());
    c.clear_block_devices();
    assert_eq!(a.hash_state(), c.hash_state());

    // Validation checks.
    let mut d = Sysfs::new();
    assert_eq!(d.set_cpu_counts(0, 1), Err(Errno::Einval));
    assert_eq!(d.set_cpu_counts(2, 1), Err(Errno::Einval));
    assert_eq!(d.add_net_device("lo"), Err(Errno::Eexist));
    assert_eq!(d.add_block_device("a/b"), Err(Errno::Einval));
    assert_eq!(d.add_cgroup(""), Err(Errno::Einval));
    assert_eq!(d.add_cgroup(".."), Err(Errno::Einval));
    assert_eq!(d.set_ostype("Linux\0"), Err(Errno::Einval));

    // Capacity bound check.
    d.clear_net_devices();
    for i in 0..MAX_NET_DEVICES {
        d.add_net_device(&format!("eth{i}"))?;
    }
    assert_eq!(d.add_net_device("overflow"), Err(Errno::Enospc));

    Ok(())
}
