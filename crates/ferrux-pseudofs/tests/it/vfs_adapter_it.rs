// SPDX-License-Identifier: GPL-2.0-only

use ferrux_abi::OpenFlags;
use ferrux_pseudofs::initramfs::{
    CPIO_NEWC_MAGIC, CPIO_TRAILER_NAME, CpioArchive, PopulateReport, S_IFCHR, S_IFDIR, S_IFREG,
};
use ferrux_types::Errno;
use ferrux_vfs::VfsState;

fn push_hex_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(format!("{value:08x}").as_bytes());
}

fn align4(out: &mut Vec<u8>) {
    let rem = out.len() & 3;
    if rem != 0 {
        out.resize(out.len().saturating_add(4usize.saturating_sub(rem)), 0);
    }
}

fn push_entry(
    out: &mut Vec<u8>,
    ino: u32,
    mode: u32,
    rdev_maj: u32,
    rdev_min: u32,
    name: &[u8],
    data: &[u8],
) {
    let start = out.len();
    out.extend_from_slice(CPIO_NEWC_MAGIC);
    let namesize = u32::try_from(name.len().saturating_add(1)).unwrap_or(0);
    let filesize = u32::try_from(data.len()).unwrap_or(0);
    push_hex_u32(out, ino);
    push_hex_u32(out, mode);
    push_hex_u32(out, 0);
    push_hex_u32(out, 0);
    push_hex_u32(out, 1);
    push_hex_u32(out, 0);
    push_hex_u32(out, filesize);
    push_hex_u32(out, 0);
    push_hex_u32(out, 0);
    push_hex_u32(out, rdev_maj);
    push_hex_u32(out, rdev_min);
    push_hex_u32(out, namesize);
    push_hex_u32(out, 0);
    out.extend_from_slice(name);
    out.push(0);
    let after_name = out.len().saturating_sub(start);
    if (after_name & 3) != 0 {
        out.resize(
            out.len()
                .saturating_add(4usize.saturating_sub(after_name & 3)),
            0,
        );
    }
    out.extend_from_slice(data);
    align4(out);
}

fn build_archive() -> Vec<u8> {
    let mut buf = Vec::new();
    push_entry(&mut buf, 1, S_IFDIR | 0o755, 0, 0, b".", &[]);
    push_entry(&mut buf, 2, S_IFDIR | 0o755, 0, 0, b"etc", &[]);
    push_entry(
        &mut buf,
        3,
        S_IFREG | 0o644,
        0,
        0,
        b"etc/hostname",
        b"override\n",
    );
    push_entry(
        &mut buf,
        4,
        S_IFREG | 0o644,
        0,
        0,
        b"etc/init.conf",
        b"mode=boot\n",
    );
    push_entry(&mut buf, 5, S_IFCHR | 0o660, 5, 1, b"dev/console", &[]);
    push_entry(&mut buf, 0, 0, 0, 0, CPIO_TRAILER_NAME.as_bytes(), &[]);
    buf
}

#[test]
fn resolve_lookup_stat_and_read_path() -> Result<(), Errno> {
    let raw = build_archive();
    let archive = CpioArchive::parse(&raw).map_err(|e| e.to_errno())?;

    assert!(archive.resolve_entry("/etc/init.conf").is_some());
    assert!(archive.resolve_entry("etc/init.conf").is_some());
    assert!(archive.resolve_entry("/").is_none());
    assert!(archive.resolve_entry("../etc/init.conf").is_none());

    let st = archive.lookup_stat("/etc/init.conf")?;
    assert_eq!(st.ino, 4);
    assert_eq!(st.mode, S_IFREG | 0o644);
    assert_eq!(st.size, 10);

    let dev_st = archive.lookup_stat("dev/console")?;
    assert_eq!(dev_st.rdev, (5 << 8) | 1);

    let mut out = [0u8; 16];
    let n = archive.read_path("/etc/init.conf", 5, &mut out)?;
    assert_eq!(out.get(..n), Some(b"boot\n".as_slice()));
    assert_eq!(archive.read_path("/etc", 0, &mut out), Err(Errno::Eisdir));
    assert_eq!(
        archive.read_path("/missing", 0, &mut out),
        Err(Errno::Enoent)
    );
    Ok(())
}

#[test]
fn populate_vfs_loads_new_entries_and_reports_skips() -> Result<(), Errno> {
    let raw = build_archive();
    let archive = CpioArchive::parse(&raw).map_err(|e| e.to_errno())?;
    let mut vfs = VfsState::new();

    let report = archive.populate_vfs(&mut vfs)?;
    assert_eq!(
        report,
        PopulateReport {
            dirs_created: 1,
            files_loaded: 1,
            skipped_existing: 2, // "." and pre-mounted "/etc/hostname"
            skipped_special: 1,  // "dev/console"
        }
    );
    assert_eq!(report.total_loaded(), 2);

    let table = vfs.create_fd_table()?;
    let fd = vfs.sys_openat(
        table,
        b"/etc/init.conf",
        OpenFlags {
            readable: true,
            writable: false,
            create: false,
            truncate: false,
            append: false,
        },
    )?;
    let (buf, n) = vfs.sys_read(table, fd, 32)?;
    assert_eq!(buf.get(..n), Some(b"mode=boot\n".as_slice()));
    assert_eq!(vfs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn cpio_archive_implements_filesystem_trait() -> Result<(), Errno> {
    use ferrux_traits::{FileSystem, VfsNodeKind};

    let raw = build_archive();
    let mut archive = CpioArchive::parse(&raw).map_err(|e| e.to_errno())?;
    let fs: &mut dyn FileSystem = &mut archive;

    assert_eq!(fs.fs_type(), "initramfs");
    assert_eq!(fs.stat("/")?.kind, VfsNodeKind::Directory);

    let st = fs.stat("/etc/init.conf")?;
    assert_eq!(st.kind, VfsNodeKind::RegularFile);
    assert_eq!(st.size, 10);

    let mut buf = [0u8; 16];
    let n = fs.read("/etc/init.conf", 0, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"mode=boot\n".as_slice()));
    assert_eq!(fs.write("/etc/init.conf", 0, b"x"), Err(Errno::Erofs));

    let mut count = 0usize;
    fs.readdir("/etc", &mut |name, kind, _| {
        assert_eq!(kind, VfsNodeKind::RegularFile);
        assert!(name == "hostname" || name == "init.conf");
        count = count.saturating_add(1);
        true
    })?;
    assert_eq!(count, 2);
    Ok(())
}
