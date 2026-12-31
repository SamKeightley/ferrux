use ferrux_mounts::{
    MountEntry, lookup_by_fstype, lookup_by_target, next_mount, next_option, unescape_octal,
};
use ferrux_types::Errno;

#[test]
fn parses_mounts_with_crlf_comments_and_options() -> Result<(), Errno> {
    let doc = b"# /proc/mounts\r\n\
\r\n\
/dev/sda1 / ext4 rw,relatime,errors=remount-ro 0 1\r\n\
tmpfs /mnt/my\\040dir\\134sub tmpfs rw,nosuid,nodev 0 0\n";

    let (m1, rest) = next_mount(doc)?.ok_or(Errno::Einval)?;
    assert_eq!(
        m1,
        MountEntry {
            source: b"/dev/sda1",
            target: b"/",
            fstype: b"ext4",
            options: b"rw,relatime,errors=remount-ro",
            dump: 0,
            passno: 1,
        }
    );

    let (o1, orest) = next_option(m1.options).ok_or(Errno::Einval)?;
    assert_eq!(o1, b"rw");
    let (o2, orest) = next_option(orest).ok_or(Errno::Einval)?;
    assert_eq!(o2, b"relatime");
    let (o3, orest) = next_option(orest).ok_or(Errno::Einval)?;
    assert_eq!(o3, b"errors=remount-ro");
    assert_eq!(next_option(orest), None);

    let (m2, rest) = next_mount(rest)?.ok_or(Errno::Einval)?;
    let mut out = [0u8; 64];
    let n = unescape_octal(m2.target, &mut out)?;
    assert_eq!(out.get(..n), Some(b"/mnt/my dir\\sub".as_slice()));

    assert_eq!(next_mount(rest)?, None);
    Ok(())
}

#[test]
fn looks_up_by_target_and_fstype() -> Result<(), Errno> {
    let doc = b"\
proc /proc proc rw,nosuid,nodev,noexec 0 0\n\
/dev/nvme0n1p2 / ext4 rw,relatime 0 1\n";

    let root = lookup_by_target(doc, b"/")?.ok_or(Errno::Einval)?;
    assert_eq!(root.source, b"/dev/nvme0n1p2");
    assert_eq!(lookup_by_target(doc, b"/missing")?, None);

    let proc_m = lookup_by_fstype(doc, b"proc")?.ok_or(Errno::Einval)?;
    assert_eq!(proc_m.target, b"/proc");
    assert_eq!(lookup_by_fstype(doc, b"btrfs")?, None);
    Ok(())
}

#[test]
fn rejects_malformed_mounts_and_escapes() {
    assert_eq!(next_mount(b"/dev/sda1 / ext4 rw 0\n"), Err(Errno::Einval));
    assert_eq!(
        next_mount(b"/dev/sda1 / ext4 rw 0 1 extra\n"),
        Err(Errno::Einval)
    );
    assert_eq!(
        next_mount(b"/dev/sda1 / ext4 rw x 1\n"),
        Err(Errno::Einval)
    );
    assert_eq!(
        next_mount(b"/dev/sda1 / ext4 rw 0 y\n"),
        Err(Errno::Einval)
    );

    let mut small = [0u8; 2];
    assert_eq!(unescape_octal(b"abc", &mut small), Err(Errno::Einval));
    assert_eq!(unescape_octal(b"\\04", &mut small), Err(Errno::Einval));
    assert_eq!(unescape_octal(b"\\089", &mut small), Err(Errno::Einval));
    assert_eq!(unescape_octal(b"\\400", &mut small), Err(Errno::Einval));
}
