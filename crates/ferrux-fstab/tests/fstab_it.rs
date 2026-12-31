use ferrux_fstab::{FstabEntry, next_entry, next_option, unescape_field};
use ferrux_types::Errno;

#[test]
fn parses_6_and_4_field_entries_comments_crlf_and_options() -> Result<(), Errno> {
    let doc = b"# /etc/fstab\r\n\
\r\n\
UUID=1234 / ext4 defaults,noatime,errors=remount-ro 0 1\r\n\
tmpfs /tmp tmpfs nosuid,nodev\n";

    let (e1, rest) = next_entry(doc)?.ok_or(Errno::Einval)?;
    assert_eq!(
        e1,
        FstabEntry {
            spec: b"UUID=1234",
            mount_point: b"/",
            fs_type: b"ext4",
            options: b"defaults,noatime,errors=remount-ro",
            dump: 0,
            passno: 1,
        }
    );

    let (o1, orest) = next_option(e1.options).ok_or(Errno::Einval)?;
    assert_eq!(o1, b"defaults");
    let (o2, orest) = next_option(orest).ok_or(Errno::Einval)?;
    assert_eq!(o2, b"noatime");
    let (o3, orest) = next_option(orest).ok_or(Errno::Einval)?;
    assert_eq!(o3, b"errors=remount-ro");
    assert_eq!(next_option(orest), None);

    let (e2, rest) = next_entry(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        e2,
        FstabEntry {
            spec: b"tmpfs",
            mount_point: b"/tmp",
            fs_type: b"tmpfs",
            options: b"nosuid,nodev",
            dump: 0,
            passno: 0,
        }
    );

    assert_eq!(next_entry(rest)?, None);
    Ok(())
}

#[test]
fn unescapes_octal_sequences_and_checks_errors() -> Result<(), Errno> {
    let mut out = [0u8; 64];
    let n = unescape_field(b"/mnt/my\\040drive\\011tab\\012nl\\134bs", &mut out)?;
    assert_eq!(
        out.get(..n).ok_or(Errno::Einval)?,
        b"/mnt/my drive\ttab\nnl\\bs"
    );

    assert_eq!(unescape_field(b"\\04", &mut out), Err(Errno::Einval));
    assert_eq!(unescape_field(b"\\400", &mut out), Err(Errno::Einval));
    assert_eq!(unescape_field(b"\\08a", &mut out), Err(Errno::Einval));

    let mut short = [0u8; 3];
    assert_eq!(unescape_field(b"abcd", &mut short), Err(Errno::Enomem));
    Ok(())
}

#[test]
fn rejects_malformed_fstab_entries() {
    assert_eq!(next_entry(b"only three fields\n"), Err(Errno::Einval));
    assert_eq!(next_entry(b"a b c d 0 1 extra\n"), Err(Errno::Einval));
    assert_eq!(next_entry(b"a b c d nope 0\n"), Err(Errno::Einval));
    assert_eq!(next_entry(b"a b c d 0 4294967296\n"), Err(Errno::Einval));
}
