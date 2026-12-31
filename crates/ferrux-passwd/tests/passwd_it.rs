use ferrux_passwd::{GroupEntry, PasswdEntry, next_group, next_member, next_passwd};
use ferrux_types::Errno;

#[test]
fn parses_passwd_records_with_comments_and_crlf() -> Result<(), Errno> {
    let doc = b"# passwd database\r\n\
\r\n\
root:x:0:0:root:/root:/bin/sh\r\n\
alice:x:1000:1000::/home/alice:/bin/bash\n";

    let (p1, rest) = next_passwd(doc)?.ok_or(Errno::Einval)?;
    assert_eq!(
        p1,
        PasswdEntry {
            name: b"root",
            passwd: b"x",
            uid: 0,
            gid: 0,
            gecos: b"root",
            home: b"/root",
            shell: b"/bin/sh",
        }
    );

    let (p2, rest) = next_passwd(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        p2,
        PasswdEntry {
            name: b"alice",
            passwd: b"x",
            uid: 1000,
            gid: 1000,
            gecos: b"",
            home: b"/home/alice",
            shell: b"/bin/bash",
        }
    );

    assert_eq!(next_passwd(rest)?, None);
    Ok(())
}

#[test]
fn parses_group_records_and_iterates_members() -> Result<(), Errno> {
    let doc = b"# group database\r\n\
wheel:x:10:root,,alice,bob\r\n\
nogroup:x:65534:\n";

    let (g1, rest) = next_group(doc)?.ok_or(Errno::Einval)?;
    assert_eq!(
        g1,
        GroupEntry {
            name: b"wheel",
            passwd: b"x",
            gid: 10,
            members: b"root,,alice,bob",
        }
    );

    let (m1, mrest) = next_member(g1.members).ok_or(Errno::Einval)?;
    assert_eq!(m1, b"root");
    let (m2, mrest) = next_member(mrest).ok_or(Errno::Einval)?;
    assert_eq!(m2, b"alice");
    let (m3, mrest) = next_member(mrest).ok_or(Errno::Einval)?;
    assert_eq!(m3, b"bob");
    assert_eq!(next_member(mrest), None);

    let (g2, rest) = next_group(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        g2,
        GroupEntry {
            name: b"nogroup",
            passwd: b"x",
            gid: 65534,
            members: b"",
        }
    );
    assert_eq!(next_member(g2.members), None);
    assert_eq!(next_group(rest)?, None);
    Ok(())
}

#[test]
fn rejects_malformed_passwd_and_group_records() {
    assert_eq!(next_passwd(b"too:few:fields\n"), Err(Errno::Einval));
    assert_eq!(next_passwd(b"a:b:1:2:c:d:e:extra\n"), Err(Errno::Einval));
    assert_eq!(next_passwd(b"u:x:abc:0::/:/bin/sh\n"), Err(Errno::Einval));
    assert_eq!(
        next_passwd(b"u:x:4294967296:0::/:/bin/sh\n"),
        Err(Errno::Einval)
    );

    assert_eq!(next_group(b"too:few\n"), Err(Errno::Einval));
    assert_eq!(next_group(b"g:x:1:a:extra\n"), Err(Errno::Einval));
    assert_eq!(next_group(b"g:x:notnum:a\n"), Err(Errno::Einval));
    assert_eq!(next_group(b"g:x:4294967296:\n"), Err(Errno::Einval));
}
