use ferrux_nsswitch::{
    NssAction, NssEntry, NssSource, lookup_database, next_action, next_entry, next_source,
};
use ferrux_types::Errno;

#[test]
fn parses_entries_with_comments_and_crlf() -> Result<(), Errno> {
    let doc = b"# /etc/nsswitch.conf\r\n\
\r\n\
passwd:\tfiles systemd # user accounts\r\n\
hosts: files myhostname [NOTFOUND=return !UNAVAIL=continue] dns\n\
ethers:\n";

    let (e1, rest) = next_entry(doc)?.ok_or(Errno::Einval)?;
    assert_eq!(
        e1,
        NssEntry {
            database: b"passwd",
            sources: b"files systemd",
        }
    );

    let (e2, rest) = next_entry(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        e2,
        NssEntry {
            database: b"hosts",
            sources: b"files myhostname [NOTFOUND=return !UNAVAIL=continue] dns",
        }
    );

    let (e3, rest) = next_entry(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        e3,
        NssEntry {
            database: b"ethers",
            sources: b"",
        }
    );

    assert_eq!(next_entry(rest)?, None);
    Ok(())
}

#[test]
fn looks_up_database_sources_and_actions() -> Result<(), Errno> {
    let doc = b"\
passwd: files sss\n\
hosts: files mdns4_minimal [NOTFOUND=return !UNAVAIL=continue] dns\n";

    assert_eq!(lookup_database(doc, b"PASSWD")?, Some(b"files sss".as_slice()));
    assert_eq!(lookup_database(doc, b"shadow")?, None);

    let hosts = lookup_database(doc, b"hosts")?.ok_or(Errno::Einval)?;
    let (s1, rest) = next_source(hosts)?.ok_or(Errno::Einval)?;
    assert_eq!(
        s1,
        NssSource {
            name: b"files",
            action: None,
        }
    );

    let (s2, rest) = next_source(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        s2,
        NssSource {
            name: b"mdns4_minimal",
            action: Some(b"NOTFOUND=return !UNAVAIL=continue"),
        }
    );

    let act_expr = s2.action.ok_or(Errno::Einval)?;
    let (a1, act_rest) = next_action(act_expr)?.ok_or(Errno::Einval)?;
    assert_eq!(
        a1,
        NssAction {
            negated: false,
            status: b"NOTFOUND",
            action: b"return",
        }
    );
    let (a2, act_rest) = next_action(act_rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        a2,
        NssAction {
            negated: true,
            status: b"UNAVAIL",
            action: b"continue",
        }
    );
    assert_eq!(next_action(act_rest)?, None);

    let (s3, rest) = next_source(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        s3,
        NssSource {
            name: b"dns",
            action: None,
        }
    );
    assert_eq!(next_source(rest)?, None);
    Ok(())
}

#[test]
fn rejects_malformed_nsswitch_inputs() {
    assert_eq!(next_entry(b"hosts files dns\n"), Err(Errno::Einval));
    assert_eq!(next_entry(b": files\n"), Err(Errno::Einval));
    assert_eq!(next_entry(b"bad db: files\n"), Err(Errno::Einval));

    assert_eq!(next_source(b"[NOTFOUND=return]"), Err(Errno::Einval));
    assert_eq!(next_source(b"dns [NOTFOUND=return"), Err(Errno::Einval));
    assert_eq!(next_source(b"dns []"), Err(Errno::Einval));
    assert_eq!(next_source(b"dns]"), Err(Errno::Einval));

    assert_eq!(next_action(b"NOTFOUND"), Err(Errno::Einval));
    assert_eq!(next_action(b"=return"), Err(Errno::Einval));
    assert_eq!(next_action(b"NOTFOUND="), Err(Errno::Einval));
    assert_eq!(next_action(b"!=return"), Err(Errno::Einval));
}
