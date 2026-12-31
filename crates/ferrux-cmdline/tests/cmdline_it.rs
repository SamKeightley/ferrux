use ferrux_cmdline::{CmdlineParam, init_args, keys_match, lookup_param, next_param};
use ferrux_types::Errno;

#[test]
fn parses_flags_quoted_values_and_stops_at_separator() -> Result<(), Errno> {
    let cmdline = b"quiet root=/dev/sda1 acpi_osi=\"Windows 2020\" loglevel=4 -- single init=/bin/sh\r\n";

    let (p1, rest) = next_param(cmdline)?.ok_or(Errno::Einval)?;
    assert_eq!(
        p1,
        CmdlineParam {
            key: b"quiet",
            value: None,
        }
    );

    let (p2, rest) = next_param(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        p2,
        CmdlineParam {
            key: b"root",
            value: Some(b"/dev/sda1"),
        }
    );

    let (p3, rest) = next_param(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        p3,
        CmdlineParam {
            key: b"acpi_osi",
            value: Some(b"Windows 2020"),
        }
    );

    let (p4, rest) = next_param(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        p4,
        CmdlineParam {
            key: b"loglevel",
            value: Some(b"4"),
        }
    );

    assert_eq!(next_param(rest)?, None);
    assert_eq!(init_args(cmdline)?, Some(b"single init=/bin/sh".as_slice()));
    Ok(())
}

#[test]
fn normalizes_hyphens_and_underscores_in_lookup() -> Result<(), Errno> {
    let cmdline = b"no_timer_check panic-on-warn=1 mem=2G -- init_arg=foo\n";

    assert!(keys_match(b"no-timer-check", b"no_timer_check"));
    assert!(!keys_match(b"root", b"boot"));

    assert_eq!(lookup_param(cmdline, b"no-timer-check")?, Some(None));
    assert_eq!(
        lookup_param(cmdline, b"panic_on_warn")?,
        Some(Some(b"1".as_slice()))
    );
    assert_eq!(
        lookup_param(cmdline, b"mem")?,
        Some(Some(b"2G".as_slice()))
    );
    assert_eq!(lookup_param(cmdline, b"init_arg")?, None);
    assert_eq!(init_args(b"quiet\n")?, None);
    Ok(())
}

#[test]
fn rejects_malformed_quotes_and_empty_keys() {
    assert_eq!(
        next_param(b"acpi_osi=\"Windows 2020\n"),
        Err(Errno::Einval)
    );
    assert_eq!(next_param(b"=value\n"), Err(Errno::Einval));
    assert_eq!(next_param(b"bad\"key=1\n"), Err(Errno::Einval));
    assert_eq!(next_param(b"key=a\"b\n"), Err(Errno::Einval));
    assert_eq!(init_args(b"key=\"unterminated"), Err(Errno::Einval));
}
