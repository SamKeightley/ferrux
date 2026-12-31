use ferrux_crontab::{CronSchedule, CrontabItem, SpecialSchedule, next_item};
use ferrux_types::Errno;

#[test]
fn parses_user_crontab_with_env_special_and_fields() -> Result<(), Errno> {
    let doc = b"# user crontab\r\n\
\r\n\
SHELL=/bin/sh\r\n\
MAILTO=\"admin@example.org\"\n\
@reboot /usr/local/bin/init.sh\r\n\
@DAILY /usr/bin/backup # arg\n\
*/15 9-17 * * 1-5 /usr/bin/poll --quiet\n";

    let (i1, rest) = next_item(doc, false)?.ok_or(Errno::Einval)?;
    assert_eq!(
        i1,
        CrontabItem::Env {
            key: b"SHELL",
            value: b"/bin/sh",
        }
    );

    let (i2, rest) = next_item(rest, false)?.ok_or(Errno::Einval)?;
    assert_eq!(
        i2,
        CrontabItem::Env {
            key: b"MAILTO",
            value: b"admin@example.org",
        }
    );

    let (i3, rest) = next_item(rest, false)?.ok_or(Errno::Einval)?;
    assert_eq!(
        i3,
        CrontabItem::Job {
            schedule: CronSchedule::Special(SpecialSchedule::Reboot),
            user: None,
            command: b"/usr/local/bin/init.sh",
        }
    );

    let (i4, rest) = next_item(rest, false)?.ok_or(Errno::Einval)?;
    assert_eq!(
        i4,
        CrontabItem::Job {
            schedule: CronSchedule::Special(SpecialSchedule::Daily),
            user: None,
            command: b"/usr/bin/backup # arg",
        }
    );

    let (i5, rest) = next_item(rest, false)?.ok_or(Errno::Einval)?;
    assert_eq!(
        i5,
        CrontabItem::Job {
            schedule: CronSchedule::Fields {
                minute: b"*/15",
                hour: b"9-17",
                dom: b"*",
                month: b"*",
                dow: b"1-5",
            },
            user: None,
            command: b"/usr/bin/poll --quiet",
        }
    );

    assert_eq!(next_item(rest, false)?, None);
    Ok(())
}

#[test]
fn parses_system_crontab_with_user_field() -> Result<(), Errno> {
    let doc = b"\
@hourly root run-parts /etc/cron.hourly\n\
0 3 * * 0 root /usr/local/sbin/scrub\n\
@annually root /usr/local/sbin/rotate\n\
@monthly root /usr/local/sbin/report\n\
@weekly root /usr/local/sbin/compact\n";

    let (j1, rest) = next_item(doc, true)?.ok_or(Errno::Einval)?;
    assert_eq!(
        j1,
        CrontabItem::Job {
            schedule: CronSchedule::Special(SpecialSchedule::Hourly),
            user: Some(b"root"),
            command: b"run-parts /etc/cron.hourly",
        }
    );

    let (j2, rest) = next_item(rest, true)?.ok_or(Errno::Einval)?;
    assert_eq!(
        j2,
        CrontabItem::Job {
            schedule: CronSchedule::Fields {
                minute: b"0",
                hour: b"3",
                dom: b"*",
                month: b"*",
                dow: b"0",
            },
            user: Some(b"root"),
            command: b"/usr/local/sbin/scrub",
        }
    );

    let (j3, rest) = next_item(rest, true)?.ok_or(Errno::Einval)?;
    assert!(matches!(
        j3,
        CrontabItem::Job {
            schedule: CronSchedule::Special(SpecialSchedule::Yearly),
            user: Some(b"root"),
            ..
        }
    ));

    let (j4, rest) = next_item(rest, true)?.ok_or(Errno::Einval)?;
    assert!(matches!(
        j4,
        CrontabItem::Job {
            schedule: CronSchedule::Special(SpecialSchedule::Monthly),
            user: Some(b"root"),
            ..
        }
    ));

    let (j5, rest) = next_item(rest, true)?.ok_or(Errno::Einval)?;
    assert!(matches!(
        j5,
        CrontabItem::Job {
            schedule: CronSchedule::Special(SpecialSchedule::Weekly),
            user: Some(b"root"),
            ..
        }
    ));

    assert_eq!(next_item(rest, true)?, None);
    Ok(())
}

#[test]
fn rejects_malformed_crontab_lines() {
    assert_eq!(next_item(b"@fortnightly /bin/true\n", false), Err(Errno::Einval));
    assert_eq!(next_item(b"@daily\n", false), Err(Errno::Einval));
    assert_eq!(next_item(b"@daily root\n", true), Err(Errno::Einval));
    assert_eq!(next_item(b"* * * *\n", false), Err(Errno::Einval));
    assert_eq!(next_item(b"* * * * *\n", false), Err(Errno::Einval));
    assert_eq!(next_item(b"* * * * * root\n", true), Err(Errno::Einval));
    assert_eq!(next_item(b"=value\n", false), Err(Errno::Einval));
}
