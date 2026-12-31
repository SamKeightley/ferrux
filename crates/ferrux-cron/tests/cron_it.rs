use ferrux_cron::{CronExpr, DateTime};
use ferrux_types::Errno;

#[test]
fn datetime_unix_round_trip() {
    let epoch = DateTime::from_unix_secs(0);
    assert_eq!(epoch.year, 1970);
    assert_eq!(epoch.month, 1);
    assert_eq!(epoch.day, 1);
    assert_eq!(epoch.hour, 0);
    assert_eq!(epoch.minute, 0);
    assert_eq!(epoch.weekday, 4); // Thursday
    assert_eq!(epoch.to_unix_secs(), Ok(0));

    let leap = DateTime {
        year: 2024,
        month: 2,
        day: 29,
        hour: 12,
        minute: 30,
        weekday: 4,
    };
    let secs = leap.to_unix_secs();
    assert!(secs.is_ok());
    if let Ok(s) = secs {
        assert_eq!(DateTime::from_unix_secs(s), leap);
    }

    let invalid = DateTime {
        year: 2023,
        month: 2,
        day: 29,
        hour: 0,
        minute: 0,
        weekday: 3,
    };
    assert_eq!(invalid.to_unix_secs(), Err(Errno::Einval));
}

#[test]
fn cron_wildcard_steps_ranges_and_sunday_seven() {
    let any = CronExpr::parse("* * * * *");
    assert!(any.is_ok());
    if let Ok(expr) = any {
        let dt = DateTime::from_unix_secs(0);
        assert!(expr.matches(&dt));
        assert_eq!(expr.next_after(&dt, 1), Some(DateTime::from_unix_secs(60)));
    }

    let work = CronExpr::parse("*/15 9-17 * * 1-5");
    assert!(work.is_ok());
    if let Ok(expr) = work {
        // 2024-01-01 is Monday (weekday 1).
        let mon_morning = DateTime {
            year: 2024,
            month: 1,
            day: 1,
            hour: 8,
            minute: 50,
            weekday: 1,
        };
        assert!(!expr.matches(&mon_morning));
        assert_eq!(
            expr.next_after(&mon_morning, 1),
            Some(DateTime {
                year: 2024,
                month: 1,
                day: 1,
                hour: 9,
                minute: 0,
                weekday: 1,
            })
        );
    }

    let sun7 = CronExpr::parse("0 12 * * 7");
    assert!(sun7.is_ok());
    if let Ok(expr) = sun7 {
        // 2024-01-07 is Sunday (weekday 0).
        let sunday = DateTime {
            year: 2024,
            month: 1,
            day: 7,
            hour: 12,
            minute: 0,
            weekday: 0,
        };
        assert!(expr.matches(&sunday));
    }
}

#[test]
fn posix_dom_dow_or_and_leap_day() {
    // Both DOM (15) and DOW (1 = Monday) restricted -> matches either.
    let expr_res = CronExpr::parse("0 0 15 * 1");
    assert!(expr_res.is_ok());
    if let Ok(expr) = expr_res {
        let mon_1 = DateTime {
            year: 2024,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            weekday: 1,
        };
        let wed_15 = DateTime {
            year: 2024,
            month: 5,
            day: 15,
            hour: 0,
            minute: 0,
            weekday: 3,
        };
        let tue_2 = DateTime {
            year: 2024,
            month: 1,
            day: 2,
            hour: 0,
            minute: 0,
            weekday: 2,
        };
        assert!(expr.matches(&mon_1));
        assert!(expr.matches(&wed_15));
        assert!(!expr.matches(&tue_2));
    }

    // Leap day Feb 29.
    let leap_res = CronExpr::parse("0 0 29 2 *");
    assert!(leap_res.is_ok());
    if let Ok(expr) = leap_res {
        let start = DateTime {
            year: 2024,
            month: 3,
            day: 1,
            hour: 0,
            minute: 0,
            weekday: 5,
        };
        assert_eq!(
            expr.next_after(&start, 5),
            Some(DateTime {
                year: 2028,
                month: 2,
                day: 29,
                hour: 0,
                minute: 0,
                weekday: 2,
            })
        );
    }
}

#[test]
fn rejects_invalid_expressions() {
    assert_eq!(CronExpr::parse("* * * *"), Err(Errno::Einval));
    assert_eq!(CronExpr::parse("* * * * * *"), Err(Errno::Einval));
    assert_eq!(CronExpr::parse("60 * * * *"), Err(Errno::Einval));
    assert_eq!(CronExpr::parse("* 24 * * *"), Err(Errno::Einval));
    assert_eq!(CronExpr::parse("* * 0 * *"), Err(Errno::Einval));
    assert_eq!(CronExpr::parse("* * * 13 *"), Err(Errno::Einval));
    assert_eq!(CronExpr::parse("10-5 * * * *"), Err(Errno::Einval));
    assert_eq!(CronExpr::parse("*/0 * * * *"), Err(Errno::Einval));
}
