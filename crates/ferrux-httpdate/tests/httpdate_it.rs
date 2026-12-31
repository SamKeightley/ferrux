use ferrux_httpdate::{
    HttpDate, IMF_FIXDATE_LEN, format_imf_fixdate, parse_imf_fixdate, to_unix_secs,
};
use ferrux_types::Errno;

#[test]
fn httpdate_parse_format_and_unix_secs() {
    let rfc = b"Sun, 06 Nov 1994 08:49:37 GMT";
    let d = parse_imf_fixdate(rfc).expect("parse rfc example");
    assert_eq!(
        d,
        HttpDate {
            year: 1994,
            month: 11,
            day: 6,
            hour: 8,
            minute: 49,
            second: 37,
            weekday: 0,
        }
    );
    assert_eq!(to_unix_secs(d), Ok(784_111_777));

    let mut out = [0u8; IMF_FIXDATE_LEN];
    let n = format_imf_fixdate(d, &mut out).expect("format rfc example");
    assert_eq!(n, IMF_FIXDATE_LEN);
    assert_eq!(&out, rfc);

    // Unix epoch.
    let epoch_bytes = b"Thu, 01 Jan 1970 00:00:00 GMT";
    let epoch = parse_imf_fixdate(epoch_bytes).expect("parse epoch");
    assert_eq!(to_unix_secs(epoch), Ok(0));
    assert_eq!(epoch.weekday, 4);

    // Pre-epoch date: 1969-12-31 23:59:59 -> -1.
    let pre = parse_imf_fixdate(b"Wed, 31 Dec 1969 23:59:59 GMT").expect("parse pre-epoch");
    assert_eq!(to_unix_secs(pre), Ok(-1));

    // Leap day 2020-02-29.
    let leap_bytes = b"Sat, 29 Feb 2020 12:00:00 GMT";
    let leap = parse_imf_fixdate(leap_bytes).expect("parse leap day");
    assert_eq!(leap.weekday, 6);
    assert_eq!(to_unix_secs(leap), Ok(1_582_977_600));
    let mut out2 = [0u8; 32];
    let n2 = format_imf_fixdate(
        HttpDate {
            weekday: 0, // ignored/recomputed by formatter
            ..leap
        },
        &mut out2,
    )
    .expect("format leap day");
    assert_eq!(out2.get(..n2).unwrap_or_default(), leap_bytes);
}

#[test]
fn httpdate_rejections() {
    // Mismatched weekday (1994-11-06 is Sun, not Mon).
    assert_eq!(
        parse_imf_fixdate(b"Mon, 06 Nov 1994 08:49:37 GMT"),
        Err(Errno::Einval)
    );
    // Non-leap Feb 29 (2021 and 1900).
    assert_eq!(
        parse_imf_fixdate(b"Mon, 29 Feb 2021 00:00:00 GMT"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_imf_fixdate(b"Thu, 29 Feb 1900 00:00:00 GMT"),
        Err(Errno::Einval)
    );
    // Wrong timezone.
    assert_eq!(
        parse_imf_fixdate(b"Sun, 06 Nov 1994 08:49:37 UTC"),
        Err(Errno::Einval)
    );
    // Wrong length.
    assert_eq!(
        parse_imf_fixdate(b"Sun, 6 Nov 1994 08:49:37 GMT"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_imf_fixdate(b""), Err(Errno::Einval));
    // Out-of-range time.
    assert_eq!(
        parse_imf_fixdate(b"Sun, 06 Nov 1994 24:00:00 GMT"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_imf_fixdate(b"Sun, 06 Nov 1994 08:60:00 GMT"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_imf_fixdate(b"Sun, 06 Nov 1994 08:49:60 GMT"),
        Err(Errno::Einval)
    );
    // Invalid date to format / short buffer.
    let mut short = [0u8; 28];
    let valid = HttpDate {
        year: 2020,
        month: 2,
        day: 29,
        hour: 0,
        minute: 0,
        second: 0,
        weekday: 6,
    };
    assert_eq!(format_imf_fixdate(valid, &mut short), Err(Errno::Enomem));
    let mut full = [0u8; 29];
    let bad = HttpDate {
        year: 2021,
        ..valid
    };
    assert_eq!(format_imf_fixdate(bad, &mut full), Err(Errno::Einval));
    assert_eq!(to_unix_secs(bad), Err(Errno::Einval));
}
