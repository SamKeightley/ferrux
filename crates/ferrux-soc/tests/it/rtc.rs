// SPDX-License-Identifier: GPL-2.0-only

use ferrux_soc::rtc::{RTC_AF, RTC_IRQF, RTC_PF, RTC_UF, Rtc, RtcTime};
use ferrux_types::Errno;

#[test]
fn leap_year_validation_and_invalid_time_rejection() {
    // Leap years: 2000 (divisible by 400) and 2024 (divisible by 4, not 100)
    assert!(RtcTime::is_leap_year(2000));
    assert!(RtcTime::is_leap_year(2024));
    assert!(RtcTime::new(2000, 2, 29, 12, 0, 0).is_ok());
    assert!(RtcTime::new(2024, 2, 29, 23, 59, 59).is_ok());

    // Non-leap century year: 1900 (and 2100) must reject Feb 29
    assert!(!RtcTime::is_leap_year(1900));
    assert!(!RtcTime::is_leap_year(2100));
    assert!(!RtcTime::is_leap_year(2023));
    assert_eq!(RtcTime::new(1900, 2, 29, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(RtcTime::new(2100, 2, 29, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(RtcTime::new(2023, 2, 29, 0, 0, 0), Err(Errno::Einval));

    // Invalid fields
    assert_eq!(RtcTime::new(0, 1, 1, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(RtcTime::new(10_000, 1, 1, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(RtcTime::new(2024, 0, 1, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(RtcTime::new(2024, 13, 1, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(RtcTime::new(2024, 4, 31, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(RtcTime::new(2024, 1, 0, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(RtcTime::new(2024, 1, 1, 24, 0, 0), Err(Errno::Einval));
    assert_eq!(RtcTime::new(2024, 1, 1, 0, 60, 0), Err(Errno::Einval));
    assert_eq!(RtcTime::new(2024, 1, 1, 0, 0, 60), Err(Errno::Einval));
}

#[test]
fn epoch_roundtrip_exact() {
    let samples = [
        (RtcTime::EPOCH, 0i64),
        (
            RtcTime {
                year: 1970,
                month: 1,
                day: 2,
                hour: 0,
                min: 0,
                sec: 0,
            },
            86_400,
        ),
        (
            RtcTime {
                year: 2000,
                month: 2,
                day: 29,
                hour: 0,
                min: 0,
                sec: 0,
            },
            951_782_400,
        ),
        (
            RtcTime {
                year: 2024,
                month: 2,
                day: 29,
                hour: 12,
                min: 34,
                sec: 56,
            },
            1_709_210_096,
        ),
        (
            RtcTime {
                year: 1969,
                month: 12,
                day: 31,
                hour: 23,
                min: 59,
                sec: 59,
            },
            -1,
        ),
    ];

    for (time, expected_epoch) in samples {
        let secs = time.to_epoch_secs();
        assert_eq!(secs, Ok(expected_epoch));
        assert_eq!(RtcTime::from_epoch_secs(expected_epoch), Ok(time));
    }
}

#[test]
fn alarm_firing_and_interrupt_flags() {
    let start = RtcTime::new(2024, 2, 28, 23, 59, 50).unwrap_or(RtcTime::EPOCH);
    let alarm = RtcTime::new(2024, 2, 29, 0, 0, 0).unwrap_or(RtcTime::EPOCH);
    let mut rtc = Rtc::new(start).unwrap_or_default();

    // Enabling alarm before setting returns EINVAL
    assert_eq!(rtc.enable_alarm(), Err(Errno::Einval));

    assert_eq!(rtc.set_alarm(alarm), Ok(()));
    assert_eq!(rtc.read_alarm(), Ok(Some(alarm)));
    assert_eq!(rtc.enable_alarm(), Ok(()));
    assert!(rtc.alarm_enabled());

    // Advance 5s: before alarm -> no flags raised
    assert_eq!(rtc.advance_secs(5), Ok(0));
    assert_eq!(rtc.pending_flags(), 0);

    // Advance 5s: crosses alarm exactly at 2024-02-29T00:00:00 -> RTC_AF | RTC_IRQF
    assert_eq!(rtc.advance_secs(5), Ok(RTC_AF | RTC_IRQF));
    assert_eq!(rtc.read_time(), Ok(alarm));
    assert_eq!(rtc.pending_flags(), RTC_AF | RTC_IRQF);
    assert_eq!(rtc.take_irq_flags(), RTC_AF | RTC_IRQF);
    assert_eq!(rtc.pending_flags(), 0);

    // Enable update + periodic IRQs and check rate validation
    assert_eq!(rtc.set_periodic_rate_hz(3), Err(Errno::Einval));
    assert_eq!(rtc.set_periodic_rate_hz(1), Err(Errno::Einval));
    assert_eq!(rtc.set_periodic_rate_hz(128), Ok(()));
    assert_eq!(rtc.periodic_rate_hz(), 128);
    rtc.set_update_irq_enabled(true);
    rtc.set_periodic_irq_enabled(true);
    assert_eq!(rtc.advance_secs(1), Ok(RTC_UF | RTC_PF | RTC_IRQF));

    // Disable alarm prevents future firing
    rtc.disable_alarm();
    assert!(!rtc.alarm_enabled());
    assert!(rtc.verify_invariants());
}

#[test]
fn advance_secs_and_hash_state_are_deterministic() {
    let run = || {
        let mut rtc = Rtc::new(RtcTime::EPOCH).unwrap_or_default();
        let h0 = rtc.hash_state();
        let alarm = RtcTime::new(1970, 1, 1, 0, 1, 0).unwrap_or(RtcTime::EPOCH);
        let _ = rtc.set_alarm(alarm);
        let _ = rtc.enable_alarm();
        let _ = rtc.advance_secs(60);
        let h1 = rtc.hash_state();
        (h0, h1, rtc.read_time(), rtc.pending_flags())
    };

    let (a0, a1, at, af) = run();
    let (b0, b1, bt, bf) = run();
    assert_eq!((a0, a1, at, af), (b0, b1, bt, bf));
    assert_ne!(a0, a1);
    assert_eq!(af, RTC_AF | RTC_IRQF);
}
