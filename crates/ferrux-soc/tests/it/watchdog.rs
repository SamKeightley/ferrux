use ferrux_soc::watchdog::{
    WDIOF_CARDRESET, WDIOF_KEEPALIVEPING, WDIOF_PRETIMEOUT, WDIOF_SETTIMEOUT, Watchdog,
    WatchdogConfig, WatchdogEvent,
};
use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

fn default_config(nowayout: bool) -> WatchdogConfig {
    WatchdogConfig {
        min_timeout_ns: 1_000,
        max_timeout_ns: 60_000,
        default_timeout_ns: 10_000,
        nowayout,
        supports_magic_close: true,
    }
}

#[test]
fn double_open_and_invalid_timeouts_fail_explicitly() {
    let bad_cfg = WatchdogConfig {
        min_timeout_ns: 10_000,
        max_timeout_ns: 5_000,
        default_timeout_ns: 6_000,
        nowayout: false,
        supports_magic_close: true,
    };
    assert_eq!(Watchdog::new(bad_cfg), Err(Errno::Einval));

    let Ok(mut wdt) = Watchdog::new(default_config(false)) else {
        return;
    };
    assert_eq!(wdt.open(LogicalTick(0)), Ok(()));
    assert_eq!(wdt.open(LogicalTick(100)), Err(Errno::Ebusy));

    assert_eq!(wdt.set_timeout(500, LogicalTick(100)), Err(Errno::Einval));
    assert_eq!(
        wdt.set_timeout(70_000, LogicalTick(100)),
        Err(Errno::Einval)
    );
    assert_eq!(wdt.set_timeout(20_000, LogicalTick(100)), Ok(()));
    assert_ne!(wdt.status_flags() & WDIOF_SETTIMEOUT, 0);

    assert_eq!(wdt.set_pretimeout(20_000), Err(Errno::Einval));
    assert_eq!(wdt.set_pretimeout(25_000), Err(Errno::Einval));
    assert_eq!(wdt.set_pretimeout(5_000), Ok(()));
    assert_ne!(wdt.status_flags() & WDIOF_PRETIMEOUT, 0);
    assert_eq!(wdt.verify_invariants(), Ok(()));
}

#[test]
fn keepalive_resets_window_and_pretimeout_fires_once() {
    let Ok(mut wdt) = Watchdog::new(default_config(false)) else {
        return;
    };
    assert_eq!(wdt.open(LogicalTick(0)), Ok(()));
    assert_eq!(wdt.set_pretimeout(3_000), Ok(()));

    // Before pretimeout threshold (10_000 - 3_000 = 7_000).
    assert_eq!(wdt.advance_time(LogicalTick(6_999)), WatchdogEvent::Clear);
    // Keepalive resets the window.
    assert_eq!(wdt.keepalive(LogicalTick(6_999)), Ok(()));
    assert_ne!(wdt.status_flags() & WDIOF_KEEPALIVEPING, 0);
    assert_eq!(wdt.ping_count(), 1);
    assert_eq!(wdt.advance_time(LogicalTick(10_000)), WatchdogEvent::Clear);

    // Pretimeout fires once at elapsed == 7_000 (tick 13_999).
    assert_eq!(
        wdt.advance_time(LogicalTick(13_999)),
        WatchdogEvent::Pretimeout
    );
    assert_eq!(wdt.advance_time(LogicalTick(14_500)), WatchdogEvent::Clear);

    // BarkReset fires at elapsed == 10_000 (tick 16_999).
    assert_eq!(
        wdt.advance_time(LogicalTick(16_999)),
        WatchdogEvent::BarkReset
    );
    assert!(!wdt.is_running());
    assert_ne!(wdt.boot_status() & WDIOF_CARDRESET, 0);
    assert_eq!(wdt.bark_count(), 1);
    assert_eq!(wdt.advance_time(LogicalTick(20_000)), WatchdogEvent::Clear);
    assert_eq!(wdt.verify_invariants(), Ok(()));
}

#[test]
fn magic_close_stops_timer_while_unexpected_close_keeps_running() {
    let Ok(mut wdt) = Watchdog::new(default_config(false)) else {
        return;
    };
    assert_eq!(wdt.open(LogicalTick(0)), Ok(()));

    // Unexpected close without 'V' keeps timer running.
    assert_eq!(wdt.close(), Ok(false));
    assert!(!wdt.is_open());
    assert!(wdt.is_running());
    assert_eq!(wdt.unexpected_close_count(), 1);

    // Re-open, arm magic-close with 'V', and close cleanly.
    assert_eq!(wdt.open(LogicalTick(1_000)), Ok(()));
    assert_eq!(wdt.write_bytes(b"V", LogicalTick(2_000)), Ok(()));
    assert!(wdt.magic_close_armed());
    assert_eq!(wdt.close(), Ok(true));
    assert!(!wdt.is_running());
    assert_eq!(wdt.advance_time(LogicalTick(50_000)), WatchdogEvent::Clear);
    assert_eq!(wdt.verify_invariants(), Ok(()));
}

#[test]
fn nowayout_keeps_timer_running_even_after_magic_close() {
    let Ok(mut wdt) = Watchdog::new(default_config(true)) else {
        return;
    };
    assert_eq!(wdt.open(LogicalTick(0)), Ok(()));
    assert_eq!(wdt.write_bytes(b"V", LogicalTick(1_000)), Ok(()));
    assert_eq!(wdt.close(), Ok(false));
    assert!(wdt.is_running());
    assert_eq!(
        wdt.advance_time(LogicalTick(11_000)),
        WatchdogEvent::BarkReset
    );
    assert_eq!(wdt.verify_invariants(), Ok(()));
}

#[test]
fn hash_state_is_deterministic_and_tracks_transitions() {
    let Ok(mut w1) = Watchdog::new(default_config(false)) else {
        return;
    };
    let Ok(mut w2) = Watchdog::new(default_config(false)) else {
        return;
    };
    assert_eq!(w1.open(LogicalTick(10)), Ok(()));
    assert_eq!(w2.open(LogicalTick(10)), Ok(()));

    let mut h1 = DeterministicHasher::new();
    let mut h2 = DeterministicHasher::new();
    w1.hash_state(&mut h1);
    w2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
    assert_eq!(w1.state_hash(), w2.state_hash());

    assert_eq!(w2.keepalive(LogicalTick(25)), Ok(()));
    assert_ne!(w1.state_hash(), w2.state_hash());
}

#[test]
fn non_magic_close_and_overwritten_magic_char_semantics() -> Result<(), Errno> {
    // 1. When supports_magic_close == false and nowayout == false (Linux watchdog_dev.c:995):
    // normal close stops the watchdog without requiring 'V'.
    let cfg_no_magic = WatchdogConfig {
        min_timeout_ns: 1_000,
        max_timeout_ns: 60_000,
        default_timeout_ns: 10_000,
        nowayout: false,
        supports_magic_close: false,
    };
    let mut wdt = Watchdog::new(cfg_no_magic)?;
    wdt.open(LogicalTick(0))?;
    assert_eq!(wdt.close(), Ok(true));
    assert!(!wdt.is_running());
    assert_eq!(wdt.unexpected_close_count(), 0);

    // 2. When supports_magic_close == false and nowayout == true: close still keeps running.
    let cfg_nowayout = WatchdogConfig {
        nowayout: true,
        ..cfg_no_magic
    };
    let mut wdt_nw = Watchdog::new(cfg_nowayout)?;
    wdt_nw.open(LogicalTick(0))?;
    assert_eq!(wdt_nw.close(), Ok(false));
    assert!(wdt_nw.is_running());
    assert_eq!(wdt_nw.unexpected_close_count(), 1);

    // 3. When supports_magic_close == true: writing 'V' then another non-'V' byte disarms magic close.
    let mut wdt_m = Watchdog::new(default_config(false))?;
    wdt_m.open(LogicalTick(0))?;
    wdt_m.write_bytes(b"V", LogicalTick(100))?;
    assert!(wdt_m.magic_close_armed());
    wdt_m.write_bytes(b"k", LogicalTick(200))?;
    assert!(!wdt_m.magic_close_armed());
    assert_eq!(wdt_m.close(), Ok(false));
    assert!(wdt_m.is_running());
    Ok(())
}
