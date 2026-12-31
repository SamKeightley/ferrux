use ferrux_backlight::{BacklightDev, BacklightPower, BacklightType};
use ferrux_types::Errno;

#[test]
fn constructor_and_brightness_bounds() {
    assert_eq!(
        BacklightDev::new(0, 0, BacklightPower::Unblank, BacklightType::Raw),
        Err(Errno::Einval)
    );
    assert_eq!(
        BacklightDev::new(255, 256, BacklightPower::Unblank, BacklightType::Platform),
        Err(Errno::Erange)
    );

    let Ok(mut bl) = BacklightDev::new(255, 128, BacklightPower::Unblank, BacklightType::Firmware)
    else {
        panic!("expected valid backlight device");
    };
    assert_eq!(bl.actual_brightness, 128);
    assert_eq!(bl.set_brightness(256), Err(Errno::Erange));
    assert_eq!(bl.brightness, 128);
    assert_eq!(bl.set_brightness(255), Ok(255));
    assert_eq!(bl.actual_brightness, 255);
}

#[test]
fn power_state_gating_and_effective_brightness() {
    let Ok(mut bl) = BacklightDev::new(100, 75, BacklightPower::Unblank, BacklightType::Raw) else {
        panic!("expected valid backlight device");
    };
    assert_eq!(bl.effective_brightness(), 75);

    assert_eq!(bl.set_power(BacklightPower::Normal), 75);
    assert_eq!(bl.effective_brightness(), 75);

    assert_eq!(bl.set_power(BacklightPower::VsyncSuspend), 0);
    assert_eq!(bl.effective_brightness(), 0);
    assert_eq!(bl.set_brightness(40), Ok(0));
    assert_eq!(bl.brightness, 40);
    assert_eq!(bl.actual_brightness, 0);

    assert_eq!(bl.set_power(BacklightPower::HsyncSuspend), 0);
    assert_eq!(bl.set_power(BacklightPower::Powerdown), 0);
    assert_eq!(bl.effective_brightness(), 0);

    assert_eq!(bl.set_power(BacklightPower::Unblank), 40);
    assert_eq!(bl.effective_brightness(), 40);
    assert_eq!(bl.actual_brightness, 40);
}

#[test]
fn percent_scaling_across_states() {
    let Ok(mut bl) = BacklightDev::new(200, 0, BacklightPower::Unblank, BacklightType::Platform)
    else {
        panic!("expected valid backlight device");
    };
    assert_eq!(bl.scale_percent(), 0);

    assert_eq!(bl.set_brightness(50), Ok(50));
    assert_eq!(bl.scale_percent(), 25);

    assert_eq!(bl.set_brightness(200), Ok(200));
    assert_eq!(bl.scale_percent(), 100);

    assert_eq!(bl.set_power(BacklightPower::Powerdown), 0);
    assert_eq!(bl.scale_percent(), 0);
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let Ok(mut bl) = BacklightDev::new(255, 100, BacklightPower::Unblank, BacklightType::Raw)
    else {
        panic!("expected valid backlight device");
    };
    let h1 = bl.hash_state();
    assert_eq!(h1, bl.hash_state());

    assert_eq!(bl.set_power(BacklightPower::Powerdown), 0);
    let h_down = bl.hash_state();
    assert_ne!(h1, h_down);

    assert_eq!(bl.set_power(BacklightPower::Unblank), 100);
    assert_eq!(h1, bl.hash_state());

    let Ok(other) = BacklightDev::new(255, 100, BacklightPower::Unblank, BacklightType::Firmware)
    else {
        panic!("expected valid backlight device");
    };
    assert_ne!(h1, other.hash_state());
}
