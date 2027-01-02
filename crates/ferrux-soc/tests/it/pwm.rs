use ferrux_soc::pwm::{PwmChip, PwmPolarity, PwmState};
use ferrux_types::{Errno, Pid};

#[test]
fn invalid_duty_and_period_rejected_atomically() -> Result<(), Errno> {
    let mut chip: PwmChip<4> = PwmChip::new(0);
    let owner = Pid(10);
    chip.request(0, owner)?;

    let valid = PwmState {
        period_ns: 1_000_000,
        duty_cycle_ns: 250_000,
        polarity: PwmPolarity::Normal,
        enabled: true,
    };
    chip.apply_state(0, owner, valid)?;
    assert_eq!(chip.get_state(0)?, valid);
    assert_eq!(chip.duty_percent_permille(0)?, 250);

    // duty_cycle_ns > period_ns -> EINVAL, prior state unchanged.
    let bad_duty = PwmState {
        period_ns: 1_000,
        duty_cycle_ns: 1_001,
        polarity: PwmPolarity::Inversed,
        enabled: true,
    };
    assert_eq!(chip.apply_state(0, owner, bad_duty), Err(Errno::Einval));
    assert_eq!(bad_duty.duty_percent_permille(), Err(Errno::Einval));
    assert_eq!(chip.get_state(0)?, valid);

    // period_ns == 0 with enabled == true -> EINVAL, prior state unchanged.
    let bad_period = PwmState {
        period_ns: 0,
        duty_cycle_ns: 0,
        polarity: PwmPolarity::Normal,
        enabled: true,
    };
    assert_eq!(chip.apply_state(0, owner, bad_period), Err(Errno::Einval));
    assert_eq!(chip.get_state(0)?, valid);

    // Disabled zero-period state is permitted and reports 0 permille.
    chip.apply_state(0, owner, PwmState::disabled())?;
    assert_eq!(chip.duty_percent_permille(0)?, 0);
    assert!(chip.verify_invariants());
    Ok(())
}

#[test]
fn polarity_enable_transitions_and_large_permille() -> Result<(), Errno> {
    let mut chip: PwmChip<4> = PwmChip::new(1);
    let owner = Pid(20);
    chip.request(1, owner)?;

    let s1 = PwmState {
        period_ns: u64::MAX,
        duty_cycle_ns: u64::MAX,
        polarity: PwmPolarity::Inversed,
        enabled: true,
    };
    chip.apply_state(1, owner, s1)?;
    assert_eq!(chip.get_state(1)?.polarity, PwmPolarity::Inversed);
    assert!(chip.get_state(1)?.enabled);
    assert_eq!(chip.duty_percent_permille(1)?, 1000);

    let s2 = PwmState {
        period_ns: 20_000,
        duty_cycle_ns: 15_000,
        polarity: PwmPolarity::Normal,
        enabled: false,
    };
    chip.apply_state(1, owner, s2)?;
    assert_eq!(chip.get_state(1)?.polarity, PwmPolarity::Normal);
    assert!(!chip.get_state(1)?.enabled);
    assert_eq!(chip.duty_percent_permille(1)?, 750);
    assert!(chip.verify_invariants());
    Ok(())
}

#[test]
fn ownership_protection_and_bounds() -> Result<(), Errno> {
    let mut chip: PwmChip<2> = PwmChip::new(2);
    let p1 = Pid(1);
    let p2 = Pid(2);

    // Out-of-range channel -> EINVAL.
    assert_eq!(chip.request(2, p1), Err(Errno::Einval));
    assert_eq!(chip.get_state(2), Err(Errno::Einval));
    assert_eq!(chip.get_owner(2), Err(Errno::Einval));

    // Applying without ownership -> EPERM.
    assert_eq!(
        chip.apply_state(0, p1, PwmState::disabled()),
        Err(Errno::Eperm)
    );

    // Claim and reject double-request with EBUSY.
    chip.request(0, p1)?;
    assert_eq!(chip.get_owner(0)?, Some(p1));
    assert_eq!(chip.request(0, p1), Err(Errno::Ebusy));
    assert_eq!(chip.request(0, p2), Err(Errno::Ebusy));
    assert_eq!(
        chip.apply_state(0, p2, PwmState::disabled()),
        Err(Errno::Eperm)
    );
    assert_eq!(chip.release(0, p2), Err(Errno::Eperm));

    // Enable, then release -> disables output and allows re-request.
    let active = PwmState {
        period_ns: 500,
        duty_cycle_ns: 250,
        polarity: PwmPolarity::Normal,
        enabled: true,
    };
    chip.apply_state(0, p1, active)?;
    chip.release(0, p1)?;
    assert_eq!(chip.get_owner(0)?, None);
    assert!(!chip.get_state(0)?.enabled);

    chip.request(0, p2)?;
    assert_eq!(chip.get_owner(0)?, Some(p2));
    assert!(chip.verify_invariants());
    Ok(())
}

#[test]
fn hash_state_is_deterministic_and_sensitive() -> Result<(), Errno> {
    fn run(duty: u64) -> Result<u64, Errno> {
        let mut chip: PwmChip<4> = PwmChip::new(3);
        chip.request(0, Pid(7))?;
        chip.apply_state(
            0,
            Pid(7),
            PwmState {
                period_ns: 1000,
                duty_cycle_ns: duty,
                polarity: PwmPolarity::Inversed,
                enabled: true,
            },
        )?;
        assert!(chip.verify_invariants());
        Ok(chip.hash_state())
    }

    let h1 = run(300)?;
    let h2 = run(300)?;
    let h3 = run(600)?;
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
    assert_ne!(h1, 0);
    Ok(())
}
