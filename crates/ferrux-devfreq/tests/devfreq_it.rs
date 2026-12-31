use ferrux_devfreq::{Devfreq, DevfreqGovernor};
use ferrux_types::Errno;

const OPPS: &[u64] = &[100_000_000, 300_000_000, 600_000_000, 1_000_000_000];

#[test]
fn frequency_table_validation() {
    assert!(Devfreq::<8>::new(&[], DevfreqGovernor::SimpleOndemand).is_err());
    assert!(Devfreq::<2>::new(OPPS, DevfreqGovernor::SimpleOndemand).is_err());
    assert!(Devfreq::<8>::new(&[0, 100], DevfreqGovernor::SimpleOndemand).is_err());
    assert!(Devfreq::<8>::new(&[200, 200], DevfreqGovernor::SimpleOndemand).is_err());
    assert!(Devfreq::<8>::new(&[300, 100], DevfreqGovernor::SimpleOndemand).is_err());
    assert!(Devfreq::<8>::new(OPPS, DevfreqGovernor::SimpleOndemand).is_ok());
}

#[test]
fn governor_load_decisions_and_invalid_ratios() -> Result<(), Errno> {
    let mut df: Devfreq<8> = Devfreq::new(OPPS, DevfreqGovernor::SimpleOndemand)?;
    assert_eq!(df.current_freq_hz(), 100_000_000);
    assert_eq!(df.transition_count(), 0);

    // Invalid load ratios rejected with EINVAL.
    assert_eq!(df.update(10, 0), Err(Errno::Einval));
    assert_eq!(df.update(101, 100), Err(Errno::Einval));
    assert_eq!(df.transition_count(), 0);

    // High load (>= 800 permille) jumps to max OPP.
    let s1 = df.update(900, 1000)?;
    assert_eq!(s1.load_permille, 900);
    assert_eq!(s1.current_freq_hz, 1_000_000_000);
    assert_eq!(df.transition_count(), 1);

    // Mid load (750 permille, within hysteresis 700..800) holds current frequency.
    let s2 = df.update(750, 1000)?;
    assert_eq!(s2.current_freq_hz, 1_000_000_000);
    assert_eq!(df.transition_count(), 1);

    // Low load (200 permille <= 700) scales down proportionally.
    let s3 = df.update(200, 1000)?;
    assert_eq!(s3.current_freq_hz, 300_000_000);
    assert_eq!(df.transition_count(), 2);

    // Performance governor selects max; Powersave selects min.
    df.set_governor(DevfreqGovernor::Performance);
    assert_eq!(df.update(0, 100)?.current_freq_hz, 1_000_000_000);
    df.set_governor(DevfreqGovernor::Powersave);
    assert_eq!(df.update(100, 100)?.current_freq_hz, 100_000_000);

    // Userspace governor follows explicit target snapped to OPP.
    df.set_governor(DevfreqGovernor::Userspace);
    assert_eq!(df.set_userspace_freq(450_000_000)?, 600_000_000);
    assert_eq!(df.update(0, 100)?.current_freq_hz, 600_000_000);
    assert!(df.verify_invariants());
    Ok(())
}

#[test]
fn policy_clamping_and_thresholds() -> Result<(), Errno> {
    let mut df: Devfreq<8> = Devfreq::new(OPPS, DevfreqGovernor::Performance)?;
    assert_eq!(df.update(100, 100)?.current_freq_hz, 1_000_000_000);

    // Clamp policy window to [300M, 600M]: current clamps from 1G to 600M.
    df.set_policy(300_000_000, 600_000_000)?;
    assert_eq!(df.current_freq_hz(), 600_000_000);
    assert_eq!(df.update(100, 100)?.current_freq_hz, 600_000_000);

    df.set_governor(DevfreqGovernor::Powersave);
    assert_eq!(df.update(0, 100)?.current_freq_hz, 300_000_000);

    // Invalid policies rejected.
    assert_eq!(df.set_policy(600_000_000, 300_000_000), Err(Errno::Einval));
    assert_eq!(df.set_policy(50_000_000, 600_000_000), Err(Errno::Einval));
    assert_eq!(df.set_policy(400_000_000, 500_000_000), Err(Errno::Einval));

    // Invalid thresholds rejected.
    assert_eq!(df.set_thresholds(1001, 100), Err(Errno::Einval));
    assert_eq!(df.set_thresholds(500, 600), Err(Errno::Einval));
    assert!(df.verify_invariants());
    Ok(())
}

#[test]
fn hash_state_is_deterministic() -> Result<(), Errno> {
    fn run() -> Result<u64, Errno> {
        let mut df: Devfreq<8> = Devfreq::new(OPPS, DevfreqGovernor::SimpleOndemand)?;
        let _ = df.update(950, 1000)?;
        let _ = df.update(100, 1000)?;
        assert!(df.verify_invariants());
        Ok(df.hash_state())
    }

    let h1 = run()?;
    let h2 = run()?;
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    Ok(())
}
