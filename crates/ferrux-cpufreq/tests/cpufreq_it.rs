// SPDX-License-Identifier: GPL-2.0-only

use ferrux_cpufreq::{CPUFREQ_DEFAULT_UP_THRESHOLD, CpufreqPolicy, Governor, Opp};
use ferrux_types::Errno;

const SAMPLE_OPPS: [Opp; 4] = [
    Opp::new(800_000, 750_000),
    Opp::new(1_200_000, 850_000),
    Opp::new(1_800_000, 950_000),
    Opp::new(2_400_000, 1_100_000),
];

#[test]
fn opp_validation_and_policy_clamping() {
    // Empty, zero freq/voltage, non-ascending freq, bad threshold rejected
    assert_eq!(CpufreqPolicy::new(&[], Governor::Performance), Err(Errno::Einval));
    assert_eq!(
        CpufreqPolicy::new(&[Opp::new(0, 700_000)], Governor::Powersave),
        Err(Errno::Einval)
    );
    assert_eq!(
        CpufreqPolicy::new(
            &[Opp::new(1_200_000, 800_000), Opp::new(1_200_000, 850_000)],
            Governor::Powersave
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        CpufreqPolicy::new(
            &[Opp::new(1_800_000, 950_000), Opp::new(1_200_000, 850_000)],
            Governor::Powersave
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        CpufreqPolicy::new(&SAMPLE_OPPS, Governor::Ondemand { up_threshold: 0 }),
        Err(Errno::Einval)
    );
    assert_eq!(
        CpufreqPolicy::new(&SAMPLE_OPPS, Governor::Ondemand { up_threshold: 101 }),
        Err(Errno::Einval)
    );

    let mut policy = CpufreqPolicy::new(&SAMPLE_OPPS, Governor::Performance)
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(policy.limits(), (800_000, 2_400_000));

    // Invalid limits rejected without corrupting state
    assert_eq!(policy.set_limits(2_000_000, 1_000_000), Err(Errno::Einval));
    assert_eq!(policy.set_limits(1_300_000, 1_700_000), Err(Errno::Einval));
    assert_eq!(policy.limits(), (800_000, 2_400_000));

    // Narrow limits clamp current OPP
    assert_eq!(policy.set_limits(1_200_000, 1_800_000), Ok(()));
    assert_eq!(policy.current_opp().map(|o| o.freq_khz), Ok(1_200_000));
    assert_eq!(policy.update(100, 10).map(|o| o.freq_khz), Ok(1_800_000));
    assert!(policy.verify_invariants());
}

#[test]
fn governors_across_utilization_levels_and_accounting() {
    let mut policy = CpufreqPolicy::new(
        &SAMPLE_OPPS,
        Governor::Ondemand {
            up_threshold: CPUFREQ_DEFAULT_UP_THRESHOLD,
        },
    )
    .unwrap_or_else(|_| unreachable!());

    // Invalid utilization rejected
    assert_eq!(policy.update(101, 1), Err(Errno::Einval));

    // Low utilization -> lowest OPP (800 MHz)
    assert_eq!(policy.update(0, 10).map(|o| o.freq_khz), Ok(800_000));
    // Mid utilization (50%) -> ~1.6 GHz -> closest is 1.8 GHz
    assert_eq!(policy.update(50, 20).map(|o| o.freq_khz), Ok(1_800_000));
    // At threshold (80%) -> max OPP (2.4 GHz)
    assert_eq!(policy.update(80, 30).map(|o| o.freq_khz), Ok(2_400_000));

    // Powersave forces min OPP
    assert_eq!(policy.set_governor(Governor::Powersave), Ok(()));
    assert_eq!(policy.update(100, 40).map(|o| o.freq_khz), Ok(800_000));

    // Performance forces max OPP
    assert_eq!(policy.set_governor(Governor::Performance), Ok(()));
    assert_eq!(policy.update(0, 50).map(|o| o.freq_khz), Ok(2_400_000));

    // Userspace clamps target to closest allowed OPP
    assert_eq!(policy.set_governor(Governor::Userspace), Ok(()));
    assert_eq!(
        policy.set_userspace_freq(1_150_000).map(|o| o.freq_khz),
        Ok(1_200_000)
    );
    assert_eq!(policy.transitions(), 5);
    assert_eq!(policy.time_in_state().iter().sum::<u64>(), 50);
    assert!(policy.verify_invariants());
}

#[test]
fn hash_state_is_deterministic() {
    let run = || {
        let mut p = CpufreqPolicy::new(
            &SAMPLE_OPPS,
            Governor::Ondemand { up_threshold: 75 },
        )
        .unwrap_or_else(|_| unreachable!());
        let h0 = p.hash_state();
        let _ = p.update(90, 25);
        let h1 = p.hash_state();
        (h0, h1, p.current_opp())
    };

    let (a0, a1, ao) = run();
    let (b0, b1, bo) = run();
    assert_eq!((a0, a1, ao), (b0, b1, bo));
    assert_ne!(a0, a1);
}
