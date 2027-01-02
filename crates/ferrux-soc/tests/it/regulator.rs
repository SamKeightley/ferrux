use ferrux_soc::regulator::{ConsumerId, RegulatorConfig, RegulatorRegistry};
use ferrux_types::Errno;

#[test]
fn refcounted_enable_disable_and_underflow() {
    let mut reg: RegulatorRegistry<4, 4> = RegulatorRegistry::new();
    let cfg = RegulatorConfig::voltage(800_000, 1_200_000, 1_000_000, false);
    let Ok(vdd) = reg.register("vdd_gpu", cfg) else {
        return;
    };

    assert_eq!(reg.is_enabled(vdd), Ok(false));
    assert_eq!(reg.enable_count(vdd), Ok(0));
    // Underflow rejected with EINVAL.
    assert_eq!(reg.disable(vdd), Err(Errno::Einval));

    // Attach consumers and refcount enable/disable.
    assert_eq!(reg.attach_consumer(vdd, ConsumerId(1)), Ok(()));
    assert_eq!(reg.attach_consumer(vdd, ConsumerId(2)), Ok(()));
    assert_eq!(reg.attach_consumer(vdd, ConsumerId(1)), Ok(())); // idempotent
    assert_eq!(reg.consumer_count(vdd), Ok(2));

    assert_eq!(reg.enable(vdd), Ok(1));
    assert_eq!(reg.is_enabled(vdd), Ok(true));
    assert_eq!(reg.enable(vdd), Ok(2));

    assert_eq!(reg.disable(vdd), Ok(1));
    assert_eq!(reg.is_enabled(vdd), Ok(true));
    assert_eq!(reg.disable(vdd), Ok(0));
    assert_eq!(reg.is_enabled(vdd), Ok(false));
    assert_eq!(reg.disable(vdd), Err(Errno::Einval));

    assert_eq!(reg.detach_consumer(vdd, ConsumerId(1)), Ok(()));
    assert_eq!(reg.detach_consumer(vdd, ConsumerId(1)), Err(Errno::Enoent));
    assert_eq!(reg.consumer_count(vdd), Ok(1));
}

#[test]
fn always_on_protection() {
    let mut reg: RegulatorRegistry<4, 4> = RegulatorRegistry::new();
    let cfg = RegulatorConfig::voltage(1_800_000, 1_800_000, 1_800_000, true);
    let Ok(vcore) = reg.register("vcore_ao", cfg) else {
        return;
    };

    assert_eq!(reg.is_enabled(vcore), Ok(true));
    assert_eq!(reg.enable_count(vcore), Ok(1));
    // Disabling always_on at refcount 1 returns EPERM.
    assert_eq!(reg.disable(vcore), Err(Errno::Eperm));
    assert_eq!(reg.is_enabled(vcore), Ok(true));

    // Additional enable can still be balanced down to 1, but not 0.
    assert_eq!(reg.enable(vcore), Ok(2));
    assert_eq!(reg.disable(vcore), Ok(1));
    assert_eq!(reg.disable(vcore), Err(Errno::Eperm));
}

#[test]
fn voltage_and_current_bounds_validation() {
    let mut reg: RegulatorRegistry<4, 2> = RegulatorRegistry::new();

    // Invalid config rejected.
    assert_eq!(
        reg.register(
            "bad_range",
            RegulatorConfig::voltage(2_000_000, 1_000_000, 1_500_000, false)
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        reg.register(
            "bad_init",
            RegulatorConfig::voltage(1_000_000, 2_000_000, 500_000, false)
        ),
        Err(Errno::Einval)
    );

    let cfg = RegulatorConfig {
        min_uv: 900_000,
        max_uv: 1_500_000,
        initial_uv: 1_200_000,
        always_on: false,
        min_ua: 100_000,
        max_ua: 500_000,
    };
    let Ok(ldo) = reg.register("ldo1", cfg) else {
        return;
    };

    assert_eq!(reg.get_voltage(ldo), Ok(1_200_000));
    assert_eq!(reg.set_voltage(ldo, 900_000), Ok(()));
    assert_eq!(reg.get_voltage(ldo), Ok(900_000));
    assert_eq!(reg.set_voltage(ldo, 1_500_000), Ok(()));
    assert_eq!(reg.set_voltage(ldo, 899_999), Err(Errno::Einval));
    assert_eq!(reg.set_voltage(ldo, 1_500_001), Err(Errno::Einval));
    assert_eq!(reg.get_voltage(ldo), Ok(1_500_000));

    assert_eq!(reg.set_current_limit(ldo, 250_000), Ok(()));
    assert_eq!(reg.get_current_limit(ldo), Ok(250_000));
    assert_eq!(reg.set_current_limit(ldo, 50_000), Err(Errno::Einval));
    assert_eq!(reg.set_current_limit(ldo, 600_000), Err(Errno::Einval));
}

#[test]
fn deterministic_hash_state_matches_identical_runs() {
    fn trace() -> u64 {
        let mut reg: RegulatorRegistry<4, 4> = RegulatorRegistry::new();
        let Ok(r1) = reg.register(
            "vdd_cpu",
            RegulatorConfig::voltage(700_000, 1_300_000, 950_000, false),
        ) else {
            return 0;
        };
        let _ = reg.attach_consumer(r1, ConsumerId(7));
        let _ = reg.enable(r1);
        let _ = reg.set_voltage(r1, 1_100_000);
        reg.hash_state()
    }

    let h1 = trace();
    let h2 = trace();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
}
