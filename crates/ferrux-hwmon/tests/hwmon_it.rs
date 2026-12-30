#![forbid(unsafe_code)]

use ferrux_hwmon::{HwmonRegistry, SensorEntry, SensorId, SensorKind, Thresholds};
use ferrux_types::Errno;

#[test]
fn threshold_alarm_latching_and_clearing() -> Result<(), Errno> {
    let mut reg = HwmonRegistry::<8>::new();
    let cpu = SensorId(1);
    reg.register_sensor(
        cpu,
        SensorKind::Temp,
        Thresholds {
            min: Some(10_000),
            max: Some(80_000),
            crit: Some(95_000),
        },
    )?;

    // In-range reading leaves alarms clear.
    let a1 = reg.update_reading(cpu, 45_000)?;
    assert!(!a1.any());

    // Below min latches min_alarm.
    let a2 = reg.update_reading(cpu, 5_000)?;
    assert!(a2.min_alarm);
    assert!(!a2.max_alarm);
    assert!(!a2.crit_alarm);

    // Normal reading keeps min_alarm latched.
    let a3 = reg.update_reading(cpu, 50_000)?;
    assert!(a3.min_alarm);

    // Critical reading latches both max_alarm and crit_alarm alongside min_alarm.
    let a4 = reg.update_reading(cpu, 95_000)?;
    assert!(a4.min_alarm);
    assert!(a4.max_alarm);
    assert!(a4.crit_alarm);

    // Clearing resets all latched flags.
    reg.clear_alarm(cpu)?;
    let entry = reg.sensor(cpu).ok_or(Errno::Enoent)?;
    assert!(!entry.alarms.any());
    assert!(entry.has_reading);
    assert_eq!(entry.reading, 95_000);

    Ok(())
}

#[test]
fn registration_limits_lookup_and_validation() -> Result<(), Errno> {
    let mut reg = HwmonRegistry::<2>::new();
    assert_eq!(reg.capacity(), 2);
    assert!(reg.is_empty());

    // Invalid threshold ordering rejected.
    assert_eq!(
        reg.register_sensor(
            SensorId(10),
            SensorKind::Voltage,
            Thresholds {
                min: Some(500),
                max: Some(400),
                crit: None,
            },
        ),
        Err(Errno::Einval)
    );

    reg.register_sensor(SensorId(1), SensorKind::Fan, Thresholds::default())?;
    assert_eq!(
        reg.register_sensor(SensorId(1), SensorKind::Power, Thresholds::default()),
        Err(Errno::Eexist)
    );
    reg.register_sensor(SensorId(2), SensorKind::Current, Thresholds::default())?;
    assert_eq!(
        reg.register_sensor(SensorId(3), SensorKind::Power, Thresholds::default()),
        Err(Errno::Enospc)
    );

    assert_eq!(reg.update_reading(SensorId(99), 1), Err(Errno::Enoent));
    assert_eq!(reg.clear_alarm(SensorId(99)), Err(Errno::Enoent));
    assert!(reg.sensor(SensorId(99)).is_none());
    assert_eq!(reg.len(), 2);
    Ok(())
}

#[test]
fn snapshot_export_and_deterministic_hash_state() -> Result<(), Errno> {
    let build = |power_uw: i64| -> Result<(HwmonRegistry<4>, u64), Errno> {
        let mut reg = HwmonRegistry::<4>::new();
        reg.register_sensor(SensorId(1), SensorKind::Temp, Thresholds::default())?;
        reg.register_sensor(SensorId(2), SensorKind::Power, Thresholds::default())?;
        let _ = reg.update_reading(SensorId(1), 40_000)?;
        let _ = reg.update_reading(SensorId(2), power_uw)?;
        let h = reg.hash_state();
        Ok((reg, h))
    };

    let (reg1, h1) = build(12_000_000)?;
    let (_, h2) = build(12_000_000)?;
    let (_, h3) = build(12_000_001)?;
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);

    let dummy = SensorEntry {
        id: SensorId(0),
        kind: SensorKind::Temp,
        reading: 0,
        has_reading: false,
        thresholds: Thresholds::default(),
        alarms: ferrux_hwmon::AlarmFlags::default(),
    };
    let mut too_small = [dummy; 1];
    assert_eq!(reg1.snapshot(&mut too_small), Err(Errno::Enospc));

    let mut out = [dummy; 4];
    let n = reg1.snapshot(&mut out)?;
    assert_eq!(n, 2);
    assert_eq!(out.first().map(|e| e.id), Some(SensorId(1)));
    assert_eq!(out.get(1).map(|e| e.reading), Some(12_000_000));
    Ok(())
}
