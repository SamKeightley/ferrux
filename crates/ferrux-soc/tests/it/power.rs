use ferrux_soc::power::{
    HookKind, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, LINUX_REBOOT_MAGIC2C, PowerManager,
    RebootCmd, SuspendState, SystemPowerState, WakeSource, is_valid_magic,
};
use ferrux_types::{Errno, LogicalTick};

#[test]
fn magic_validation_and_privilege_enforcement() {
    let mut pm: PowerManager<16> = PowerManager::new();

    assert!(is_valid_magic(LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2));
    assert!(is_valid_magic(LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2C));
    assert!(!is_valid_magic(0xdead_beef, LINUX_REBOOT_MAGIC2));
    assert!(!is_valid_magic(LINUX_REBOOT_MAGIC1, 0x1234_5678));

    // Unprivileged callers rejected with EPERM.
    assert_eq!(
        pm.reboot(
            false,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RebootCmd::PowerOff,
            LogicalTick(10),
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(
        pm.suspend(false, SuspendState::Freeze, LogicalTick(11)),
        Err(Errno::Eperm)
    );

    // Bad magic rejected with EINVAL.
    assert_eq!(
        pm.reboot(
            true,
            0,
            LINUX_REBOOT_MAGIC2,
            RebootCmd::Restart,
            LogicalTick(12),
        ),
        Err(Errno::Einval)
    );
    assert_eq!(
        pm.reboot(
            true,
            LINUX_REBOOT_MAGIC1,
            0,
            RebootCmd::Restart,
            LogicalTick(13),
        ),
        Err(Errno::Einval)
    );
    assert_eq!(pm.state(), SystemPowerState::Running);
    assert_eq!(pm.log_len(), 0);
}

#[test]
fn cad_toggle_does_not_halt_system() {
    let mut pm: PowerManager<16> = PowerManager::new();
    assert!(pm.cad_enabled());

    assert_eq!(
        pm.reboot(
            true,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RebootCmd::CadOff,
            LogicalTick(100),
        ),
        Ok(SystemPowerState::Running)
    );
    assert!(!pm.cad_enabled());

    assert_eq!(
        pm.reboot(
            true,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RebootCmd::CadOn,
            LogicalTick(200),
        ),
        Ok(SystemPowerState::Running)
    );
    assert!(pm.cad_enabled());
    assert_eq!(pm.log_len(), 2);
    assert_eq!(pm.log_entry(0).unwrap().kind, HookKind::CadToggle);
    assert_eq!(pm.log_entry(0).unwrap().code, 0);
    assert_eq!(pm.log_entry(1).unwrap().code, 1);
}

#[test]
fn suspend_and_resume_transitions_record_ordered_hooks() {
    let mut pm: PowerManager<32> = PowerManager::new();

    // Resuming while already running fails with EINVAL.
    assert_eq!(
        pm.resume(WakeSource::PowerButton, LogicalTick(1)),
        Err(Errno::Einval)
    );

    // Suspend to Freeze, Standby, then Mem.
    assert_eq!(
        pm.suspend(true, SuspendState::Freeze, LogicalTick(10)),
        Ok(SystemPowerState::Suspended(SuspendState::Freeze))
    );
    // Double suspend rejected with EBUSY.
    assert_eq!(
        pm.suspend(true, SuspendState::Standby, LogicalTick(11)),
        Err(Errno::Ebusy)
    );
    assert_eq!(
        pm.resume(WakeSource::RtcAlarm, LogicalTick(20)),
        Ok(SystemPowerState::Running)
    );
    assert_eq!(pm.last_wake(), Some(WakeSource::RtcAlarm));

    // Verify hook order for suspend (4) + resume (3) = 7 entries.
    assert_eq!(pm.log_len(), 7);
    assert_eq!(pm.log_entry(0).unwrap().kind, HookKind::SyncFilesystems);
    assert_eq!(pm.log_entry(1).unwrap().kind, HookKind::FreezeUserspace);
    assert_eq!(pm.log_entry(2).unwrap().kind, HookKind::SuspendDevices);
    assert_eq!(pm.log_entry(3).unwrap().kind, HookKind::PowerTransition);
    assert_eq!(pm.log_entry(4).unwrap().kind, HookKind::ResumeDevices);
    assert_eq!(pm.log_entry(5).unwrap().kind, HookKind::ThawUserspace);
    assert_eq!(pm.log_entry(6).unwrap().kind, HookKind::PowerTransition);
    assert_eq!(pm.transition_count(), 2);

    // RebootCmd::Suspend enters SuspendState::Mem.
    assert_eq!(
        pm.reboot(
            true,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RebootCmd::Suspend,
            LogicalTick(30),
        ),
        Ok(SystemPowerState::Suspended(SuspendState::Mem))
    );
}

#[test]
fn poweroff_records_sync_then_transition_and_blocks_reentry() {
    let mut pm: PowerManager<16> = PowerManager::new();
    assert_eq!(
        pm.reboot(
            true,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RebootCmd::PowerOff,
            LogicalTick(50),
        ),
        Ok(SystemPowerState::PoweredOff)
    );
    assert_eq!(pm.log_entry(0).unwrap().kind, HookKind::SyncFilesystems);
    assert_eq!(pm.log_entry(1).unwrap().kind, HookKind::PowerTransition);

    // Subsequent reboot command while powered off returns EBUSY.
    assert_eq!(
        pm.reboot(
            true,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RebootCmd::Restart,
            LogicalTick(60),
        ),
        Err(Errno::Ebusy)
    );
}

#[test]
fn deterministic_hash_state_matches_identical_sequences() {
    let mut a: PowerManager<16> = PowerManager::new();
    let mut b: PowerManager<16> = PowerManager::new();
    assert_eq!(a.hash_state(), b.hash_state());

    a.suspend(true, SuspendState::Standby, LogicalTick(100))
        .unwrap();
    assert_ne!(a.hash_state(), b.hash_state());

    b.suspend(true, SuspendState::Standby, LogicalTick(100))
        .unwrap();
    assert_eq!(a.hash_state(), b.hash_state());
}

#[test]
fn full_hook_log_ring_overwrites_and_never_bricks_suspend_or_reboot() -> Result<(), Errno> {
    // Tiny capacity of 4 hooks: multiple suspend/resume cycles + reboot must all succeed.
    let mut pm: PowerManager<4> = PowerManager::new();
    for cycle in 0u64..5 {
        let base_tick = cycle.saturating_mul(10);
        assert_eq!(
            pm.suspend(true, SuspendState::Mem, LogicalTick(base_tick)),
            Ok(SystemPowerState::Suspended(SuspendState::Mem))
        );
        assert_eq!(
            pm.resume(
                WakeSource::RtcAlarm,
                LogicalTick(base_tick.saturating_add(5))
            ),
            Ok(SystemPowerState::Running)
        );
    }
    assert_eq!(pm.log_len(), 4);
    assert_eq!(
        pm.reboot(
            true,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RebootCmd::PowerOff,
            LogicalTick(100),
        ),
        Ok(SystemPowerState::PoweredOff)
    );
    assert_eq!(pm.log_len(), 4);
    // Most recent two entries in the ring are SyncFilesystems and PowerTransition from PowerOff.
    assert_eq!(
        pm.log_entry(2).map(|r| r.kind),
        Some(HookKind::SyncFilesystems)
    );
    assert_eq!(
        pm.log_entry(3).map(|r| r.kind),
        Some(HookKind::PowerTransition)
    );
    // Sequences remain strictly increasing in chronological order.
    let s0 = pm.log_entry(0).map(|r| r.seq).unwrap_or(0);
    let s3 = pm.log_entry(3).map(|r| r.seq).unwrap_or(0);
    assert!(s3 > s0);

    // Zero-capacity log also never bricks reboot.
    let mut pm_zero: PowerManager<0> = PowerManager::new();
    assert_eq!(
        pm_zero.reboot(
            true,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RebootCmd::Restart,
            LogicalTick(1),
        ),
        Ok(SystemPowerState::Restarting)
    );
    assert_eq!(pm_zero.log_len(), 0);
    assert_eq!(pm_zero.log_entry(0), None);
    Ok(())
}
