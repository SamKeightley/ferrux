#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic system power, suspend, and `reboot(2)` state machine.
//!
//! Validates Linux `reboot(2)` magic constants and privilege checks, tracks
//! `Freeze`/`Standby`/`Mem` suspend-resume cycles with wake sources, maintains
//! an ordered bounded shutdown/sync hook log, and provides a deterministic
//! FNV-1a `hash_state()` helper.

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

// Linux UAPI `reboot(2)` magic numbers (`include/uapi/linux/reboot.h`).
pub const LINUX_REBOOT_MAGIC1: u32 = 0xfee1_dead;
pub const LINUX_REBOOT_MAGIC2: u32 = 0x2812_1969;
pub const LINUX_REBOOT_MAGIC2A: u32 = 0x0512_1996;
pub const LINUX_REBOOT_MAGIC2B: u32 = 0x1604_1998;
pub const LINUX_REBOOT_MAGIC2C: u32 = 0x2011_2000;

// Linux UAPI `reboot(2)` command constants.
pub const LINUX_REBOOT_CMD_CAD_OFF: u32 = 0x0000_0000;
pub const LINUX_REBOOT_CMD_RESTART: u32 = 0x0123_4567;
pub const LINUX_REBOOT_CMD_HALT: u32 = 0xcdef_0123;
pub const LINUX_REBOOT_CMD_POWER_OFF: u32 = 0x4321_fedc;
pub const LINUX_REBOOT_CMD_KEXEC: u32 = 0x4558_4543;
pub const LINUX_REBOOT_CMD_CAD_ON: u32 = 0x89ab_cdef;
pub const LINUX_REBOOT_CMD_SW_SUSPEND: u32 = 0xd000_fce2;

/// Validated `reboot(2)` command.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum RebootCmd {
    Restart,
    Halt,
    PowerOff,
    Kexec,
    Suspend,
    CadOn,
    CadOff,
}

impl RebootCmd {
    /// Decodes a raw Linux `LINUX_REBOOT_CMD_*` value, returning `Errno::Einval`
    /// for unrecognized commands.
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        match raw {
            LINUX_REBOOT_CMD_RESTART => Ok(Self::Restart),
            LINUX_REBOOT_CMD_HALT => Ok(Self::Halt),
            LINUX_REBOOT_CMD_POWER_OFF => Ok(Self::PowerOff),
            LINUX_REBOOT_CMD_KEXEC => Ok(Self::Kexec),
            LINUX_REBOOT_CMD_SW_SUSPEND => Ok(Self::Suspend),
            LINUX_REBOOT_CMD_CAD_ON => Ok(Self::CadOn),
            LINUX_REBOOT_CMD_CAD_OFF => Ok(Self::CadOff),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw Linux `LINUX_REBOOT_CMD_*` constant.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Restart => LINUX_REBOOT_CMD_RESTART,
            Self::Halt => LINUX_REBOOT_CMD_HALT,
            Self::PowerOff => LINUX_REBOOT_CMD_POWER_OFF,
            Self::Kexec => LINUX_REBOOT_CMD_KEXEC,
            Self::Suspend => LINUX_REBOOT_CMD_SW_SUSPEND,
            Self::CadOn => LINUX_REBOOT_CMD_CAD_ON,
            Self::CadOff => LINUX_REBOOT_CMD_CAD_OFF,
        }
    }
}

/// Supported system suspend sleep states (`/sys/power/state`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum SuspendState {
    Freeze,
    Standby,
    Mem,
}

impl SuspendState {
    const fn tag(self) -> u32 {
        match self {
            Self::Freeze => 1,
            Self::Standby => 2,
            Self::Mem => 3,
        }
    }
}

/// Overall system power lifecycle state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum SystemPowerState {
    Running,
    Suspended(SuspendState),
    Restarting,
    Halted,
    PoweredOff,
    KexecPending,
}

impl SystemPowerState {
    fn write_hash(self, h: &mut DeterministicHasher) {
        match self {
            Self::Running => h.write_u32(0),
            Self::Suspended(s) => {
                h.write_u32(1);
                h.write_u32(s.tag());
            }
            Self::Restarting => h.write_u32(2),
            Self::Halted => h.write_u32(3),
            Self::PoweredOff => h.write_u32(4),
            Self::KexecPending => h.write_u32(5),
        }
    }
}

/// Event source that woke the system from a suspended state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum WakeSource {
    PowerButton,
    RtcAlarm,
    Keyboard,
    Network,
    Timer,
    Other(u32),
}

impl WakeSource {
    fn write_hash(self, h: &mut DeterministicHasher) {
        match self {
            Self::PowerButton => h.write_u32(1),
            Self::RtcAlarm => h.write_u32(2),
            Self::Keyboard => h.write_u32(3),
            Self::Network => h.write_u32(4),
            Self::Timer => h.write_u32(5),
            Self::Other(id) => {
                h.write_u32(6);
                h.write_u32(id);
            }
        }
    }
}

/// Ordered power/shutdown hook step recorded in the transition log.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum HookKind {
    SyncFilesystems,
    FreezeUserspace,
    SuspendDevices,
    ResumeDevices,
    ThawUserspace,
    PowerTransition,
    CadToggle,
}

impl HookKind {
    const fn tag(self) -> u32 {
        match self {
            Self::SyncFilesystems => 1,
            Self::FreezeUserspace => 2,
            Self::SuspendDevices => 3,
            Self::ResumeDevices => 4,
            Self::ThawUserspace => 5,
            Self::PowerTransition => 6,
            Self::CadToggle => 7,
        }
    }
}

/// Single entry in the bounded ordered shutdown/suspend hook log.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct HookRecord {
    pub seq: u64,
    pub kind: HookKind,
    pub tick: LogicalTick,
    pub code: u32,
}

impl HookRecord {
    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u64(self.seq);
        h.write_u32(self.kind.tag());
        h.write_u64(self.tick.0);
        h.write_u32(self.code);
    }
}

/// Validates Linux `reboot(2)` magic numbers (`magic1` and any recognized `magic2*`).
#[must_use]
pub const fn is_valid_magic(magic1: u32, magic2: u32) -> bool {
    if magic1 != LINUX_REBOOT_MAGIC1 {
        return false;
    }
    matches!(
        magic2,
        LINUX_REBOOT_MAGIC2 | LINUX_REBOOT_MAGIC2A | LINUX_REBOOT_MAGIC2B | LINUX_REBOOT_MAGIC2C
    )
}

/// Deterministic system power, suspend, and `reboot(2)` state machine.
#[derive(Debug)]
pub struct PowerManager<const MAX_LOG: usize = 64> {
    state: SystemPowerState,
    cad_enabled: bool,
    last_wake: Option<WakeSource>,
    transition_count: u64,
    next_seq: u64,
    log: [Option<HookRecord>; MAX_LOG],
    log_head: usize,
    log_len: usize,
}

impl<const MAX_LOG: usize> Default for PowerManager<MAX_LOG> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_LOG: usize> PowerManager<MAX_LOG> {
    /// Creates a running power manager with Ctrl-Alt-Del enabled by default.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: SystemPowerState::Running,
            cad_enabled: true,
            last_wake: None,
            transition_count: 0,
            next_seq: 1,
            log: [const { None }; MAX_LOG],
            log_head: 0,
            log_len: 0,
        }
    }

    /// Current system power state.
    #[must_use]
    pub const fn state(&self) -> SystemPowerState {
        self.state
    }

    /// Whether Ctrl-Alt-Del reboot handling is currently enabled.
    #[must_use]
    pub const fn cad_enabled(&self) -> bool {
        self.cad_enabled
    }

    /// Most recent wake source that resumed the system from suspend.
    #[must_use]
    pub const fn last_wake(&self) -> Option<WakeSource> {
        self.last_wake
    }

    /// Total number of power state transitions completed.
    #[must_use]
    pub const fn transition_count(&self) -> u64 {
        self.transition_count
    }

    /// Number of hook records stored in the log.
    #[must_use]
    pub const fn log_len(&self) -> usize {
        self.log_len
    }

    /// Fetches the chronological hook record at `index` (`0` = oldest retained), if present.
    #[must_use]
    pub fn log_entry(&self, index: usize) -> Option<HookRecord> {
        if index >= self.log_len || MAX_LOG == 0 {
            return None;
        }
        let slot_idx = self.log_head.checked_add(index)?.checked_rem(MAX_LOG)?;
        self.log.get(slot_idx).and_then(|entry| *entry)
    }

    /// Appends a hook record into the bounded ring buffer, overwriting the oldest entry
    /// when full so power transitions (suspend/resume/reboot) can never be bricked.
    fn record_hook(&mut self, kind: HookKind, tick: LogicalTick, code: u32) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if MAX_LOG == 0 {
            return;
        }
        let record = HookRecord {
            seq,
            kind,
            tick,
            code,
        };
        if self.log_len < MAX_LOG {
            if let Some(write_idx) = self
                .log_head
                .checked_add(self.log_len)
                .and_then(|v| v.checked_rem(MAX_LOG))
                && let Some(slot) = self.log.get_mut(write_idx)
            {
                *slot = Some(record);
                self.log_len = self.log_len.saturating_add(1);
            }
        } else if let Some(slot) = self.log.get_mut(self.log_head) {
            *slot = Some(record);
            self.log_head = self
                .log_head
                .saturating_add(1)
                .checked_rem(MAX_LOG)
                .unwrap_or(0);
        }
    }

    /// Executes a `reboot(2)` syscall transition.
    ///
    /// Checks privilege (`CAP_SYS_BOOT` -> `Errno::Eperm`) and magic constants
    /// (`Errno::Einval`) before updating state or appending ordered hooks.
    pub fn reboot(
        &mut self,
        privileged: bool,
        magic1: u32,
        magic2: u32,
        cmd: RebootCmd,
        tick: LogicalTick,
    ) -> Result<SystemPowerState, Errno> {
        if !privileged {
            return Err(Errno::Eperm);
        }
        if !is_valid_magic(magic1, magic2) {
            return Err(Errno::Einval);
        }

        match cmd {
            RebootCmd::CadOn => {
                self.cad_enabled = true;
                self.record_hook(HookKind::CadToggle, tick, 1);
                Ok(self.state)
            }
            RebootCmd::CadOff => {
                self.cad_enabled = false;
                self.record_hook(HookKind::CadToggle, tick, 0);
                Ok(self.state)
            }
            RebootCmd::Suspend => self.suspend(privileged, SuspendState::Mem, tick),
            RebootCmd::Restart | RebootCmd::Halt | RebootCmd::PowerOff | RebootCmd::Kexec => {
                if !matches!(self.state, SystemPowerState::Running) {
                    return Err(Errno::Ebusy);
                }
                let next = match cmd {
                    RebootCmd::Restart => SystemPowerState::Restarting,
                    RebootCmd::Halt => SystemPowerState::Halted,
                    RebootCmd::PowerOff => SystemPowerState::PoweredOff,
                    RebootCmd::Kexec => SystemPowerState::KexecPending,
                    RebootCmd::Suspend | RebootCmd::CadOn | RebootCmd::CadOff => {
                        return Err(Errno::Einval);
                    }
                };
                self.record_hook(HookKind::SyncFilesystems, tick, cmd.code());
                self.record_hook(HookKind::PowerTransition, tick, cmd.code());
                self.state = next;
                self.transition_count = self.transition_count.saturating_add(1);
                Ok(self.state)
            }
        }
    }

    /// Transitions the system from `Running` into the requested `SuspendState`,
    /// recording ordered sync/freeze/device-suspend hooks.
    pub fn suspend(
        &mut self,
        privileged: bool,
        target: SuspendState,
        tick: LogicalTick,
    ) -> Result<SystemPowerState, Errno> {
        if !privileged {
            return Err(Errno::Eperm);
        }
        if !matches!(self.state, SystemPowerState::Running) {
            return Err(Errno::Ebusy);
        }
        let code = target.tag();
        self.record_hook(HookKind::SyncFilesystems, tick, code);
        self.record_hook(HookKind::FreezeUserspace, tick, code);
        self.record_hook(HookKind::SuspendDevices, tick, code);
        self.record_hook(HookKind::PowerTransition, tick, code);
        self.state = SystemPowerState::Suspended(target);
        self.transition_count = self.transition_count.saturating_add(1);
        Ok(self.state)
    }

    /// Wakes the system from a suspended state back to `Running`.
    pub fn resume(
        &mut self,
        wake: WakeSource,
        tick: LogicalTick,
    ) -> Result<SystemPowerState, Errno> {
        if !matches!(self.state, SystemPowerState::Suspended(_)) {
            return Err(Errno::Einval);
        }
        let wake_code = match wake {
            WakeSource::PowerButton => 1,
            WakeSource::RtcAlarm => 2,
            WakeSource::Keyboard => 3,
            WakeSource::Network => 4,
            WakeSource::Timer => 5,
            WakeSource::Other(id) => id,
        };
        self.record_hook(HookKind::ResumeDevices, tick, wake_code);
        self.record_hook(HookKind::ThawUserspace, tick, wake_code);
        self.record_hook(HookKind::PowerTransition, tick, wake_code);
        self.last_wake = Some(wake);
        self.state = SystemPowerState::Running;
        self.transition_count = self.transition_count.saturating_add(1);
        Ok(self.state)
    }

    /// Computes a deterministic FNV-1a 64-bit hash over the power manager state
    /// and ordered hook log.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        self.state.write_hash(&mut h);
        h.write_u32(u32::from(self.cad_enabled));
        match self.last_wake {
            None => h.write_u32(0),
            Some(w) => {
                h.write_u32(1);
                w.write_hash(&mut h);
            }
        }
        h.write_u64(self.transition_count);
        h.write_u64(self.next_seq);
        h.write_u64(u64::try_from(self.log_len).unwrap_or(u64::MAX));
        for idx in 0..self.log_len {
            if let Some(entry) = self.log_entry(idx) {
                entry.write_hash(&mut h);
            }
        }
        h.finish()
    }
}
