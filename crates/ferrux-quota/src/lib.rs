//! Deterministic, fixed-capacity disk quota (`quotactl`) subsystem for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap model of:
//! - Quota kinds: [`QuotaType::Usr`] (`USRQUOTA`), [`QuotaType::Grp`] (`GRPQUOTA`),
//!   [`QuotaType::Prj`] (`PRJQUOTA`)
//! - Soft and hard limits for both blocks and inodes with current usage tracking
//!   and grace-period expiration timestamps ([`LogicalTick`])
//! - Operations: [`QuotaTable::set_limits`], [`QuotaTable::get_quota`],
//!   [`QuotaTable::charge_blocks`], [`QuotaTable::release_blocks`],
//!   [`QuotaTable::charge_inode`], and [`QuotaTable::release_inode`]
//! - Deterministic [`QuotaTable::hash_state`] helper for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, LogicalTick};

/// Linux `USRQUOTA` identifier (`include/uapi/linux/quota.h`).
pub const USRQUOTA: u32 = 0;
/// Linux `GRPQUOTA` identifier (`include/uapi/linux/quota.h`).
pub const GRPQUOTA: u32 = 1;
/// Linux `PRJQUOTA` identifier (`include/uapi/linux/quota.h`).
pub const PRJQUOTA: u32 = 2;

/// Default fixed capacity for [`QuotaTable`].
pub const DEFAULT_QUOTA_CAPACITY: usize = 64;

/// Default grace period (7 days in nanoseconds, matching standard Linux quota defaults).
pub const DEFAULT_GRACE_PERIOD_NS: u64 = 7 * 24 * 60 * 60 * 1_000_000_000;

/// Explicit Linux quota error codes.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum QuotaError {
    /// Quota record not found (`ESRCH`).
    Esrch = 3,
    /// Invalid argument (`EINVAL`).
    Einval = 22,
    /// Quota table capacity exhausted (`ENOSPC`).
    Enospc = 28,
    /// Disk quota exceeded (`EDQUOT`).
    Edquot = 122,
}

impl QuotaError {
    /// Returns the negative Linux ABI syscall return value (`-errno`).
    #[must_use]
    pub const fn to_kernel_ret(self) -> isize {
        match self {
            Self::Esrch => -3,
            Self::Einval => -22,
            Self::Enospc => -28,
            Self::Edquot => -122,
        }
    }
}

/// Quota accounting domain (`quotactl(2)`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum QuotaType {
    /// Per-user quota (`USRQUOTA`).
    Usr = USRQUOTA,
    /// Per-group quota (`GRPQUOTA`).
    Grp = GRPQUOTA,
    /// Per-project quota (`PRJQUOTA`).
    Prj = PRJQUOTA,
}

impl QuotaType {
    /// Decodes a raw Linux quota kind identifier.
    pub const fn from_raw(raw: u32) -> Result<Self, QuotaError> {
        match raw {
            USRQUOTA => Ok(Self::Usr),
            GRPQUOTA => Ok(Self::Grp),
            PRJQUOTA => Ok(Self::Prj),
            _ => Err(QuotaError::Einval),
        }
    }

    /// Returns the raw Linux quota kind identifier.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::Usr => USRQUOTA,
            Self::Grp => GRPQUOTA,
            Self::Prj => PRJQUOTA,
        }
    }
}

/// Composite lookup key identifying a quota record.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct QuotaKey {
    pub quota_type: QuotaType,
    pub id: u32,
}

impl QuotaKey {
    #[must_use]
    pub const fn user(uid: u32) -> Self {
        Self {
            quota_type: QuotaType::Usr,
            id: uid,
        }
    }

    #[must_use]
    pub const fn group(gid: u32) -> Self {
        Self {
            quota_type: QuotaType::Grp,
            id: gid,
        }
    }

    #[must_use]
    pub const fn project(prjid: u32) -> Self {
        Self {
            quota_type: QuotaType::Prj,
            id: prjid,
        }
    }
}

/// Soft and hard limits for blocks and inodes (`0` means unlimited).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct QuotaLimits {
    pub bsoftlimit: u64,
    pub bhardlimit: u64,
    pub isoftlimit: u64,
    pub ihardlimit: u64,
}

impl QuotaLimits {
    /// Validates that any non-zero soft limit does not exceed a non-zero hard limit.
    pub const fn validate(&self) -> Result<(), QuotaError> {
        if self.bhardlimit > 0 && self.bsoftlimit > self.bhardlimit {
            return Err(QuotaError::Einval);
        }
        if self.ihardlimit > 0 && self.isoftlimit > self.ihardlimit {
            return Err(QuotaError::Einval);
        }
        Ok(())
    }
}

/// Current quota accounting snapshot for a single `(QuotaType, id)` record.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct DiskQuota {
    pub limits: QuotaLimits,
    pub cur_blocks: u64,
    pub cur_inodes: u64,
    /// Block soft-limit grace expiration timestamp, if currently in grace.
    pub btime: Option<LogicalTick>,
    /// Inode soft-limit grace expiration timestamp, if currently in grace.
    pub itime: Option<LogicalTick>,
}

#[derive(Debug, Copy, Clone)]
struct QuotaEntry {
    key: QuotaKey,
    quota: DiskQuota,
}

fn check_and_update_usage(
    current: u64,
    delta: u64,
    softlimit: u64,
    hardlimit: u64,
    grace_expiry: &mut Option<LogicalTick>,
    now: LogicalTick,
    grace_period_ns: u64,
) -> Result<u64, QuotaError> {
    let next = current.checked_add(delta).ok_or(QuotaError::Edquot)?;
    if hardlimit > 0 && next > hardlimit {
        return Err(QuotaError::Edquot);
    }
    if softlimit > 0 && next > softlimit {
        if let Some(exp) = *grace_expiry
            && now.0 >= exp.0
        {
            return Err(QuotaError::Edquot);
        }
        if grace_expiry.is_none() {
            *grace_expiry = Some(LogicalTick(now.0.saturating_add(grace_period_ns)));
        }
    }
    Ok(next)
}

fn reconcile_grace(current: u64, softlimit: u64, grace_expiry: &mut Option<LogicalTick>) {
    if softlimit == 0 || current <= softlimit {
        *grace_expiry = None;
    }
}

/// Deterministic, fixed-capacity disk quota table.
#[derive(Debug)]
pub struct QuotaTable<const N: usize = DEFAULT_QUOTA_CAPACITY> {
    slots: [Option<QuotaEntry>; N],
    len: usize,
    now_tick: LogicalTick,
    grace_period_ns: u64,
}

impl<const N: usize> Default for QuotaTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> QuotaTable<N> {
    /// Creates an empty quota table starting at logical tick `0` with [`DEFAULT_GRACE_PERIOD_NS`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            len: 0,
            now_tick: LogicalTick(0),
            grace_period_ns: DEFAULT_GRACE_PERIOD_NS,
        }
    }

    /// Creates an empty quota table with a custom grace period in nanoseconds.
    #[must_use]
    pub const fn with_grace_period(grace_period_ns: u64) -> Self {
        Self {
            slots: [const { None }; N],
            len: 0,
            now_tick: LogicalTick(0),
            grace_period_ns,
        }
    }

    /// Returns the number of configured quota records.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no quota records are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed maximum capacity of this table.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns the current logical tick used for grace timer evaluation.
    #[must_use]
    pub const fn now(&self) -> LogicalTick {
        self.now_tick
    }

    /// Returns the configured grace period in nanoseconds.
    #[must_use]
    pub const fn grace_period_ns(&self) -> u64 {
        self.grace_period_ns
    }

    /// Updates the grace period applied when new soft-limit overages begin.
    pub fn set_grace_period(&mut self, grace_period_ns: u64) {
        self.grace_period_ns = grace_period_ns;
    }

    /// Sets the current logical tick explicitly.
    pub fn set_tick(&mut self, tick: LogicalTick) {
        self.now_tick = tick;
    }

    /// Advances the current logical tick by `delta_ns` (saturating at `u64::MAX`).
    pub fn advance_tick(&mut self, delta_ns: u64) {
        self.now_tick = LogicalTick(self.now_tick.0.saturating_add(delta_ns));
    }

    fn find_slot_index(&self, key: QuotaKey) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some(entry) if entry.key == key))
    }

    fn get_entry_mut(&mut self, key: QuotaKey) -> Result<&mut QuotaEntry, QuotaError> {
        let idx = self.find_slot_index(key).ok_or(QuotaError::Esrch)?;
        self.slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(QuotaError::Esrch)
    }

    /// Sets or updates soft/hard limits for `key`.
    ///
    /// Allocates a new slot if `key` does not exist yet, returning [`QuotaError::Enospc`] when
    /// the fixed-capacity table is full. Reconciles grace timers if existing usage is now at or
    /// below the new soft limits.
    pub fn set_limits(&mut self, key: QuotaKey, limits: QuotaLimits) -> Result<(), QuotaError> {
        limits.validate()?;
        if let Some(idx) = self.find_slot_index(key) {
            if let Some(Some(entry)) = self.slots.get_mut(idx) {
                entry.quota.limits = limits;
                reconcile_grace(
                    entry.quota.cur_blocks,
                    limits.bsoftlimit,
                    &mut entry.quota.btime,
                );
                reconcile_grace(
                    entry.quota.cur_inodes,
                    limits.isoftlimit,
                    &mut entry.quota.itime,
                );
                return Ok(());
            }
            return Err(QuotaError::Esrch);
        }

        let free_idx = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(QuotaError::Enospc)?;
        let entry = QuotaEntry {
            key,
            quota: DiskQuota {
                limits,
                cur_blocks: 0,
                cur_inodes: 0,
                btime: None,
                itime: None,
            },
        };
        if let Some(slot) = self.slots.get_mut(free_idx) {
            *slot = Some(entry);
            self.len = self.len.saturating_add(1);
            Ok(())
        } else {
            Err(QuotaError::Enospc)
        }
    }

    /// Returns the current [`DiskQuota`] snapshot for `key`.
    pub fn get_quota(&self, key: QuotaKey) -> Result<DiskQuota, QuotaError> {
        let idx = self.find_slot_index(key).ok_or(QuotaError::Esrch)?;
        self.slots
            .get(idx)
            .and_then(Option::as_ref)
            .map(|entry| entry.quota)
            .ok_or(QuotaError::Esrch)
    }

    /// Charges `blocks` against `key`, enforcing hard limits immediately and soft limits after
    /// grace expiration with [`QuotaError::Edquot`].
    pub fn charge_blocks(&mut self, key: QuotaKey, blocks: u64) -> Result<(), QuotaError> {
        let now = self.now_tick;
        let grace = self.grace_period_ns;
        let entry = self.get_entry_mut(key)?;
        let next = check_and_update_usage(
            entry.quota.cur_blocks,
            blocks,
            entry.quota.limits.bsoftlimit,
            entry.quota.limits.bhardlimit,
            &mut entry.quota.btime,
            now,
            grace,
        )?;
        entry.quota.cur_blocks = next;
        Ok(())
    }

    /// Releases `blocks` from `key`, clearing the block grace timer when usage returns at or
    /// below `bsoftlimit`.
    pub fn release_blocks(&mut self, key: QuotaKey, blocks: u64) -> Result<(), QuotaError> {
        let entry = self.get_entry_mut(key)?;
        entry.quota.cur_blocks = entry.quota.cur_blocks.saturating_sub(blocks);
        reconcile_grace(
            entry.quota.cur_blocks,
            entry.quota.limits.bsoftlimit,
            &mut entry.quota.btime,
        );
        Ok(())
    }

    /// Charges `1` inode against `key`, enforcing hard limits immediately and soft limits after
    /// grace expiration with [`QuotaError::Edquot`].
    pub fn charge_inode(&mut self, key: QuotaKey) -> Result<(), QuotaError> {
        let now = self.now_tick;
        let grace = self.grace_period_ns;
        let entry = self.get_entry_mut(key)?;
        let next = check_and_update_usage(
            entry.quota.cur_inodes,
            1,
            entry.quota.limits.isoftlimit,
            entry.quota.limits.ihardlimit,
            &mut entry.quota.itime,
            now,
            grace,
        )?;
        entry.quota.cur_inodes = next;
        Ok(())
    }

    /// Releases `1` inode from `key`, clearing the inode grace timer when usage returns at or
    /// below `isoftlimit`.
    pub fn release_inode(&mut self, key: QuotaKey) -> Result<(), QuotaError> {
        let entry = self.get_entry_mut(key)?;
        entry.quota.cur_inodes = entry.quota.cur_inodes.saturating_sub(1);
        reconcile_grace(
            entry.quota.cur_inodes,
            entry.quota.limits.isoftlimit,
            &mut entry.quota.itime,
        );
        Ok(())
    }

    /// Computes a deterministic FNV-1a 64-bit hash of the entire quota table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(self.now_tick.0);
        h.write_u64(self.grace_period_ns);
        h.write_u64(self.len as u64);
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot {
                h.write_u64(idx as u64);
                h.write_u32(entry.key.quota_type.as_raw());
                h.write_u32(entry.key.id);
                h.write_u64(entry.quota.limits.bsoftlimit);
                h.write_u64(entry.quota.limits.bhardlimit);
                h.write_u64(entry.quota.limits.isoftlimit);
                h.write_u64(entry.quota.limits.ihardlimit);
                h.write_u64(entry.quota.cur_blocks);
                h.write_u64(entry.quota.cur_inodes);
                match entry.quota.btime {
                    Some(t) => {
                        h.write_bytes(&[1]);
                        h.write_u64(t.0);
                    }
                    None => h.write_bytes(&[0]),
                }
                match entry.quota.itime {
                    Some(t) => {
                        h.write_bytes(&[1]);
                        h.write_u64(t.0);
                    }
                    None => h.write_bytes(&[0]),
                }
            }
        }
        h.finish()
    }
}
