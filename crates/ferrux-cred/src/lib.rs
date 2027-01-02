#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic Linux process credentials and 64-bit capability sets.
//!
//! Models `credentials(7)` and `capabilities(7)` including real/effective/saved/
//! filesystem UIDs & GIDs, bounded supplementary groups, the five capability
//! sets (`effective`, `permitted`, `inheritable`, `bounding`, `ambient`),
//! `setresuid`/`setresgid`, `setgroups`, `capset`, bounding drops, ambient
//! raises, `execve` capability transitions, and FNV-1a state hashing.

use ferrux_types::{DeterministicHasher, Errno, Gid, Uid};

// Standard Linux capability bit indices (`include/uapi/linux/capability.h`).
pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_NET_BIND_SERVICE: u32 = 10;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
pub const CAP_SYS_MODULE: u32 = 16;
pub const CAP_SYS_RAWIO: u32 = 17;
pub const CAP_SYS_CHROOT: u32 = 18;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_SYS_ADMIN: u32 = 21;
/// Highest supported Linux capability bit index (`CAP_LAST_CAP`, Linux 7.4).
pub const CAP_LAST_CAP: u32 = 40;
/// Bitmask of all valid Linux capability bits (`0..=CAP_LAST_CAP`).
pub const CAP_VALID_MASK: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;

/// 64-bit Linux capability bitset constrained to `0..=CAP_LAST_CAP`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct CapSet(pub u64);

impl CapSet {
    pub const EMPTY: Self = Self(0);
    pub const FULL: Self = Self(CAP_VALID_MASK);

    /// Returns `true` if no capability bits above [`CAP_LAST_CAP`] are set.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        (self.0 & !CAP_VALID_MASK) == 0
    }

    /// Constructs a single-bit capability set, returning `Errno::Einval` if `cap > CAP_LAST_CAP`.
    pub const fn from_bit(cap: u32) -> Result<Self, Errno> {
        if cap > CAP_LAST_CAP {
            return Err(Errno::Einval);
        }
        Ok(Self(1u64 << cap))
    }

    /// Returns `true` if capability bit `cap` is set (`false` for `cap > CAP_LAST_CAP`).
    #[must_use]
    pub const fn has_bit(self, cap: u32) -> bool {
        if cap > CAP_LAST_CAP {
            return false;
        }
        (self.0 & (1u64 << cap)) != 0
    }

    /// Returns `true` if every bit set in `self` is also set in `superset`.
    #[must_use]
    pub const fn is_subset_of(self, superset: Self) -> bool {
        (self.0 & !superset.0) == 0
    }

    /// Bitwise union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns a copy with bit `cap` cleared (no-op if `cap > CAP_LAST_CAP`).
    #[must_use]
    pub const fn without_bit(self, cap: u32) -> Self {
        if cap > CAP_LAST_CAP {
            return self;
        }
        Self(self.0 & !(1u64 << cap))
    }

    /// Returns a copy with bit `cap` set (returns `Errno::Einval` if `cap > CAP_LAST_CAP`).
    pub const fn with_bit(self, cap: u32) -> Result<Self, Errno> {
        if cap > CAP_LAST_CAP {
            return Err(Errno::Einval);
        }
        Ok(Self(self.0 | (1u64 << cap)))
    }
}

/// The five Linux capability sets associated with a process credential.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct Caps {
    pub effective: CapSet,
    pub permitted: CapSet,
    pub inheritable: CapSet,
    pub bounding: CapSet,
    pub ambient: CapSet,
}

impl Caps {
    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u64(self.effective.0);
        h.write_u64(self.permitted.0);
        h.write_u64(self.inheritable.0);
        h.write_u64(self.bounding.0);
        h.write_u64(self.ambient.0);
    }
}

/// File capability metadata (`security.capability`) applied during `execve`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct FileCaps {
    pub permitted: CapSet,
    pub inheritable: CapSet,
    pub effective: bool,
}

impl FileCaps {
    pub const NONE: Self = Self {
        permitted: CapSet::EMPTY,
        inheritable: CapSet::EMPTY,
        effective: false,
    };

    #[must_use]
    pub const fn is_privileged(self) -> bool {
        self.permitted.0 != 0 || self.inheritable.0 != 0 || self.effective
    }
}

/// Process credentials with bounded supplementary group storage.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Cred<const MAX_GROUPS: usize = 32> {
    pub uid: Uid,
    pub euid: Uid,
    pub suid: Uid,
    pub fsuid: Uid,
    pub gid: Gid,
    pub egid: Gid,
    pub sgid: Gid,
    pub fsgid: Gid,
    groups: [Gid; MAX_GROUPS],
    groups_len: usize,
    pub caps: Caps,
    no_new_privs: bool,
}

impl<const MAX_GROUPS: usize> Cred<MAX_GROUPS> {
    /// Creates a privileged root credential (`uid = gid = 0`, full bounding/permitted/effective).
    #[must_use]
    pub const fn root() -> Self {
        Self {
            uid: Uid(0),
            euid: Uid(0),
            suid: Uid(0),
            fsuid: Uid(0),
            gid: Gid(0),
            egid: Gid(0),
            sgid: Gid(0),
            fsgid: Gid(0),
            groups: [Gid(0); MAX_GROUPS],
            groups_len: 0,
            caps: Caps {
                effective: CapSet::FULL,
                permitted: CapSet::FULL,
                inheritable: CapSet::EMPTY,
                bounding: CapSet::FULL,
                ambient: CapSet::EMPTY,
            },
            no_new_privs: false,
        }
    }

    /// Creates an unprivileged credential with no effective/permitted/inheritable/ambient caps.
    #[must_use]
    pub const fn unprivileged(uid: Uid, gid: Gid) -> Self {
        Self {
            uid,
            euid: uid,
            suid: uid,
            fsuid: uid,
            gid,
            egid: gid,
            sgid: gid,
            fsgid: gid,
            groups: [Gid(0); MAX_GROUPS],
            groups_len: 0,
            caps: Caps {
                effective: CapSet::EMPTY,
                permitted: CapSet::EMPTY,
                inheritable: CapSet::EMPTY,
                bounding: CapSet::FULL,
                ambient: CapSet::EMPTY,
            },
            no_new_privs: false,
        }
    }

    /// Returns `true` if `PR_SET_NO_NEW_PRIVS` has been latched on this credential.
    #[must_use]
    pub const fn no_new_privs(&self) -> bool {
        self.no_new_privs
    }

    /// Irreversibly enables `PR_SET_NO_NEW_PRIVS` on this credential.
    pub fn set_no_new_privs(&mut self) {
        self.no_new_privs = true;
    }

    /// Verifies structural invariants across group bounds and capability subsets.
    #[must_use]
    pub const fn verify_invariants(&self) -> bool {
        self.groups_len <= MAX_GROUPS
            && self.caps.effective.is_valid()
            && self.caps.permitted.is_valid()
            && self.caps.inheritable.is_valid()
            && self.caps.bounding.is_valid()
            && self.caps.ambient.is_valid()
            && self.caps.effective.is_subset_of(self.caps.permitted)
            && self.caps.ambient.is_subset_of(self.caps.permitted)
            && self.caps.ambient.is_subset_of(self.caps.inheritable)
    }

    /// Returns the supplementary groups slice.
    #[must_use]
    pub fn groups(&self) -> &[Gid] {
        self.groups.get(..self.groups_len).unwrap_or(&[])
    }

    /// Returns `true` if `gid` matches `egid`, `fsgid`, or any supplementary group.
    #[must_use]
    pub fn in_group(&self, gid: Gid) -> bool {
        self.egid == gid || self.fsgid == gid || self.groups().contains(&gid)
    }

    /// Returns `true` if capability `cap` is active in the effective set.
    #[must_use]
    pub const fn has_cap(&self, cap: u32) -> bool {
        self.caps.effective.has_bit(cap)
    }

    /// Implements Linux `setresuid(2)` privilege checks and capability drops.
    pub fn setresuid(
        &mut self,
        ruid: Option<Uid>,
        euid: Option<Uid>,
        suid: Option<Uid>,
    ) -> Result<(), Errno> {
        let privileged = self.has_cap(CAP_SETUID);
        if !privileged {
            for candidate in [ruid, euid, suid].into_iter().flatten() {
                let allowed =
                    candidate == self.uid || candidate == self.euid || candidate == self.suid;
                if !allowed {
                    return Err(Errno::Eperm);
                }
            }
        }

        let old_any_root = self.uid.0 == 0 || self.euid.0 == 0 || self.suid.0 == 0;
        let old_euid = self.euid;

        if let Some(r) = ruid {
            self.uid = r;
        }
        if let Some(e) = euid {
            self.euid = e;
            self.fsuid = e;
        }
        if let Some(s) = suid {
            self.suid = s;
        }

        let new_any_root = self.uid.0 == 0 || self.euid.0 == 0 || self.suid.0 == 0;
        if old_any_root && !new_any_root {
            self.caps.permitted = CapSet::EMPTY;
            self.caps.effective = CapSet::EMPTY;
            self.caps.ambient = CapSet::EMPTY;
        } else if old_euid.0 == 0 && self.euid.0 != 0 {
            self.caps.effective = CapSet::EMPTY;
            self.caps.ambient = CapSet::EMPTY;
        }
        Ok(())
    }

    /// Implements Linux `setresgid(2)` privilege checks.
    pub fn setresgid(
        &mut self,
        rgid: Option<Gid>,
        egid: Option<Gid>,
        sgid: Option<Gid>,
    ) -> Result<(), Errno> {
        let privileged = self.has_cap(CAP_SETGID);
        if !privileged {
            for candidate in [rgid, egid, sgid].into_iter().flatten() {
                let allowed =
                    candidate == self.gid || candidate == self.egid || candidate == self.sgid;
                if !allowed {
                    return Err(Errno::Eperm);
                }
            }
        }

        if let Some(r) = rgid {
            self.gid = r;
        }
        if let Some(e) = egid {
            self.egid = e;
            self.fsgid = e;
        }
        if let Some(s) = sgid {
            self.sgid = s;
        }
        Ok(())
    }

    /// Replaces the supplementary group list (requires `CAP_SETGID`).
    pub fn setgroups(&mut self, groups: &[Gid]) -> Result<(), Errno> {
        if !self.has_cap(CAP_SETGID) {
            return Err(Errno::Eperm);
        }
        if groups.len() > MAX_GROUPS {
            return Err(Errno::Einval);
        }
        self.groups = [Gid(0); MAX_GROUPS];
        if let Some(dst) = self.groups.get_mut(..groups.len()) {
            dst.copy_from_slice(groups);
        }
        self.groups_len = groups.len();
        Ok(())
    }

    /// Implements Linux `capset(2)` subset enforcement.
    ///
    /// - `permitted` cannot add bits outside current `permitted`.
    /// - `effective` must be a subset of the new `permitted`.
    /// - `inheritable` cannot raise bits outside `inheritable | permitted`
    ///   (or `inheritable | bounding` when holding `CAP_SETPCAP`).
    /// - `ambient` is automatically pruned to `ambient & permitted & inheritable`.
    pub fn capset(
        &mut self,
        effective: CapSet,
        permitted: CapSet,
        inheritable: CapSet,
    ) -> Result<(), Errno> {
        if !effective.is_valid() || !permitted.is_valid() || !inheritable.is_valid() {
            return Err(Errno::Einval);
        }
        if !permitted.is_subset_of(self.caps.permitted) {
            return Err(Errno::Eperm);
        }
        if !effective.is_subset_of(permitted) {
            return Err(Errno::Eperm);
        }
        let allowed_inh = if self.has_cap(CAP_SETPCAP) {
            self.caps.inheritable.union(self.caps.bounding)
        } else {
            self.caps.inheritable.union(self.caps.permitted)
        };
        if !inheritable.is_subset_of(allowed_inh) {
            return Err(Errno::Eperm);
        }

        self.caps.permitted = permitted;
        self.caps.effective = effective;
        self.caps.inheritable = inheritable;
        self.caps.ambient = self
            .caps
            .ambient
            .intersection(permitted)
            .intersection(inheritable);
        Ok(())
    }

    /// Drops capability `cap` from the bounding set (`PR_CAPBSET_DROP`, requires `CAP_SETPCAP`).
    pub fn drop_bounding_cap(&mut self, cap: u32) -> Result<(), Errno> {
        if cap > CAP_LAST_CAP {
            return Err(Errno::Einval);
        }
        if !self.has_cap(CAP_SETPCAP) {
            return Err(Errno::Eperm);
        }
        self.caps.bounding = self.caps.bounding.without_bit(cap);
        Ok(())
    }

    /// Raises capability `cap` in the ambient set (must already be in both
    /// `permitted` and `inheritable`).
    pub fn raise_ambient_cap(&mut self, cap: u32) -> Result<(), Errno> {
        if cap > CAP_LAST_CAP {
            return Err(Errno::Einval);
        }
        if !self.caps.permitted.has_bit(cap) || !self.caps.inheritable.has_bit(cap) {
            return Err(Errno::Eperm);
        }
        self.caps.ambient = self.caps.ambient.with_bit(cap)?;
        Ok(())
    }

    /// Clears capability `cap` from the ambient set.
    pub fn lower_ambient_cap(&mut self, cap: u32) -> Result<(), Errno> {
        if cap > CAP_LAST_CAP {
            return Err(Errno::Einval);
        }
        self.caps.ambient = self.caps.ambient.without_bit(cap);
        Ok(())
    }

    /// Applies Linux `execve(2)` credential and capability set transitions.
    ///
    /// Matches Linux `fs/exec.c` / `security/commoncap.c`: `suid` and `fsuid` are
    /// unconditionally updated to `euid` (and `sgid`/`fsgid` to `egid`) on every
    /// `execve`, preventing stale saved IDs from surviving across execution.
    /// When `PR_SET_NO_NEW_PRIVS` is set, setuid/setgid transitions are
    /// suppressed and the resulting `permitted` set cannot exceed the
    /// pre-exec `permitted` set.
    pub fn execve_transition(&mut self, file: FileCaps, setuid: Option<Uid>, setgid: Option<Gid>) {
        let pre_exec_permitted = self.caps.permitted;
        let mut id_changed = false;

        if !self.no_new_privs {
            if let Some(u) = setuid
                && u != self.euid
            {
                self.euid = u;
                id_changed = true;
            }
            if let Some(g) = setgid
                && g != self.egid
            {
                self.egid = g;
                id_changed = true;
            }
        }

        // Unconditionally mirror Linux `bprm_fill_uid` / `cap_bprm_creds_from_file`:
        // saved and filesystem IDs are always synced to effective IDs on execve.
        self.suid = self.euid;
        self.fsuid = self.euid;
        self.sgid = self.egid;
        self.fsgid = self.egid;

        let file_permitted = file.permitted.intersection(CapSet::FULL);
        let file_inheritable = file.inheritable.intersection(CapSet::FULL);
        let privileged_exec =
            id_changed || file_permitted.0 != 0 || file_inheritable.0 != 0 || file.effective;
        let next_ambient = if privileged_exec {
            CapSet::EMPTY
        } else {
            self.caps.ambient
        };

        let mut next_permitted = self
            .caps
            .inheritable
            .intersection(file_inheritable)
            .union(file_permitted.intersection(self.caps.bounding))
            .union(next_ambient);

        if self.uid.0 == 0 || self.euid.0 == 0 {
            next_permitted = next_permitted.union(self.caps.inheritable.union(self.caps.bounding));
        }

        if self.no_new_privs {
            next_permitted = next_permitted.intersection(pre_exec_permitted);
        }

        next_permitted = next_permitted.intersection(CapSet::FULL);

        let next_effective = if file.effective || self.euid.0 == 0 {
            next_permitted
        } else {
            next_ambient
        };

        self.caps.ambient = next_ambient;
        self.caps.permitted = next_permitted;
        self.caps.effective = next_effective;
    }

    /// Computes a deterministic FNV-1a 64-bit hash over all IDs, supplementary
    /// groups, and capability sets.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.uid.0);
        h.write_u32(self.euid.0);
        h.write_u32(self.suid.0);
        h.write_u32(self.fsuid.0);
        h.write_u32(self.gid.0);
        h.write_u32(self.egid.0);
        h.write_u32(self.sgid.0);
        h.write_u32(self.fsgid.0);
        h.write_u64(u64::try_from(self.groups_len).unwrap_or(u64::MAX));
        for g in self.groups() {
            h.write_u32(g.0);
        }
        self.caps.write_hash(&mut h);
        h.write_u32(u32::from(self.no_new_privs));
        h.finish()
    }
}
