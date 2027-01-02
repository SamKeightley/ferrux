//! Deterministic, fixed-capacity Landlock LSM sandboxing model for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementation of:
//! - Filesystem access rights bitmask ([`AccessFs`]) covering `EXECUTE`, `WRITE_FILE`,
//!   `READ_FILE`, `READ_DIR`, `REMOVE_DIR`, `REMOVE_FILE`, `MAKE_CHAR`, `MAKE_DIR`,
//!   `MAKE_REG`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_BLOCK`, `MAKE_SYM`, `REFER`, and `TRUNCATE`
//! - Ruleset lifecycle: [`LandlockTable::create_ruleset`], [`LandlockTable::add_rule`],
//!   [`LandlockTable::restrict_self`], and [`LandlockTable::check_access`]
//! - Bounded domain stacking where every active domain must permit requested handled access
//! - Deterministic [`LandlockTable::hash_state`] helper for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::DeterministicHasher;

/// Execute a file.
pub const EXECUTE: u64 = 1 << 0;
/// Open a file with write access.
pub const WRITE_FILE: u64 = 1 << 1;
/// Open a file with read access.
pub const READ_FILE: u64 = 1 << 2;
/// Open a directory or list its content.
pub const READ_DIR: u64 = 1 << 3;
/// Remove an empty directory or rename one.
pub const REMOVE_DIR: u64 = 1 << 4;
/// Unlink (or rename) a file.
pub const REMOVE_FILE: u64 = 1 << 5;
/// Create (or rename or link) a character device.
pub const MAKE_CHAR: u64 = 1 << 6;
/// Create (or rename) a directory.
pub const MAKE_DIR: u64 = 1 << 7;
/// Create (or rename or link) a regular file.
pub const MAKE_REG: u64 = 1 << 8;
/// Create (or rename or link) a UNIX domain socket.
pub const MAKE_SOCK: u64 = 1 << 9;
/// Create (or rename or link) a named pipe.
pub const MAKE_FIFO: u64 = 1 << 10;
/// Create (or rename or link) a block device.
pub const MAKE_BLOCK: u64 = 1 << 11;
/// Create (or rename or link) a symbolic link.
pub const MAKE_SYM: u64 = 1 << 12;
/// Link or rename a file from or to a different directory.
pub const REFER: u64 = 1 << 13;
/// Truncate a file.
pub const TRUNCATE: u64 = 1 << 14;

/// Bitmask of all supported Landlock filesystem access rights.
pub const ACCESS_FS_ALL: u64 = EXECUTE
    | WRITE_FILE
    | READ_FILE
    | READ_DIR
    | REMOVE_DIR
    | REMOVE_FILE
    | MAKE_CHAR
    | MAKE_DIR
    | MAKE_REG
    | MAKE_SOCK
    | MAKE_FIFO
    | MAKE_BLOCK
    | MAKE_SYM
    | REFER
    | TRUNCATE;

/// Default maximum number of rulesets tracked concurrently.
pub const DEFAULT_MAX_RULESETS: usize = 16;
/// Default maximum number of `path_beneath` rules per ruleset/domain layer.
pub const DEFAULT_MAX_RULES_PER_RULESET: usize = 32;
/// Default maximum number of stacked Landlock domains active on a task.
pub const DEFAULT_MAX_DOMAIN_DEPTH: usize = 16;

/// Explicit error codes returned by Landlock operations.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum LandlockError {
    /// `PR_SET_NO_NEW_PRIVS` not set (`EPERM`).
    Eperm = 1,
    /// Maximum stacked domain depth exceeded (`E2BIG`).
    E2big = 7,
    /// Invalid or unknown ruleset handle (`EBADF`).
    Ebadf = 9,
    /// Access denied by active Landlock domain (`EACCES`).
    Eacces = 13,
    /// Cross-scope link/rename denied because `LANDLOCK_ACCESS_FS_REFER` is not permitted (`EXDEV`).
    Exdev = 18,
    /// Invalid argument or access bitmask (`EINVAL`).
    Einval = 22,
    /// Fixed-capacity ruleset or rule storage exhausted (`ENOSPC`).
    Enospc = 28,
}

impl LandlockError {
    /// Returns the negative Linux ABI syscall return value (`-errno`).
    #[must_use]
    pub const fn to_kernel_ret(self) -> isize {
        match self {
            Self::Eperm => -1,
            Self::E2big => -7,
            Self::Ebadf => -9,
            Self::Eacces => -13,
            Self::Exdev => -18,
            Self::Einval => -22,
            Self::Enospc => -28,
        }
    }
}

/// Validated Landlock filesystem access rights bitmask.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct AccessFs(u64);

impl AccessFs {
    /// Decodes a raw `u64` access mask, rejecting unknown bits with [`LandlockError::Einval`].
    pub const fn from_raw(raw: u64) -> Result<Self, LandlockError> {
        if (raw & !ACCESS_FS_ALL) != 0 {
            return Err(LandlockError::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[must_use]
    pub const fn all() -> Self {
        Self(ACCESS_FS_ALL)
    }

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

/// Unique non-zero identifier for a ruleset created via [`LandlockTable::create_ruleset`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RulesetId(pub u32);

impl RulesetId {
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct PathBeneathRule {
    parent_inode: u64,
    allowed_access: AccessFs,
}

#[derive(Debug, Copy, Clone)]
struct Ruleset<const RULES: usize> {
    id: RulesetId,
    handled_access_fs: AccessFs,
    rules: [Option<PathBeneathRule>; RULES],
    rule_count: usize,
    restricted: bool,
}

impl<const RULES: usize> Ruleset<RULES> {
    fn add_rule(
        &mut self,
        parent_inode: u64,
        allowed_access: AccessFs,
    ) -> Result<(), LandlockError> {
        if allowed_access.is_empty() || !self.handled_access_fs.contains(allowed_access) {
            return Err(LandlockError::Einval);
        }
        for slot in &mut self.rules {
            if let Some(existing) = slot
                && existing.parent_inode == parent_inode
            {
                existing.allowed_access = existing.allowed_access.union(allowed_access);
                return Ok(());
            }
        }
        for slot in &mut self.rules {
            if slot.is_none() {
                *slot = Some(PathBeneathRule {
                    parent_inode,
                    allowed_access,
                });
                self.rule_count = self.rule_count.saturating_add(1);
                return Ok(());
            }
        }
        Err(LandlockError::Enospc)
    }

    fn granted_for(&self, inode_chain: &[u64]) -> AccessFs {
        let mut granted = AccessFs::empty();
        for &inode in inode_chain {
            for rule in self.rules.iter().flatten() {
                if rule.parent_inode == inode {
                    granted = granted.union(rule.allowed_access);
                }
            }
        }
        granted
    }

    fn allows(&self, inode_chain: &[u64], requested: AccessFs) -> bool {
        // Linux Landlock ABI: `REFER` is always implicitly handled by any active
        // filesystem ruleset even if omitted from `handled_access_fs`.
        let effective_handled = self.handled_access_fs.union(AccessFs(REFER));
        let checked = requested.intersect(effective_handled);
        if checked.is_empty() {
            return true;
        }
        self.granted_for(inode_chain).contains(checked)
    }
}

#[derive(Debug, Copy, Clone)]
struct DomainLayer<const RULES: usize> {
    handled_access_fs: AccessFs,
    rules: [Option<PathBeneathRule>; RULES],
    rule_count: usize,
}

impl<const RULES: usize> DomainLayer<RULES> {
    fn granted_for(&self, inode_chain: &[u64]) -> AccessFs {
        let mut granted = AccessFs::empty();
        for &inode in inode_chain {
            for rule in self.rules.iter().flatten() {
                if rule.parent_inode == inode {
                    granted = granted.union(rule.allowed_access);
                }
            }
        }
        granted
    }

    fn allows(&self, inode_chain: &[u64], requested: AccessFs) -> bool {
        // Linux Landlock ABI: `REFER` is always implicitly handled (and therefore
        // denied unless explicitly handled and granted) by any active domain layer.
        let effective_handled = self.handled_access_fs.union(AccessFs(REFER));
        let checked = requested.intersect(effective_handled);
        if checked.is_empty() {
            return true;
        }
        self.granted_for(inode_chain).contains(checked)
    }
}

/// Deterministic, fixed-capacity Landlock LSM sandboxing table.
#[derive(Debug)]
pub struct LandlockTable<
    const RS: usize = DEFAULT_MAX_RULESETS,
    const RULES: usize = DEFAULT_MAX_RULES_PER_RULESET,
    const DEPTH: usize = DEFAULT_MAX_DOMAIN_DEPTH,
> {
    rulesets: [Option<Ruleset<RULES>>; RS],
    ruleset_count: usize,
    next_id: u32,
    domains: [Option<DomainLayer<RULES>>; DEPTH],
    domain_depth: usize,
    no_new_privs: bool,
}

impl<const RS: usize, const RULES: usize, const DEPTH: usize> Default
    for LandlockTable<RS, RULES, DEPTH>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const RS: usize, const RULES: usize, const DEPTH: usize> LandlockTable<RS, RULES, DEPTH> {
    /// Creates an unrestricted Landlock table with no rulesets or active domain layers.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rulesets: [const { None }; RS],
            ruleset_count: 0,
            next_id: 1,
            domains: [const { None }; DEPTH],
            domain_depth: 0,
            no_new_privs: false,
        }
    }

    /// Returns `true` if `PR_SET_NO_NEW_PRIVS` has been latched on this table.
    #[must_use]
    pub const fn no_new_privs(&self) -> bool {
        self.no_new_privs
    }

    /// Irreversibly enables `PR_SET_NO_NEW_PRIVS` for checked `restrict_self` enforcement.
    pub fn set_no_new_privs(&mut self) {
        self.no_new_privs = true;
    }

    /// Verifies structural invariants across rulesets, domain layers, and access masks.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.ruleset_count > RS || self.domain_depth > DEPTH {
            return false;
        }
        let mut actual_rs = 0usize;
        for rs in self.rulesets.iter().flatten() {
            actual_rs = actual_rs.saturating_add(1);
            let mut rc = 0usize;
            for rule in rs.rules.iter().flatten() {
                rc = rc.saturating_add(1);
                if !rs.handled_access_fs.contains(rule.allowed_access) {
                    return false;
                }
            }
            if rc != rs.rule_count {
                return false;
            }
        }
        if actual_rs != self.ruleset_count {
            return false;
        }
        let mut actual_layers = 0usize;
        for layer in self.domains.iter().flatten() {
            actual_layers = actual_layers.saturating_add(1);
            let mut rc = 0usize;
            for rule in layer.rules.iter().flatten() {
                rc = rc.saturating_add(1);
                if !layer.handled_access_fs.contains(rule.allowed_access) {
                    return false;
                }
            }
            if rc != layer.rule_count {
                return false;
            }
        }
        actual_layers == self.domain_depth
    }

    /// Returns the number of allocated rulesets.
    #[must_use]
    pub const fn ruleset_count(&self) -> usize {
        self.ruleset_count
    }

    /// Returns the number of active stacked domain layers.
    #[must_use]
    pub const fn domain_depth(&self) -> usize {
        self.domain_depth
    }

    /// Creates a new Landlock ruleset handling the specified filesystem access bits.
    pub fn create_ruleset(
        &mut self,
        handled_access_fs: AccessFs,
    ) -> Result<RulesetId, LandlockError> {
        if handled_access_fs.is_empty() {
            return Err(LandlockError::Einval);
        }
        let free_idx = self
            .rulesets
            .iter()
            .position(Option::is_none)
            .ok_or(LandlockError::Enospc)?;
        let id = self.next_id;
        let next = id.checked_add(1).ok_or(LandlockError::Enospc)?;
        self.next_id = next;

        let rs_id = RulesetId(id);
        let rs = Ruleset {
            id: rs_id,
            handled_access_fs,
            rules: [None; RULES],
            rule_count: 0,
            restricted: false,
        };
        if let Some(slot) = self.rulesets.get_mut(free_idx) {
            *slot = Some(rs);
            self.ruleset_count = self.ruleset_count.saturating_add(1);
            Ok(rs_id)
        } else {
            Err(LandlockError::Enospc)
        }
    }

    /// Adds a `path_beneath` rule granting `allowed_access` under `parent_inode` in `ruleset`.
    ///
    /// If a rule for `parent_inode` already exists in `ruleset`, the allowed bits are unioned.
    pub fn add_rule(
        &mut self,
        ruleset: RulesetId,
        parent_inode: u64,
        allowed_access: AccessFs,
    ) -> Result<(), LandlockError> {
        let idx = self
            .rulesets
            .iter()
            .position(|slot| matches!(slot, Some(rs) if rs.id == ruleset))
            .ok_or(LandlockError::Ebadf)?;
        let rs = self
            .rulesets
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(LandlockError::Ebadf)?;
        if rs.restricted {
            return Err(LandlockError::Einval);
        }
        rs.add_rule(parent_inode, allowed_access)
    }

    /// Enforces `ruleset` by pushing it onto the active domain stack.
    ///
    /// Stacked domains intersect: every active domain must permit any requested access bit
    /// that it handles.
    /// Enforces `ruleset` after requiring `PR_SET_NO_NEW_PRIVS`, matching Linux
    /// `landlock_restrict_self(2)` (`-EPERM` when unset).
    pub fn restrict_self_checked(&mut self, ruleset: RulesetId) -> Result<(), LandlockError> {
        if !self.no_new_privs {
            return Err(LandlockError::Eperm);
        }
        self.restrict_self(ruleset)
    }

    pub fn restrict_self(&mut self, ruleset: RulesetId) -> Result<(), LandlockError> {
        let free_depth = self
            .domains
            .iter()
            .position(Option::is_none)
            .ok_or(LandlockError::E2big)?;
        let rs_idx = self
            .rulesets
            .iter()
            .position(|slot| matches!(slot, Some(rs) if rs.id == ruleset))
            .ok_or(LandlockError::Ebadf)?;
        let layer = {
            let rs = self
                .rulesets
                .get_mut(rs_idx)
                .and_then(Option::as_mut)
                .ok_or(LandlockError::Ebadf)?;
            rs.restricted = true;
            DomainLayer {
                handled_access_fs: rs.handled_access_fs,
                rules: rs.rules,
                rule_count: rs.rule_count,
            }
        };
        if let Some(slot) = self.domains.get_mut(free_depth) {
            *slot = Some(layer);
            self.domain_depth = self.domain_depth.saturating_add(1);
            Ok(())
        } else {
            Err(LandlockError::E2big)
        }
    }

    /// Checks whether all active stacked domains allow `requested` access along `inode_chain`.
    ///
    /// Bits not in a domain's `handled_access_fs` pass through unrestricted for that domain,
    /// except [`REFER`], which is implicitly handled and denied unless explicitly handled
    /// and granted by a rule (matching Linux Landlock ABI v1/v2 semantics).
    pub fn check_access(
        &self,
        inode_chain: &[u64],
        requested: AccessFs,
    ) -> Result<(), LandlockError> {
        for layer in self.domains.iter().flatten() {
            if !layer.allows(inode_chain, requested) {
                return Err(LandlockError::Eacces);
            }
        }
        Ok(())
    }

    /// Checks a cross-directory (or same-directory) move/link operation from `src_chain`
    /// to `dst_chain` matching Linux `security/landlock/fs.c` `current_check_refer_path`.
    ///
    /// - Same-directory operations (`src_chain == dst_chain`) do not require [`REFER`].
    /// - Cross-directory operations enforce non-`REFER` rights (`EACCES` prioritized over
    ///   `EXDEV`), implicitly deny reparenting with [`LandlockError::Exdev`] whenever any
    ///   active domain does not explicitly handle and grant [`REFER`] on both `src_chain`
    ///   and `dst_chain`, and forbid moving/linking into a destination whose granted rights
    ///   are not a subset of the source's granted rights (preventing scope widening).
    pub fn check_refer(
        &self,
        src_chain: &[u64],
        dst_chain: &[u64],
        src_requested: AccessFs,
        dst_requested: AccessFs,
    ) -> Result<(), LandlockError> {
        let non_refer_mask = AccessFs(ACCESS_FS_ALL & !REFER);
        let src_base = src_requested.intersect(non_refer_mask);
        let dst_base = dst_requested.intersect(non_refer_mask);

        if src_chain == dst_chain {
            return self.check_access(dst_chain, src_base.union(dst_base));
        }

        let mut refer_denied = false;
        for layer in self.domains.iter().flatten() {
            let src_granted = layer.granted_for(src_chain);
            let dst_granted = layer.granted_for(dst_chain);

            let src_checked = src_base.intersect(layer.handled_access_fs);
            let dst_checked = dst_base.intersect(layer.handled_access_fs);
            if !src_granted.contains(src_checked) || !dst_granted.contains(dst_checked) {
                return Err(LandlockError::Eacces);
            }

            let refer_bit = AccessFs(REFER);
            if !layer.handled_access_fs.contains(refer_bit)
                || !src_granted.contains(refer_bit)
                || !dst_granted.contains(refer_bit)
            {
                refer_denied = true;
                continue;
            }

            // Destination hierarchy must not widen granted rights beyond source hierarchy.
            let dst_non_refer = dst_granted.intersect(non_refer_mask);
            let src_non_refer = src_granted.intersect(non_refer_mask);
            if !src_non_refer.contains(dst_non_refer) {
                refer_denied = true;
            }
        }

        if refer_denied {
            return Err(LandlockError::Exdev);
        }
        Ok(())
    }

    /// Checks access against a specific ruleset directly (without requiring `restrict_self`).
    pub fn ruleset_allows(
        &self,
        ruleset: RulesetId,
        inode_chain: &[u64],
        requested: AccessFs,
    ) -> Result<bool, LandlockError> {
        let idx = self
            .rulesets
            .iter()
            .position(|slot| matches!(slot, Some(rs) if rs.id == ruleset))
            .ok_or(LandlockError::Ebadf)?;
        let rs = self
            .rulesets
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(LandlockError::Ebadf)?;
        Ok(rs.allows(inode_chain, requested))
    }

    /// Computes a deterministic FNV-1a 64-bit hash of all rulesets and active domain layers.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.next_id);
        h.write_bytes(&[u8::from(self.no_new_privs)]);
        h.write_u64(self.ruleset_count as u64);
        for (idx, slot) in self.rulesets.iter().enumerate() {
            if let Some(rs) = slot {
                h.write_u64(idx as u64);
                h.write_u32(rs.id.raw());
                h.write_u64(rs.handled_access_fs.bits());
                h.write_bytes(&[u8::from(rs.restricted)]);
                h.write_u64(rs.rule_count as u64);
                for rule in rs.rules.iter().flatten() {
                    h.write_u64(rule.parent_inode);
                    h.write_u64(rule.allowed_access.bits());
                }
            }
        }
        h.write_u64(self.domain_depth as u64);
        for (idx, slot) in self.domains.iter().enumerate() {
            if let Some(layer) = slot {
                h.write_u64(idx as u64);
                h.write_u64(layer.handled_access_fs.bits());
                h.write_u64(layer.rule_count as u64);
                for rule in layer.rules.iter().flatten() {
                    h.write_u64(rule.parent_inode);
                    h.write_u64(rule.allowed_access.bits());
                }
            }
        }
        h.finish()
    }
}
