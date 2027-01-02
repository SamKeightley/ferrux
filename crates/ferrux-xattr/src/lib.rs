#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use ferrux_types::DeterministicHasher;

/// Create attribute only if it does not already exist (`XATTR_CREATE`).
pub const XATTR_CREATE: u32 = 0x1;
/// Replace attribute only if it already exists (`XATTR_REPLACE`).
pub const XATTR_REPLACE: u32 = 0x2;
/// Mask of all valid `setxattr` flags.
const XATTR_VALID_FLAGS: u32 = XATTR_CREATE | XATTR_REPLACE;

/// Linux UAPI `EPERM` error code (1).
pub const EPERM: i32 = 1;
/// Linux UAPI `ENODATA` / `ENOATTR` error code (61).
pub const ENODATA: i32 = 61;
/// Linux UAPI `ENAMETOOLONG` error code (36).
pub const ENAMETOOLONG: i32 = 36;
/// Linux UAPI `E2BIG` error code (7).
pub const E2BIG: i32 = 7;
/// Linux UAPI `EEXIST` error code (17).
pub const EEXIST: i32 = 17;
/// Linux UAPI `EINVAL` error code (22).
pub const EINVAL: i32 = 22;
/// Linux UAPI `ENOSPC` error code (28).
pub const ENOSPC: i32 = 28;
/// Linux UAPI `ERANGE` error code (34).
pub const ERANGE: i32 = 34;
/// Linux UAPI `EOPNOTSUPP` error code (95).
pub const EOPNOTSUPP: i32 = 95;

/// Default maximum attribute name length in bytes (Linux `XATTR_NAME_MAX`).
pub const XATTR_NAME_MAX: usize = 255;
/// Default maximum attribute value length in bytes for the fixed-capacity store.
pub const XATTR_VALUE_MAX: usize = 256;
/// Default total attribute entries across all inodes.
pub const DEFAULT_MAX_ENTRIES: usize = 64;
/// Default maximum attribute entries allowed on a single inode.
pub const DEFAULT_MAX_PER_INODE: usize = 8;

/// Supported Linux extended attribute namespaces.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum XattrNamespace {
    User,
    Trusted,
    Security,
    System,
}

impl XattrNamespace {
    /// Returns the canonical dotted prefix for this namespace.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::User => "user.",
            Self::Trusted => "trusted.",
            Self::Security => "security.",
            Self::System => "system.",
        }
    }

    /// Parses the namespace prefix from an extended attribute name.
    pub fn from_name(name: &str) -> Result<Self, XattrError> {
        if name.starts_with("user.") {
            Ok(Self::User)
        } else if name.starts_with("trusted.") {
            Ok(Self::Trusted)
        } else if name.starts_with("security.") {
            Ok(Self::Security)
        } else if name.starts_with("system.") {
            Ok(Self::System)
        } else {
            Err(XattrError::InvalidArgument)
        }
    }
}

/// Inode type used for Linux `user.*` extended attribute eligibility checks (`fs/xattr.c`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum XattrInodeKind {
    Regular,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

impl XattrInodeKind {
    /// Returns `true` if Linux allows `user.*` xattrs on this inode kind (regular files and directories).
    #[must_use]
    pub const fn allows_user_xattr(self) -> bool {
        matches!(self, Self::Regular | Self::Directory)
    }
}

/// Caller security and target inode context for Linux `xattr_permission` checks (`fs/xattr.c`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct XattrContext {
    pub inode_kind: XattrInodeKind,
    pub cap_sys_admin: bool,
}

impl XattrContext {
    /// Creates an unprivileged context targeting `inode_kind`.
    #[must_use]
    pub const fn unprivileged(inode_kind: XattrInodeKind) -> Self {
        Self {
            inode_kind,
            cap_sys_admin: false,
        }
    }

    /// Creates a privileged (`CAP_SYS_ADMIN`) context targeting `inode_kind`.
    #[must_use]
    pub const fn privileged(inode_kind: XattrInodeKind) -> Self {
        Self {
            inode_kind,
            cap_sys_admin: true,
        }
    }
}

/// Enforces Linux `fs/xattr.c` namespace permission rules:
/// - `trusted.*` requires `CAP_SYS_ADMIN` (`EPERM` on write/remove, `ENODATA` on read).
/// - `user.*` is only permitted on regular files and directories (`EPERM` on write/remove,
///   `ENODATA` on read).
pub const fn check_namespace_access(
    ns: XattrNamespace,
    ctx: XattrContext,
    is_write: bool,
) -> Result<(), XattrError> {
    match ns {
        XattrNamespace::Trusted => {
            if !ctx.cap_sys_admin {
                return Err(if is_write {
                    XattrError::PermissionDenied
                } else {
                    XattrError::NoData
                });
            }
            Ok(())
        }
        XattrNamespace::User => {
            if !ctx.inode_kind.allows_user_xattr() {
                return Err(if is_write {
                    XattrError::PermissionDenied
                } else {
                    XattrError::NoData
                });
            }
            Ok(())
        }
        XattrNamespace::Security | XattrNamespace::System => Ok(()),
    }
}

/// Errors produced by extended attribute operations.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum XattrError {
    /// Caller lacks required capability (e.g. `CAP_SYS_ADMIN` for `trusted.*`) or target inode
    /// kind does not allow `user.*` mutations (`EPERM`).
    PermissionDenied,
    /// Invalid namespace, empty suffix, embedded NUL, or invalid flag combination (`EINVAL`).
    InvalidArgument,
    /// Attribute name exceeds configured `NAME_CAP` (`ENAMETOOLONG`).
    NameTooLong,
    /// Attribute value exceeds configured `VALUE_CAP` (`E2BIG`).
    ValueTooLong,
    /// Attribute already exists while `XATTR_CREATE` was specified (`EEXIST`).
    Exists,
    /// Attribute does not exist (`ENODATA`).
    NoData,
    /// Caller buffer is too small to hold the value or listing (`ERANGE`).
    Range,
    /// Per-inode attribute limit or total store capacity reached (`ENOSPC`).
    NoSpace,
}

impl XattrError {
    /// Encodes the error into its negative Linux ABI syscall return value (`-errno`).
    #[must_use]
    pub const fn to_kernel_ret(self) -> isize {
        match self {
            Self::PermissionDenied => -1,
            Self::InvalidArgument => -22,
            Self::NameTooLong => -36,
            Self::ValueTooLong => -7,
            Self::Exists => -17,
            Self::NoData => -61,
            Self::Range => -34,
            Self::NoSpace => -28,
        }
    }

    /// Returns the positive Linux errno code for this error.
    #[must_use]
    pub const fn errno(self) -> i32 {
        match self {
            Self::PermissionDenied => EPERM,
            Self::InvalidArgument => EINVAL,
            Self::NameTooLong => ENAMETOOLONG,
            Self::ValueTooLong => E2BIG,
            Self::Exists => EEXIST,
            Self::NoData => ENODATA,
            Self::Range => ERANGE,
            Self::NoSpace => ENOSPC,
        }
    }
}

/// Validates an extended attribute name's namespace, suffix, NUL-freedom, and length.
pub fn validate_name(name: &str, max_name_len: usize) -> Result<XattrNamespace, XattrError> {
    if name.len() > max_name_len {
        return Err(XattrError::NameTooLong);
    }
    if name.as_bytes().contains(&0) {
        return Err(XattrError::InvalidArgument);
    }
    let ns = XattrNamespace::from_name(name)?;
    let prefix_len = ns.prefix().len();
    if name.len() <= prefix_len {
        return Err(XattrError::InvalidArgument);
    }
    Ok(ns)
}

fn validate_flags(flags: u32) -> Result<(), XattrError> {
    if (flags & !XATTR_VALID_FLAGS) != 0 {
        return Err(XattrError::InvalidArgument);
    }
    if (flags & XATTR_CREATE) != 0 && (flags & XATTR_REPLACE) != 0 {
        return Err(XattrError::InvalidArgument);
    }
    Ok(())
}

#[derive(Debug, Copy, Clone)]
struct XattrEntry<const NAME_CAP: usize, const VALUE_CAP: usize> {
    inode: u64,
    name_len: usize,
    name: [u8; NAME_CAP],
    value_len: usize,
    value: [u8; VALUE_CAP],
}

impl<const NAME_CAP: usize, const VALUE_CAP: usize> XattrEntry<NAME_CAP, VALUE_CAP> {
    fn new(inode: u64, name_bytes: &[u8], value_bytes: &[u8]) -> Result<Self, XattrError> {
        let mut entry = Self {
            inode,
            name_len: name_bytes.len(),
            name: [0u8; NAME_CAP],
            value_len: value_bytes.len(),
            value: [0u8; VALUE_CAP],
        };
        let name_dst = entry
            .name
            .get_mut(..name_bytes.len())
            .ok_or(XattrError::NameTooLong)?;
        name_dst.copy_from_slice(name_bytes);

        let val_dst = entry
            .value
            .get_mut(..value_bytes.len())
            .ok_or(XattrError::ValueTooLong)?;
        val_dst.copy_from_slice(value_bytes);
        Ok(entry)
    }

    fn set_value(&mut self, value_bytes: &[u8]) -> Result<(), XattrError> {
        let val_dst = self
            .value
            .get_mut(..value_bytes.len())
            .ok_or(XattrError::ValueTooLong)?;
        val_dst.copy_from_slice(value_bytes);
        self.value_len = value_bytes.len();
        Ok(())
    }

    fn name_bytes(&self) -> &[u8] {
        self.name.get(..self.name_len).unwrap_or(&[])
    }

    fn value_bytes(&self) -> &[u8] {
        self.value.get(..self.value_len).unwrap_or(&[])
    }
}

/// Deterministic, fixed-capacity extended attributes store keyed by `(inode, name)`.
///
/// Operations are allocation-free and preserve canonical ordering for `listxattr`
/// and `hash_state` regardless of insertion or removal order.
#[derive(Debug)]
pub struct XattrStore<
    const MAX_ENTRIES: usize = DEFAULT_MAX_ENTRIES,
    const MAX_PER_INODE: usize = DEFAULT_MAX_PER_INODE,
    const NAME_CAP: usize = XATTR_NAME_MAX,
    const VALUE_CAP: usize = XATTR_VALUE_MAX,
> {
    entries: [Option<XattrEntry<NAME_CAP, VALUE_CAP>>; MAX_ENTRIES],
    len: usize,
}

impl<
    const MAX_ENTRIES: usize,
    const MAX_PER_INODE: usize,
    const NAME_CAP: usize,
    const VALUE_CAP: usize,
> Default for XattrStore<MAX_ENTRIES, MAX_PER_INODE, NAME_CAP, VALUE_CAP>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<
    const MAX_ENTRIES: usize,
    const MAX_PER_INODE: usize,
    const NAME_CAP: usize,
    const VALUE_CAP: usize,
> XattrStore<MAX_ENTRIES, MAX_PER_INODE, NAME_CAP, VALUE_CAP>
{
    /// Creates an empty fixed-capacity extended attributes store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_ENTRIES],
            len: 0,
        }
    }

    /// Returns the total number of stored extended attributes across all inodes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no extended attributes are currently stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the number of extended attributes currently attached to `inode`.
    #[must_use]
    pub fn inode_attr_count(&self, inode: u64) -> usize {
        let mut count: usize = 0;
        for entry in self.entries.iter().flatten() {
            if entry.inode == inode {
                count = count.saturating_add(1);
            }
        }
        count
    }

    fn find_slot(&self, inode: u64, name_bytes: &[u8]) -> Option<usize> {
        for (idx, slot) in self.entries.iter().enumerate() {
            if let Some(entry) = slot
                && entry.inode == inode
                && entry.name_bytes() == name_bytes
            {
                return Some(idx);
            }
        }
        None
    }

    fn find_free_slot(&self) -> Option<usize> {
        for (idx, slot) in self.entries.iter().enumerate() {
            if slot.is_none() {
                return Some(idx);
            }
        }
        None
    }

    /// Sets, creates, or replaces an extended attribute on `inode`, enforcing Linux
    /// `CAP_SYS_ADMIN` (`trusted.*`) and regular/directory inode-kind (`user.*`) checks.
    pub fn setxattr_checked(
        &mut self,
        inode: u64,
        ctx: XattrContext,
        name: &str,
        value: &[u8],
        flags: u32,
    ) -> Result<(), XattrError> {
        validate_flags(flags)?;
        let ns = validate_name(name, NAME_CAP)?;
        check_namespace_access(ns, ctx, true)?;
        self.setxattr(inode, name, value, flags)
    }

    /// Reads an extended attribute value into `buf`, enforcing Linux `CAP_SYS_ADMIN`
    /// (`trusted.*`) and regular/directory inode-kind (`user.*`) checks.
    pub fn getxattr_checked(
        &self,
        inode: u64,
        ctx: XattrContext,
        name: &str,
        buf: &mut [u8],
    ) -> Result<usize, XattrError> {
        let ns = validate_name(name, NAME_CAP)?;
        check_namespace_access(ns, ctx, false)?;
        self.getxattr(inode, name, buf)
    }

    /// Removes an extended attribute from `inode`, enforcing Linux `CAP_SYS_ADMIN`
    /// (`trusted.*`) and regular/directory inode-kind (`user.*`) checks.
    pub fn removexattr_checked(
        &mut self,
        inode: u64,
        ctx: XattrContext,
        name: &str,
    ) -> Result<(), XattrError> {
        let ns = validate_name(name, NAME_CAP)?;
        check_namespace_access(ns, ctx, true)?;
        self.removexattr(inode, name)
    }

    /// Lists visible extended attribute names for `inode` into `buf` in canonical sorted order,
    /// filtering out `trusted.*` when `!ctx.cap_sys_admin` and `user.*` on non-regular/non-dir
    /// inodes per Linux `fs/xattr.c`.
    pub fn listxattr_checked(
        &self,
        inode: u64,
        ctx: XattrContext,
        buf: &mut [u8],
    ) -> Result<usize, XattrError> {
        let is_visible = |name_bytes: &[u8]| -> bool {
            let Ok(name_str) = core::str::from_utf8(name_bytes) else {
                return false;
            };
            let Ok(ns) = XattrNamespace::from_name(name_str) else {
                return false;
            };
            check_namespace_access(ns, ctx, false).is_ok()
        };

        let mut total_len: usize = 0;
        for entry in self.entries.iter().flatten() {
            if entry.inode == inode && is_visible(entry.name_bytes()) {
                let with_nul = entry.name_len.checked_add(1).ok_or(XattrError::Range)?;
                total_len = total_len.checked_add(with_nul).ok_or(XattrError::Range)?;
            }
        }
        if buf.is_empty() {
            return Ok(total_len);
        }
        if buf.len() < total_len {
            return Err(XattrError::Range);
        }

        let mut cursor: usize = 0;
        let mut last_name: Option<&[u8]> = None;
        loop {
            let mut next_best: Option<&[u8]> = None;
            for entry in self.entries.iter().flatten() {
                if entry.inode != inode || !is_visible(entry.name_bytes()) {
                    continue;
                }
                let candidate = entry.name_bytes();
                let after_last = match last_name {
                    None => true,
                    Some(prev) => candidate.cmp(prev) == Ordering::Greater,
                };
                if !after_last {
                    continue;
                }
                let is_better = match next_best {
                    None => true,
                    Some(best) => candidate.cmp(best) == Ordering::Less,
                };
                if is_better {
                    next_best = Some(candidate);
                }
            }
            let Some(name_bytes) = next_best else {
                break;
            };
            let end = cursor
                .checked_add(name_bytes.len())
                .ok_or(XattrError::Range)?;
            let name_dst = buf.get_mut(cursor..end).ok_or(XattrError::Range)?;
            name_dst.copy_from_slice(name_bytes);
            if let Some(nul_slot) = buf.get_mut(end) {
                *nul_slot = 0;
            } else {
                return Err(XattrError::Range);
            }
            cursor = end.checked_add(1).ok_or(XattrError::Range)?;
            last_name = Some(name_bytes);
        }
        Ok(total_len)
    }

    /// Sets, creates, or replaces an extended attribute on `inode`.
    pub fn setxattr(
        &mut self,
        inode: u64,
        name: &str,
        value: &[u8],
        flags: u32,
    ) -> Result<(), XattrError> {
        validate_flags(flags)?;
        let _ns = validate_name(name, NAME_CAP)?;
        if value.len() > VALUE_CAP {
            return Err(XattrError::ValueTooLong);
        }

        let name_bytes = name.as_bytes();
        if let Some(idx) = self.find_slot(inode, name_bytes) {
            if (flags & XATTR_CREATE) != 0 {
                return Err(XattrError::Exists);
            }
            if let Some(Some(entry)) = self.entries.get_mut(idx) {
                return entry.set_value(value);
            }
            return Err(XattrError::NoData);
        }

        if (flags & XATTR_REPLACE) != 0 {
            return Err(XattrError::NoData);
        }
        if self.inode_attr_count(inode) >= MAX_PER_INODE {
            return Err(XattrError::NoSpace);
        }

        let free_idx = self.find_free_slot().ok_or(XattrError::NoSpace)?;
        let new_entry = XattrEntry::new(inode, name_bytes, value)?;
        if let Some(slot) = self.entries.get_mut(free_idx) {
            *slot = Some(new_entry);
            self.len = self.len.saturating_add(1);
            return Ok(());
        }
        Err(XattrError::NoSpace)
    }

    /// Reads an extended attribute value into `buf`.
    ///
    /// When `buf` is empty, returns the required byte length without copying.
    /// Returns `XattrError::Range` when `buf` is non-empty but smaller than the value.
    pub fn getxattr(&self, inode: u64, name: &str, buf: &mut [u8]) -> Result<usize, XattrError> {
        let _ns = validate_name(name, NAME_CAP)?;
        let idx = self
            .find_slot(inode, name.as_bytes())
            .ok_or(XattrError::NoData)?;
        let entry = self
            .entries
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(XattrError::NoData)?;
        let value = entry.value_bytes();

        if buf.is_empty() {
            return Ok(value.len());
        }
        if buf.len() < value.len() {
            return Err(XattrError::Range);
        }
        let dst = buf.get_mut(..value.len()).ok_or(XattrError::Range)?;
        dst.copy_from_slice(value);
        Ok(value.len())
    }

    /// Writes NUL-separated attribute names for `inode` into `buf` in canonical sorted order.
    ///
    /// When `buf` is empty, returns the total required byte length without writing.
    /// Returns `XattrError::Range` when `buf` is non-empty but smaller than the listing.
    pub fn listxattr(&self, inode: u64, buf: &mut [u8]) -> Result<usize, XattrError> {
        let mut total_len: usize = 0;
        for entry in self.entries.iter().flatten() {
            if entry.inode == inode {
                let with_nul = entry.name_len.checked_add(1).ok_or(XattrError::Range)?;
                total_len = total_len.checked_add(with_nul).ok_or(XattrError::Range)?;
            }
        }

        if buf.is_empty() {
            return Ok(total_len);
        }
        if buf.len() < total_len {
            return Err(XattrError::Range);
        }

        let mut cursor: usize = 0;
        let mut last_name: Option<&[u8]> = None;
        loop {
            let mut next_best: Option<&[u8]> = None;
            for entry in self.entries.iter().flatten() {
                if entry.inode != inode {
                    continue;
                }
                let candidate = entry.name_bytes();
                let after_last = match last_name {
                    None => true,
                    Some(prev) => candidate.cmp(prev) == Ordering::Greater,
                };
                if !after_last {
                    continue;
                }
                let is_better = match next_best {
                    None => true,
                    Some(best) => candidate.cmp(best) == Ordering::Less,
                };
                if is_better {
                    next_best = Some(candidate);
                }
            }

            let Some(name_bytes) = next_best else {
                break;
            };
            let end = cursor
                .checked_add(name_bytes.len())
                .ok_or(XattrError::Range)?;
            let name_dst = buf.get_mut(cursor..end).ok_or(XattrError::Range)?;
            name_dst.copy_from_slice(name_bytes);
            if let Some(nul_slot) = buf.get_mut(end) {
                *nul_slot = 0;
            } else {
                return Err(XattrError::Range);
            }
            cursor = end.checked_add(1).ok_or(XattrError::Range)?;
            last_name = Some(name_bytes);
        }

        Ok(total_len)
    }

    /// Removes a single extended attribute from `inode`.
    pub fn removexattr(&mut self, inode: u64, name: &str) -> Result<(), XattrError> {
        let _ns = validate_name(name, NAME_CAP)?;
        let idx = self
            .find_slot(inode, name.as_bytes())
            .ok_or(XattrError::NoData)?;
        if let Some(slot) = self.entries.get_mut(idx) {
            *slot = None;
            self.len = self.len.saturating_sub(1);
            return Ok(());
        }
        Err(XattrError::NoData)
    }

    /// Deletes all extended attributes associated with `inode`, returning the count removed.
    pub fn remove_inode(&mut self, inode: u64) -> usize {
        let mut removed: usize = 0;
        for slot in &mut self.entries {
            let matches = match slot {
                Some(entry) => entry.inode == inode,
                None => false,
            };
            if matches {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    /// Deterministically hashes store state in canonical `(inode, name)` order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);

        let mut last_key: Option<(u64, &[u8])> = None;
        loop {
            let mut next_best: Option<&XattrEntry<NAME_CAP, VALUE_CAP>> = None;
            for entry in self.entries.iter().flatten() {
                let candidate_key = (entry.inode, entry.name_bytes());
                let after_last = match last_key {
                    None => true,
                    Some((prev_ino, prev_name)) => match candidate_key.0.cmp(&prev_ino) {
                        Ordering::Greater => true,
                        Ordering::Equal => candidate_key.1.cmp(prev_name) == Ordering::Greater,
                        Ordering::Less => false,
                    },
                };
                if !after_last {
                    continue;
                }
                let is_better = match next_best {
                    None => true,
                    Some(best) => match candidate_key.0.cmp(&best.inode) {
                        Ordering::Less => true,
                        Ordering::Equal => candidate_key.1.cmp(best.name_bytes()) == Ordering::Less,
                        Ordering::Greater => false,
                    },
                };
                if is_better {
                    next_best = Some(entry);
                }
            }

            let Some(entry) = next_best else {
                break;
            };
            hasher.write_u64(entry.inode);
            hasher.write_u64(entry.name_len as u64);
            hasher.write_bytes(entry.name_bytes());
            hasher.write_u64(entry.value_len as u64);
            hasher.write_bytes(entry.value_bytes());
            last_key = Some((entry.inode, entry.name_bytes()));
        }
    }
}
