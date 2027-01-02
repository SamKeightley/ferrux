//! Deterministic path resolution (`fs/namei.c` fidelity).
//!
//! Provides POSIX `.` / `..` normalization, repeated-slash collapsing, trailing-slash
//! enforcement, symlink resolution with Linux's `MAXSYMLINKS` (40) `ELOOP` cap, and
//! POSIX DAC permission checks (`MAY_READ`, `MAY_WRITE`, `MAY_EXEC`).

use ferrux_types::{Errno, GenId, Gid, Uid};

use crate::{Inode, MAX_PATH_LEN};

/// Linux `MAXSYMLINKS` (`include/linux/namei.h`) maximum symlink expansion depth.
pub const MAX_SYMLINK_DEPTH: usize = 40;

/// POSIX symlink file type bit (`S_IFLNK`).
pub const S_IFLNK: u32 = 0o120_000;

/// Lookup behavior flags matching Linux `fs/namei.c` `LOOKUP_*` semantics.
pub const LOOKUP_FOLLOW: u32 = 0x01;
pub const LOOKUP_DIRECTORY: u32 = 0x02;
pub const LOOKUP_NOFOLLOW: u32 = 0x04;

/// POSIX DAC permission request bits (`include/linux/fs.h` `MAY_*`).
pub const MAY_EXEC: u8 = 0o1;
pub const MAY_WRITE: u8 = 0o2;
pub const MAY_READ: u8 = 0o4;

/// Crate-local error type for `namei` path resolution, preserving Linux UAPI
/// errnos (`ENAMETOOLONG = 36`, `ELOOP = 40`) not yet declared in `ferrux-types`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum NameiError {
    Enoent = 2,
    Eacces = 13,
    Ebusy = 16,
    Eexist = 17,
    Enotdir = 20,
    Eisdir = 21,
    Einval = 22,
    Enospc = 28,
    Enametoolong = 36,
    Eloop = 40,
}

impl NameiError {
    /// Returns the negative Linux ABI syscall return value (`-errno`).
    #[must_use]
    pub const fn to_kernel_ret(self) -> isize {
        match self {
            Self::Enoent => -2,
            Self::Eacces => -13,
            Self::Ebusy => -16,
            Self::Eexist => -17,
            Self::Enotdir => -20,
            Self::Eisdir => -21,
            Self::Einval => -22,
            Self::Enospc => -28,
            Self::Enametoolong => -36,
            Self::Eloop => -40,
        }
    }

    /// Converts to `ferrux_types::Errno`. `Enametoolong` and `Eloop` map to
    /// `Errno::Einval` until `ferrux-types` adds dedicated variants.
    #[must_use]
    pub const fn into_errno(self) -> Errno {
        match self {
            Self::Enoent => Errno::Enoent,
            Self::Eacces => Errno::Eacces,
            Self::Ebusy => Errno::Ebusy,
            Self::Eexist => Errno::Eexist,
            Self::Enotdir => Errno::Enotdir,
            Self::Eisdir => Errno::Eisdir,
            Self::Einval | Self::Enametoolong | Self::Eloop => Errno::Einval,
            Self::Enospc => Errno::Enospc,
        }
    }
}

/// Process credentials evaluated during POSIX DAC permission checks.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Credentials {
    pub uid: Uid,
    pub gid: Gid,
}

impl Credentials {
    /// Root superuser (`uid=0, gid=0`).
    pub const ROOT: Self = Self {
        uid: Uid(0),
        gid: Gid(0),
    };
}

impl Default for Credentials {
    fn default() -> Self {
        Self::ROOT
    }
}

/// POSIX inode permission metadata (`mode` lower 12 bits + ownership).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct InodePermissions {
    pub mode: u16,
    pub uid: Uid,
    pub gid: Gid,
}

impl InodePermissions {
    #[must_use]
    pub const fn new(mode: u16, uid: Uid, gid: Gid) -> Self {
        Self {
            mode: mode & 0o7777,
            uid,
            gid,
        }
    }

    /// Evaluates whether `creds` satisfies every requested `MAY_*` bit.
    ///
    /// Mirrors Linux `generic_permission()` semantics for single-UID/GID credentials:
    /// - Root (`uid == 0`) bypasses read/write checks and directory traversal (`is_dir`).
    /// - For non-directory execute checks, root still requires at least one `+x` bit.
    /// - Non-root checks owner triad if `uid == inode.uid`, else group triad if
    ///   `gid == inode.gid`, else other triad.
    #[must_use]
    pub const fn allows(&self, creds: &Credentials, requested: u8, is_dir: bool) -> bool {
        let req = requested & 0o7;
        if req == 0 {
            return true;
        }
        if creds.uid.0 == 0 {
            if (req & MAY_EXEC) != 0 && !is_dir {
                return (self.mode & 0o111) != 0;
            }
            return true;
        }
        let triad = if creds.uid.0 == self.uid.0 {
            ((self.mode >> 6) & 0o7) as u8
        } else if creds.gid.0 == self.gid.0 {
            ((self.mode >> 3) & 0o7) as u8
        } else {
            (self.mode & 0o7) as u8
        };
        (triad & req) == req
    }
}

/// Canonical root-anchored path produced by [`normalize_path`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NormalizedPath {
    pub buf: [u8; MAX_PATH_LEN],
    pub len: usize,
    /// `true` when the raw input ended with `/` (including `"/"` itself or `"dir/"`).
    pub trailing_slash: bool,
}

impl NormalizedPath {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

/// Outcome of a `VfsState::lookup_path*` call.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct LookupResult {
    pub inode: GenId<Inode>,
    pub resolved_path: [u8; MAX_PATH_LEN],
    pub resolved_len: usize,
    pub from_dcache: bool,
}

impl LookupResult {
    #[must_use]
    pub fn resolved_bytes(&self) -> &[u8] {
        self.resolved_path.get(..self.resolved_len).unwrap_or(&[])
    }
}

/// Normalizes `raw` against `cwd` with POSIX `.` / `..` resolution, repeated-slash
/// collapsing, root clamping, and trailing-slash detection.
pub fn normalize_path(raw: &[u8], cwd: &[u8]) -> Result<NormalizedPath, NameiError> {
    if raw.is_empty() {
        return Err(NameiError::Enoent);
    }
    if raw.contains(&0) || cwd.contains(&0) {
        return Err(NameiError::Einval);
    }

    let trailing_slash = raw.last() == Some(&b'/');
    let mut buf = [0u8; MAX_PATH_LEN];
    let mut len = 0usize;

    // Seed with normalized cwd for relative paths.
    if raw.first() != Some(&b'/') {
        let base = if cwd.is_empty() { b"/".as_slice() } else { cwd };
        append_components(base, &mut buf, &mut len)?;
    }

    append_components(raw, &mut buf, &mut len)?;

    if len == 0 {
        if let Some(slot) = buf.get_mut(0) {
            *slot = b'/';
        }
        len = 1;
    }

    Ok(NormalizedPath {
        buf,
        len,
        trailing_slash,
    })
}

/// Appends path components from `input` onto canonical root-anchored buffer `buf[..len]`.
fn append_components(
    input: &[u8],
    buf: &mut [u8; MAX_PATH_LEN],
    len: &mut usize,
) -> Result<(), NameiError> {
    let mut idx = 0usize;
    while idx < input.len() {
        // Skip consecutive slashes.
        while idx < input.len() && input.get(idx) == Some(&b'/') {
            idx = idx.saturating_add(1);
        }
        if idx >= input.len() {
            break;
        }
        let start = idx;
        while idx < input.len() && input.get(idx) != Some(&b'/') {
            idx = idx.saturating_add(1);
        }
        let comp = input.get(start..idx).unwrap_or(&[]);
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            pop_last_component(buf, len);
            continue;
        }
        // Push "/<comp>".
        let needed = len
            .checked_add(1)
            .and_then(|v| v.checked_add(comp.len()))
            .ok_or(NameiError::Enametoolong)?;
        if needed > MAX_PATH_LEN {
            return Err(NameiError::Enametoolong);
        }
        if let Some(slash) = buf.get_mut(*len) {
            *slash = b'/';
        }
        let dest_start = len.saturating_add(1);
        if let Some(dst) = buf.get_mut(dest_start..needed) {
            dst.copy_from_slice(comp);
        } else {
            return Err(NameiError::Enametoolong);
        }
        *len = needed;
    }
    Ok(())
}

/// Pops the final `/component` from `buf[..len]`, clamping at root (`len == 0` -> `/`).
fn pop_last_component(buf: &mut [u8; MAX_PATH_LEN], len: &mut usize) {
    if *len == 0 {
        return;
    }
    let slice = buf.get(..*len).unwrap_or(&[]);
    let mut new_len = 0usize;
    for (i, &b) in slice.iter().enumerate() {
        if b == b'/' {
            new_len = i;
        }
    }
    *len = new_len;
}

/// Returns the parent directory slice of a normalized root-anchored path.
#[must_use]
pub fn parent_dir(path: &[u8]) -> &[u8] {
    if path.is_empty() || path == b"/" {
        return b"/";
    }
    let mut last_slash = 0usize;
    for (i, &b) in path.iter().enumerate() {
        if b == b'/' {
            last_slash = i;
        }
    }
    if last_slash == 0 {
        b"/"
    } else {
        path.get(..last_slash).unwrap_or(b"/")
    }
}
