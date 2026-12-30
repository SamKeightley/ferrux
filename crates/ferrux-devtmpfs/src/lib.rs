// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity `/dev` device node table (`devtmpfs`) for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - Standard built-in character devices (`null`, `zero`, `full`, `random`,
//!   `urandom`, `tty`, `ptmx`, `console`, `kmsg`) with canonical Linux
//!   major/minor numbers.
//! - [`DevTmpFs::mknod`], [`DevTmpFs::unlink`], [`DevTmpFs::lookup`],
//!   [`DevTmpFs::list`], and [`DevTmpFs::stat`].
//! - Built-in read/write behavior for `/dev/null` (discard / EOF), `/dev/zero`
//!   (zero-fill / discard), and `/dev/full` (`ENOSPC` on write, zero-fill on read).
//! - Deterministic [`DevTmpFs::hash_state`] and [`DevTmpFs::verify_invariants`]
//!   helpers for deterministic simulation testing (DST).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

/// Maximum byte length of a `/dev` entry name.
pub const DEV_MAX_NAME_LEN: usize = 32;
/// Maximum number of concurrent device nodes in [`DevTmpFs`].
pub const DEV_MAX_NODES: usize = 64;
/// Permission mode bitmask (`rwxrwxrwx`).
pub const DEV_MODE_MASK: u16 = 0o777;

/// Canonical Linux memory character device major (`null`, `zero`, `full`, `random`, `urandom`, `kmsg`).
pub const MEM_MAJOR: u32 = 1;
/// Canonical Linux TTY character device major (`tty`, `console`, `ptmx`).
pub const TTYAUX_MAJOR: u32 = 5;

/// Canonical device numbers (`major:minor`).
pub const DEV_NULL: DevNum = DevNum::new(MEM_MAJOR, 3);
pub const DEV_ZERO: DevNum = DevNum::new(MEM_MAJOR, 5);
pub const DEV_FULL: DevNum = DevNum::new(MEM_MAJOR, 7);
pub const DEV_RANDOM: DevNum = DevNum::new(MEM_MAJOR, 8);
pub const DEV_URANDOM: DevNum = DevNum::new(MEM_MAJOR, 9);
pub const DEV_KMSG: DevNum = DevNum::new(MEM_MAJOR, 11);
pub const DEV_TTY: DevNum = DevNum::new(TTYAUX_MAJOR, 0);
pub const DEV_CONSOLE: DevNum = DevNum::new(TTYAUX_MAJOR, 1);
pub const DEV_PTMX: DevNum = DevNum::new(TTYAUX_MAJOR, 2);

/// Device node class (character vs. block).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum DevKind {
    Char,
    Block,
}

impl DevKind {
    const fn tag(self) -> u32 {
        match self {
            Self::Char => 1,
            Self::Block => 2,
        }
    }
}

/// Linux device number pair (`major:minor`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DevNum {
    pub major: u32,
    pub minor: u32,
}

impl DevNum {
    /// Constructs a new `(major, minor)` device number.
    #[must_use]
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }

    /// Encodes `(major, minor)` using the standard Linux `dev_t` bit layout.
    #[must_use]
    pub const fn encode_linux(self) -> u64 {
        let maj = self.major as u64;
        let min = self.minor as u64;
        (min & 0xff)
            | ((maj & 0xfff) << 8)
            | ((min & !0xff) << 12)
            | ((maj & !0xfff) << 32)
    }

    fn hash_into(self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.major);
        hasher.write_u32(self.minor);
    }
}

/// Validated fixed-capacity `/dev` entry name (non-empty, no `/` or NUL bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DevName {
    bytes: [u8; DEV_MAX_NAME_LEN],
    len: usize,
}

impl PartialOrd for DevName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DevName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl DevName {
    /// Validates and constructs a [`DevName`] from raw bytes.
    pub fn new(name: &[u8]) -> Result<Self, Errno> {
        if name.is_empty() || name.len() > DEV_MAX_NAME_LEN {
            return Err(Errno::Einval);
        }
        let mut bytes = [0u8; DEV_MAX_NAME_LEN];
        for (idx, &b) in name.iter().enumerate() {
            if b == 0 || b == b'/' {
                return Err(Errno::Einval);
            }
            let slot = bytes.get_mut(idx).ok_or(Errno::Einval)?;
            *slot = b;
        }
        Ok(Self {
            bytes,
            len: name.len(),
        })
    }

    /// Returns the valid name prefix as a byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    /// Returns `true` if `len` is valid, bytes contain no NUL/`/`, and tail bytes are zero.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.len == 0 || self.len > DEV_MAX_NAME_LEN {
            return false;
        }
        for (idx, &b) in self.bytes.iter().enumerate() {
            if idx < self.len {
                if b == 0 || b == b'/' {
                    return false;
                }
            } else if b != 0 {
                return false;
            }
        }
        true
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        hasher.write_bytes(self.as_bytes());
    }
}

/// Metadata snapshot for a `/dev` device node.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DevStat {
    pub id: u64,
    pub kind: DevKind,
    pub rdev: DevNum,
    pub mode: u16,
    pub builtin: bool,
    pub ctime: LogicalTick,
    pub mtime: LogicalTick,
}

/// Single entry inside [`DevTmpFs`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DevNode {
    pub id: u64,
    pub name: DevName,
    pub kind: DevKind,
    pub rdev: DevNum,
    pub mode: u16,
    pub builtin: bool,
    pub ctime: LogicalTick,
    pub mtime: LogicalTick,
}

impl DevNode {
    /// Returns a [`DevStat`] snapshot for this node.
    #[must_use]
    pub const fn to_stat(&self) -> DevStat {
        DevStat {
            id: self.id,
            kind: self.kind,
            rdev: self.rdev,
            mode: self.mode,
            builtin: self.builtin,
            ctime: self.ctime,
            mtime: self.mtime,
        }
    }

    fn verify_invariants(&self) -> bool {
        self.id > 0 && (self.mode & !DEV_MODE_MASK) == 0 && self.name.verify_invariants()
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.id);
        self.name.hash_into(hasher);
        hasher.write_u32(self.kind.tag());
        self.rdev.hash_into(hasher);
        hasher.write_u32(u32::from(self.mode));
        hasher.write_u32(u32::from(self.builtin));
        hasher.write_u64(self.ctime.0);
        hasher.write_u64(self.mtime.0);
    }
}

const BUILTIN_DEVICES: [(&[u8], DevNum, u16); 9] = [
    (b"null", DEV_NULL, 0o666),
    (b"zero", DEV_ZERO, 0o666),
    (b"full", DEV_FULL, 0o666),
    (b"random", DEV_RANDOM, 0o666),
    (b"urandom", DEV_URANDOM, 0o666),
    (b"tty", DEV_TTY, 0o666),
    (b"ptmx", DEV_PTMX, 0o666),
    (b"console", DEV_CONSOLE, 0o600),
    (b"kmsg", DEV_KMSG, 0o644),
];

/// Deterministic fixed-capacity `/dev` device node table (`devtmpfs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevTmpFs {
    next_id: u64,
    slots: [Option<DevNode>; DEV_MAX_NODES],
}

impl Default for DevTmpFs {
    fn default() -> Self {
        Self::new(LogicalTick(0))
    }
}

impl DevTmpFs {
    /// Creates a new [`DevTmpFs`] populated with the standard built-in character devices.
    #[must_use]
    pub fn new(now: LogicalTick) -> Self {
        let mut fs = Self {
            next_id: 1,
            slots: [None; DEV_MAX_NODES],
        };
        for (name, rdev, mode) in BUILTIN_DEVICES {
            let _ = fs.insert_node(name, DevKind::Char, rdev, mode, true, now);
        }
        fs
    }

    fn insert_node(
        &mut self,
        name: &[u8],
        kind: DevKind,
        rdev: DevNum,
        mode: u16,
        builtin: bool,
        now: LogicalTick,
    ) -> Result<u64, Errno> {
        let validated = DevName::new(name)?;
        if self.find_slot(&validated).is_some() {
            return Err(Errno::Eexist);
        }
        let mut free_idx = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.is_none() {
                free_idx = Some(idx);
                break;
            }
        }
        let idx = free_idx.ok_or(Errno::Enospc)?;
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(Errno::Enospc)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Enospc)?;
        *slot = Some(DevNode {
            id,
            name: validated,
            kind,
            rdev,
            mode: mode & DEV_MODE_MASK,
            builtin,
            ctime: now,
            mtime: now,
        });
        Ok(id)
    }

    fn find_slot(&self, target: &DevName) -> Option<usize> {
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(node) = slot
                && node.name == *target
            {
                return Some(idx);
            }
        }
        None
    }

    /// Creates a new custom device node inside `/dev`.
    pub fn mknod(
        &mut self,
        name: &[u8],
        kind: DevKind,
        rdev: DevNum,
        mode: u16,
        now: LogicalTick,
    ) -> Result<u64, Errno> {
        self.insert_node(name, kind, rdev, mode, false, now)
    }

    /// Removes a custom device node. Built-in nodes return [`Errno::Eperm`].
    pub fn unlink(&mut self, name: &[u8]) -> Result<(), Errno> {
        let validated = DevName::new(name)?;
        let idx = self.find_slot(&validated).ok_or(Errno::Enoent)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Enoent)?;
        if let Some(node) = slot
            && node.builtin
        {
            return Err(Errno::Eperm);
        }
        *slot = None;
        Ok(())
    }

    /// Looks up a device node by bare name (e.g. `b"null"`).
    pub fn lookup(&self, name: &[u8]) -> Result<&DevNode, Errno> {
        let validated = DevName::new(name)?;
        let idx = self.find_slot(&validated).ok_or(Errno::Enoent)?;
        self.slots
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)
    }

    /// Returns metadata for the named device node.
    pub fn stat(&self, name: &[u8]) -> Result<DevStat, Errno> {
        self.lookup(name).map(DevNode::to_stat)
    }

    /// Copies active device nodes into `out` and returns the number written.
    pub fn list(&self, out: &mut [DevNode]) -> usize {
        let mut written: usize = 0;
        for node in self.slots.iter().filter_map(Option::as_ref) {
            if let Some(dst) = out.get_mut(written) {
                *dst = *node;
                written = written.saturating_add(1);
            } else {
                break;
            }
        }
        written
    }

    /// Returns the number of currently registered device nodes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no device nodes are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads from a built-in device (`/dev/null`, `/dev/zero`, `/dev/full`).
    pub fn read(&self, name: &[u8], out: &mut [u8]) -> Result<usize, Errno> {
        let node = self.lookup(name)?;
        if node.kind != DevKind::Char {
            return Err(Errno::Enodev);
        }
        match node.rdev {
            DEV_NULL => Ok(0),
            DEV_ZERO | DEV_FULL => {
                out.fill(0);
                Ok(out.len())
            }
            _ => Err(Errno::Enodev),
        }
    }

    /// Writes to a built-in device (`/dev/null`, `/dev/zero`, `/dev/full`).
    pub fn write(&mut self, name: &[u8], data: &[u8], now: LogicalTick) -> Result<usize, Errno> {
        let validated = DevName::new(name)?;
        let idx = self.find_slot(&validated).ok_or(Errno::Enoent)?;
        let node = self
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        if node.kind != DevKind::Char {
            return Err(Errno::Enodev);
        }
        match node.rdev {
            DEV_NULL | DEV_ZERO => {
                node.mtime = now;
                Ok(data.len())
            }
            DEV_FULL => Err(Errno::Enospc),
            _ => Err(Errno::Enodev),
        }
    }

    /// Verifies invariants across all active device nodes.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.next_id == 0 {
            return false;
        }
        for (i, slot_i) in self.slots.iter().enumerate() {
            if let Some(a) = slot_i {
                if !a.verify_invariants() || a.id >= self.next_id {
                    return false;
                }
                for (j, slot_j) in self.slots.iter().enumerate() {
                    if i != j
                        && let Some(b) = slot_j
                        && (a.id == b.id || a.name == b.name)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Computes a deterministic 64-bit FNV-1a state digest of the device table.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.next_id);
        for slot in &self.slots {
            match slot {
                None => hasher.write_u32(0),
                Some(node) => {
                    hasher.write_u32(1);
                    node.hash_into(&mut hasher);
                }
            }
        }
        hasher.finish()
    }
}
