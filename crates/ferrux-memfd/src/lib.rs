// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity `memfd_create(2)` and file sealing subsystem
//! for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`Memfd`]: fixed-capacity inline memory-backed file supporting `read`,
//!   `write`, `truncate`, active writable mapping tracking, and Linux file
//!   sealing (`F_GET_SEALS` / `F_ADD_SEALS`).
//! - [`MemfdTable`]: bounded generational [`Arena`] table of open memfds.
//! - Creation flags: [`MFD_CLOEXEC`], [`MFD_ALLOW_SEALING`],
//!   [`MFD_NOEXEC_SEAL`], [`MFD_EXEC`].
//! - Seals: [`F_SEAL_SEAL`], [`F_SEAL_SHRINK`], [`F_SEAL_GROW`],
//!   [`F_SEAL_WRITE`], [`F_SEAL_FUTURE_WRITE`].
//! - Deterministic `hash_state` and `verify_invariants` helpers.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use ferrux_types::{Arena, DeterministicHasher, Errno, GenId, LogicalTick, Pid};

/// Maximum byte length of a `memfd_create` name.
pub const MEMFD_MAX_NAME_LEN: usize = 64;
/// Default inline backing buffer capacity in bytes per [`Memfd`].
pub const MEMFD_DEFAULT_CAPACITY: usize = 4096;
/// Default maximum number of concurrent memfds in [`MemfdTable`].
pub const MEMFD_MAX_COUNT: usize = 16;

/// Close-on-exec flag (`MFD_CLOEXEC`).
pub const MFD_CLOEXEC: u32 = 0x0001;
/// Allow sealing operations via `F_ADD_SEALS` (`MFD_ALLOW_SEALING`).
pub const MFD_ALLOW_SEALING: u32 = 0x0002;
/// Create non-executable memfd with exec sealing semantics (`MFD_NOEXEC_SEAL`).
pub const MFD_NOEXEC_SEAL: u32 = 0x0008;
/// Create executable memfd (`MFD_EXEC`).
pub const MFD_EXEC: u32 = 0x0010;

const KNOWN_MFD_FLAGS: u32 = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC;

/// Prevent any further seals from being added (`F_SEAL_SEAL`).
pub const F_SEAL_SEAL: u32 = 0x0001;
/// Prevent shrinking the file size via `truncate` (`F_SEAL_SHRINK`).
pub const F_SEAL_SHRINK: u32 = 0x0002;
/// Prevent growing the file size via `truncate` or `write` (`F_SEAL_GROW`).
pub const F_SEAL_GROW: u32 = 0x0004;
/// Prevent writes and fail with `EBUSY` if writable mappings exist (`F_SEAL_WRITE`).
pub const F_SEAL_WRITE: u32 = 0x0008;
/// Prevent future writes and new writable mappings even while mapped (`F_SEAL_FUTURE_WRITE`).
pub const F_SEAL_FUTURE_WRITE: u32 = 0x0010;

const KNOWN_SEALS: u32 =
    F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;

/// Validated `memfd_create(2)` flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MemfdFlags {
    /// `MFD_CLOEXEC`: close descriptor on `execve`.
    pub cloexec: bool,
    /// `MFD_ALLOW_SEALING`: enable `F_ADD_SEALS`.
    pub allow_sealing: bool,
    /// `MFD_NOEXEC_SEAL`: mark non-executable.
    pub noexec_seal: bool,
    /// `MFD_EXEC`: mark executable.
    pub exec: bool,
}

impl MemfdFlags {
    /// Decodes a raw `MFD_*` bitmask, rejecting unknown flags and mutually
    /// exclusive `MFD_NOEXEC_SEAL | MFD_EXEC`.
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !KNOWN_MFD_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        let noexec_seal = (raw & MFD_NOEXEC_SEAL) != 0;
        let exec = (raw & MFD_EXEC) != 0;
        if noexec_seal && exec {
            return Err(Errno::Einval);
        }
        Ok(Self {
            cloexec: (raw & MFD_CLOEXEC) != 0,
            allow_sealing: (raw & MFD_ALLOW_SEALING) != 0,
            noexec_seal,
            exec,
        })
    }

    /// Re-encodes flags into a raw `MFD_*` bitmask.
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        let mut raw = 0u32;
        if self.cloexec {
            raw |= MFD_CLOEXEC;
        }
        if self.allow_sealing {
            raw |= MFD_ALLOW_SEALING;
        }
        if self.noexec_seal {
            raw |= MFD_NOEXEC_SEAL;
        }
        if self.exec {
            raw |= MFD_EXEC;
        }
        raw
    }
}

/// Fixed-capacity, validated `memfd_create` name (non-empty, no NUL bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MemfdName {
    bytes: [u8; MEMFD_MAX_NAME_LEN],
    len: usize,
}

impl PartialOrd for MemfdName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MemfdName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl MemfdName {
    /// Validates and constructs a [`MemfdName`] from raw bytes.
    pub fn new(name: &[u8]) -> Result<Self, Errno> {
        if name.is_empty() || name.len() > MEMFD_MAX_NAME_LEN {
            return Err(Errno::Einval);
        }
        let mut bytes = [0u8; MEMFD_MAX_NAME_LEN];
        for (idx, &b) in name.iter().enumerate() {
            if b == 0 {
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

    /// Verifies name length and zeroed trailing bytes.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.len == 0 || self.len > MEMFD_MAX_NAME_LEN {
            return false;
        }
        for (idx, &b) in self.bytes.iter().enumerate() {
            if idx < self.len {
                if b == 0 {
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

/// Deterministic, fixed-capacity anonymous memory file with Linux sealing semantics.
#[derive(Debug, Clone)]
pub struct Memfd<const CAP: usize = MEMFD_DEFAULT_CAPACITY> {
    name: MemfdName,
    flags: MemfdFlags,
    seals: u32,
    data: [u8; CAP],
    size: usize,
    writable_mappings: usize,
    owner: Pid,
    created_at: LogicalTick,
}

impl<const CAP: usize> Memfd<CAP> {
    /// Creates a new anonymous memory file matching `memfd_create(2)`.
    pub fn memfd_create(
        name: &[u8],
        raw_flags: u32,
        owner: Pid,
        tick: LogicalTick,
    ) -> Result<Self, Errno> {
        let parsed_name = MemfdName::new(name)?;
        let flags = MemfdFlags::from_raw(raw_flags)?;
        Ok(Self {
            name: parsed_name,
            flags,
            seals: 0,
            data: [0u8; CAP],
            size: 0,
            writable_mappings: 0,
            owner,
            created_at: tick,
        })
    }

    /// Returns the memfd's validated name.
    #[must_use]
    pub const fn name(&self) -> &MemfdName {
        &self.name
    }

    /// Returns the creation flags.
    #[must_use]
    pub const fn flags(&self) -> MemfdFlags {
        self.flags
    }

    /// Returns the current logical file size in bytes.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Returns the fixed inline backing buffer capacity in bytes.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        CAP
    }

    /// Returns the active writable mapping count.
    #[must_use]
    pub const fn writable_mapping_count(&self) -> usize {
        self.writable_mappings
    }

    /// Returns the active seal bitmask (`F_GET_SEALS`).
    #[must_use]
    pub const fn f_get_seals(&self) -> u32 {
        self.seals
    }

    /// Adds seals to the file (`F_ADD_SEALS`), returning the updated seal bitmask.
    ///
    /// Returns:
    /// - [`Errno::Einval`] if `seals` contains unknown bits.
    /// - [`Errno::Eperm`] if `MFD_ALLOW_SEALING` was not set or `F_SEAL_SEAL` is already active.
    /// - [`Errno::Ebusy`] if adding `F_SEAL_WRITE` while active writable mappings exist.
    pub fn f_add_seals(&mut self, seals: u32) -> Result<u32, Errno> {
        if (seals & !KNOWN_SEALS) != 0 {
            return Err(Errno::Einval);
        }
        if !self.flags.allow_sealing || (self.seals & F_SEAL_SEAL) != 0 {
            return Err(Errno::Eperm);
        }
        let adding_write_seal = (seals & F_SEAL_WRITE) != 0 && (self.seals & F_SEAL_WRITE) == 0;
        if adding_write_seal && self.writable_mappings > 0 {
            return Err(Errno::Ebusy);
        }
        self.seals |= seals;
        Ok(self.seals)
    }

    /// Registers a new active writable mapping (e.g. `mmap(PROT_WRITE, MAP_SHARED)`).
    ///
    /// Fails with [`Errno::Eperm`] if `F_SEAL_WRITE` or `F_SEAL_FUTURE_WRITE` is set.
    pub fn map_writable(&mut self) -> Result<usize, Errno> {
        if (self.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
            return Err(Errno::Eperm);
        }
        self.writable_mappings = self.writable_mappings.checked_add(1).ok_or(Errno::Enomem)?;
        Ok(self.writable_mappings)
    }

    /// Releases an active writable mapping.
    pub fn unmap_writable(&mut self) -> Result<usize, Errno> {
        self.writable_mappings = self.writable_mappings.checked_sub(1).ok_or(Errno::Einval)?;
        Ok(self.writable_mappings)
    }

    /// Reads bytes starting at `offset` into `dst`, returning the number of bytes copied.
    pub fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, Errno> {
        if offset >= self.size || dst.is_empty() {
            return Ok(0);
        }
        let available = self.data.get(offset..self.size).ok_or(Errno::Einval)?;
        let mut copied = 0usize;
        for (out, &src) in dst.iter_mut().zip(available.iter()) {
            *out = src;
            copied = copied.saturating_add(1);
        }
        Ok(copied)
    }

    /// Writes `src` starting at `offset`, extending `size` if unsealed and within capacity.
    ///
    /// Returns:
    /// - [`Errno::Eperm`] if `F_SEAL_WRITE` or `F_SEAL_FUTURE_WRITE` is set.
    /// - [`Errno::Eperm`] if the write would extend past `size` and `F_SEAL_GROW` is set.
    /// - [`Errno::Enospc`] if `offset + src.len()` exceeds `CAP`.
    pub fn write(&mut self, offset: usize, src: &[u8]) -> Result<usize, Errno> {
        if (self.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
            return Err(Errno::Eperm);
        }
        let end = offset.checked_add(src.len()).ok_or(Errno::Enospc)?;
        if end > self.size && (self.seals & F_SEAL_GROW) != 0 {
            return Err(Errno::Eperm);
        }
        if end > CAP {
            return Err(Errno::Enospc);
        }
        let target = self.data.get_mut(offset..end).ok_or(Errno::Enospc)?;
        for (dst, &b) in target.iter_mut().zip(src.iter()) {
            *dst = b;
        }
        if end > self.size {
            self.size = end;
        }
        Ok(src.len())
    }

    /// Resizes the file to `new_size`, enforcing `F_SEAL_SHRINK` and `F_SEAL_GROW`.
    ///
    /// Shrinking zeroes the truncated tail so stale bytes never leak on later growth.
    pub fn truncate(&mut self, new_size: usize) -> Result<(), Errno> {
        if new_size < self.size && (self.seals & F_SEAL_SHRINK) != 0 {
            return Err(Errno::Eperm);
        }
        if new_size > self.size && (self.seals & F_SEAL_GROW) != 0 {
            return Err(Errno::Eperm);
        }
        if new_size > CAP {
            return Err(Errno::Enospc);
        }
        if new_size < self.size
            && let Some(tail) = self.data.get_mut(new_size..self.size)
        {
            for b in tail.iter_mut() {
                *b = 0;
            }
        }
        self.size = new_size;
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the memfd's full state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_into(&mut hasher);
        hasher.finish()
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        self.name.hash_into(hasher);
        hasher.write_u32(self.flags.to_raw());
        hasher.write_u32(self.seals);
        hasher.write_u64(u64::try_from(self.size).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.writable_mappings).unwrap_or(0));
        hasher.write_u32(self.owner.0);
        hasher.write_u64(self.created_at.0);
        hasher.write_bytes(self.data.get(..self.size).unwrap_or(&[]));
    }

    /// Verifies structural bounds, known seals, and zeroed trailing buffer bytes.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if !self.name.verify_invariants() {
            return false;
        }
        if self.size > CAP {
            return false;
        }
        if (self.seals & !KNOWN_SEALS) != 0 {
            return false;
        }
        if self.flags.noexec_seal && self.flags.exec {
            return false;
        }
        if let Some(tail) = self.data.get(self.size..) {
            for &b in tail.iter() {
                if b != 0 {
                    return false;
                }
            }
        }
        true
    }
}

/// Generational handle identifying an open [`Memfd`] inside a [`MemfdTable`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemfdId<const CAP: usize = MEMFD_DEFAULT_CAPACITY>(GenId<Memfd<CAP>>);

/// Fixed-capacity generational table of anonymous [`Memfd`] objects.
#[derive(Debug)]
pub struct MemfdTable<
    const MAX_FDS: usize = MEMFD_MAX_COUNT,
    const CAP: usize = MEMFD_DEFAULT_CAPACITY,
> {
    fds: Arena<Memfd<CAP>, MAX_FDS>,
}

impl<const MAX_FDS: usize, const CAP: usize> Default for MemfdTable<MAX_FDS, CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_FDS: usize, const CAP: usize> MemfdTable<MAX_FDS, CAP> {
    /// Creates an empty [`MemfdTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self { fds: Arena::new() }
    }

    /// Returns the number of currently open memfds.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.fds.len()
    }

    /// Returns `true` if no memfds are currently allocated.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.fds.is_empty()
    }

    /// Allocates a new memfd matching `memfd_create(2)`.
    pub fn memfd_create(
        &mut self,
        name: &[u8],
        raw_flags: u32,
        owner: Pid,
        tick: LogicalTick,
    ) -> Result<MemfdId<CAP>, Errno> {
        let mfd = Memfd::memfd_create(name, raw_flags, owner, tick)?;
        self.fds.insert(mfd).map(MemfdId)
    }

    /// Closes and reclaims an open memfd handle.
    pub fn close(&mut self, id: MemfdId<CAP>) -> Result<(), Errno> {
        let _ = self.fds.remove(id.0).ok_or(Errno::Ebadf)?;
        Ok(())
    }

    /// Reads the seal mask (`F_GET_SEALS`) for `id`.
    pub fn f_get_seals(&self, id: MemfdId<CAP>) -> Result<u32, Errno> {
        Ok(self.fds.get(id.0).ok_or(Errno::Ebadf)?.f_get_seals())
    }

    /// Adds seals (`F_ADD_SEALS`) to `id`.
    pub fn f_add_seals(&mut self, id: MemfdId<CAP>, seals: u32) -> Result<u32, Errno> {
        self.fds
            .get_mut(id.0)
            .ok_or(Errno::Ebadf)?
            .f_add_seals(seals)
    }

    /// Registers a writable mapping against `id`.
    pub fn map_writable(&mut self, id: MemfdId<CAP>) -> Result<usize, Errno> {
        self.fds.get_mut(id.0).ok_or(Errno::Ebadf)?.map_writable()
    }

    /// Unregisters a writable mapping against `id`.
    pub fn unmap_writable(&mut self, id: MemfdId<CAP>) -> Result<usize, Errno> {
        self.fds.get_mut(id.0).ok_or(Errno::Ebadf)?.unmap_writable()
    }

    /// Reads from `id` starting at `offset` into `dst`.
    pub fn read(&self, id: MemfdId<CAP>, offset: usize, dst: &mut [u8]) -> Result<usize, Errno> {
        self.fds.get(id.0).ok_or(Errno::Ebadf)?.read(offset, dst)
    }

    /// Writes `src` into `id` starting at `offset`.
    pub fn write(&mut self, id: MemfdId<CAP>, offset: usize, src: &[u8]) -> Result<usize, Errno> {
        self.fds
            .get_mut(id.0)
            .ok_or(Errno::Ebadf)?
            .write(offset, src)
    }

    /// Truncates `id` to `new_size`.
    pub fn truncate(&mut self, id: MemfdId<CAP>, new_size: usize) -> Result<(), Errno> {
        self.fds
            .get_mut(id.0)
            .ok_or(Errno::Ebadf)?
            .truncate(new_size)
    }

    /// Computes a deterministic 64-bit FNV-1a digest over all open memfds.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(u64::try_from(self.fds.len()).unwrap_or(0));
        for (id, mfd) in self.fds.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            mfd.hash_into(&mut hasher);
        }
        hasher.finish()
    }

    /// Verifies invariants on every live memfd inside the table.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        self.fds.iter().all(|(_, mfd)| mfd.verify_invariants())
    }
}
