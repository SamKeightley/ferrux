// SPDX-License-Identifier: GPL-2.0-only

//! Auxiliary vector (`AT_*`) constants and `no_std` builder types.

use ferrux_types::{Errno, PAGE_SIZE, VirtAddr};

use crate::load::Elf64Image;

/// `AT_NULL` end of auxiliary vector.
pub const AT_NULL: u64 = 0;
/// `AT_PHDR` virtual address of program headers for the executable.
pub const AT_PHDR: u64 = 3;
/// `AT_PHENT` size of one program header entry.
pub const AT_PHENT: u64 = 4;
/// `AT_PHNUM` number of program headers.
pub const AT_PHNUM: u64 = 5;
/// `AT_PAGESZ` system page size in bytes.
pub const AT_PAGESZ: u64 = 6;
/// `AT_BASE` base address of the interpreter (0 if static).
pub const AT_BASE: u64 = 7;
/// `AT_FLAGS` architecture flags.
pub const AT_FLAGS: u64 = 8;
/// `AT_ENTRY` entry point of the executable.
pub const AT_ENTRY: u64 = 9;
/// `AT_UID` real user ID.
pub const AT_UID: u64 = 11;
/// `AT_EUID` effective user ID.
pub const AT_EUID: u64 = 12;
/// `AT_GID` real group ID.
pub const AT_GID: u64 = 13;
/// `AT_EGID` effective group ID.
pub const AT_EGID: u64 = 14;
/// `AT_SECURE` secure mode boolean (0 or 1).
pub const AT_SECURE: u64 = 23;
/// `AT_RANDOM` address of 16 random bytes.
pub const AT_RANDOM: u64 = 25;
/// `AT_EXECFN` address of the executable filename string.
pub const AT_EXECFN: u64 = 31;

/// Maximum number of entries (including terminating `AT_NULL`) in an [`AuxvBuilder`].
pub const MAX_AUXV_ENTRIES: usize = 32;

/// Single Linux ELF auxiliary vector (`Elf64_auxv_t`) entry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuxvEntry {
    pub key: u64,
    pub val: u64,
}

impl AuxvEntry {
    /// Creates a new auxiliary vector entry.
    #[must_use]
    pub const fn new(key: u64, val: u64) -> Self {
        Self { key, val }
    }

    /// Returns the terminating `AT_NULL` entry.
    #[must_use]
    pub const fn null() -> Self {
        Self {
            key: AT_NULL,
            val: 0,
        }
    }
}

/// Runtime parameters supplied when building an auxiliary vector for an [`Elf64Image`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuxvContext {
    pub load_bias: u64,
    pub interp_base: Option<VirtAddr>,
    pub page_size: u64,
    pub random_addr: Option<VirtAddr>,
    pub execfn_addr: Option<VirtAddr>,
    pub uid: u64,
    pub euid: u64,
    pub gid: u64,
    pub egid: u64,
    pub secure: bool,
}

impl Default for AuxvContext {
    fn default() -> Self {
        Self {
            load_bias: 0,
            interp_base: None,
            page_size: PAGE_SIZE,
            random_addr: None,
            execfn_addr: None,
            uid: 0,
            euid: 0,
            gid: 0,
            egid: 0,
            secure: false,
        }
    }
}

/// Fixed-capacity, `no_std` builder for deterministic ELF64 auxiliary vectors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuxvBuilder {
    entries: [AuxvEntry; MAX_AUXV_ENTRIES],
    len: usize,
}

impl Default for AuxvBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl AuxvBuilder {
    /// Creates an empty [`AuxvBuilder`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [AuxvEntry::null(); MAX_AUXV_ENTRIES],
            len: 0,
        }
    }

    /// Appends an entry, reserving one slot for the terminating `AT_NULL` entry.
    pub fn push(&mut self, key: u64, val: u64) -> Result<&mut Self, Errno> {
        let limit = if key == AT_NULL {
            MAX_AUXV_ENTRIES
        } else {
            MAX_AUXV_ENTRIES.saturating_sub(1)
        };
        if self.len >= limit {
            return Err(Errno::E2big);
        }
        let slot = self.entries.get_mut(self.len).ok_or(Errno::E2big)?;
        *slot = AuxvEntry::new(key, val);
        self.len = self.len.saturating_add(1);
        Ok(self)
    }

    /// Appends the terminating `AT_NULL` entry if not already present.
    pub fn finish(mut self) -> Result<Self, Errno> {
        let already_terminated = self
            .len
            .checked_sub(1)
            .and_then(|idx| self.entries.get(idx))
            .is_some_and(|entry| entry.key == AT_NULL);
        if !already_terminated {
            self.push(AT_NULL, 0)?;
        }
        Ok(self)
    }

    /// Returns the populated auxiliary vector entries in order.
    #[must_use]
    pub fn as_slice(&self) -> &[AuxvEntry] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Returns the number of populated entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no entries have been added.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Looks up the first entry matching `key`.
    #[must_use]
    pub fn get(&self, key: u64) -> Option<u64> {
        self.as_slice()
            .iter()
            .find(|entry| entry.key == key)
            .map(|entry| entry.val)
    }

    /// Builds a standard Linux auxiliary vector for `image` using `ctx`.
    pub fn from_image(image: &Elf64Image, ctx: &AuxvContext) -> Result<Self, Errno> {
        let phdr_vaddr = image.phdr_vaddr(ctx.load_bias).map_or(0, |addr| addr.0);
        let entry_vaddr = image
            .entry
            .checked_add(ctx.load_bias)
            .ok_or(Errno::Eoverflow)?
            .0;
        let base = ctx.interp_base.map_or(0, |addr| addr.0);
        let phent = u64::try_from(image.phdr_entry_size).map_err(|_| Errno::Eoverflow)?;
        let phnum = u64::try_from(image.phdr_count).map_err(|_| Errno::Eoverflow)?;

        let mut builder = Self::new();
        builder.push(AT_PHDR, phdr_vaddr)?;
        builder.push(AT_PHENT, phent)?;
        builder.push(AT_PHNUM, phnum)?;
        builder.push(AT_PAGESZ, ctx.page_size)?;
        builder.push(AT_BASE, base)?;
        builder.push(AT_FLAGS, 0)?;
        builder.push(AT_ENTRY, entry_vaddr)?;
        builder.push(AT_UID, ctx.uid)?;
        builder.push(AT_EUID, ctx.euid)?;
        builder.push(AT_GID, ctx.gid)?;
        builder.push(AT_EGID, ctx.egid)?;
        builder.push(AT_SECURE, u64::from(ctx.secure))?;
        if let Some(random_addr) = ctx.random_addr {
            builder.push(AT_RANDOM, random_addr.0)?;
        }
        if let Some(execfn_addr) = ctx.execfn_addr {
            builder.push(AT_EXECFN, execfn_addr.0)?;
        }
        builder.finish()
    }
}
