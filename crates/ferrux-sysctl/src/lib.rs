// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity `sysctl` parameter registry (`/proc/sys`) for
//! Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`SysctlTable`]: bounded registry of typed parameters (`Int { min, max }`,
//!   `Bool`, `String { max_len }`) with read-only vs read-write permissions.
//! - Pre-populated standard keys via [`SysctlTable::with_defaults`]:
//!   `kernel.domainname`, `kernel.hostname`, `kernel.osrelease`
//!   (`7.4.0-ferrux`), `kernel.ostype`, `kernel.pid_max`,
//!   `net.ipv4.ip_forward`, and `vm.swappiness`.
//! - Operations: `get`, `set` (returning `EACCES`/`EINVAL`/`ERANGE`/`ENOENT`),
//!   `list_prefix` (canonical sorted order), and deterministic `hash_state`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default maximum number of entries in [`SysctlTable`].
pub const SYSCTL_MAX_ENTRIES: usize = 64;
/// Maximum byte length of a `sysctl` key (e.g. `net.ipv4.ip_forward`).
pub const SYSCTL_MAX_KEY_LEN: usize = 64;
/// Maximum byte length of a string `sysctl` value.
pub const SYSCTL_MAX_STR_LEN: usize = 64;

/// Access permission for a `sysctl` parameter.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SysctlPerm {
    /// Read-only; `set` returns `Errno::Eacces`.
    ReadOnly,
    /// Read-write.
    ReadWrite,
}

/// Type schema and bounds for a `sysctl` parameter.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SysctlKind {
    /// Signed 64-bit integer bounded inclusively by `[min, max]`.
    Int { min: i64, max: i64 },
    /// Boolean flag (`0` / `1`).
    Bool,
    /// Bounded byte string with maximum length `max_len` (`<= SYSCTL_MAX_STR_LEN`).
    String { max_len: usize },
}

/// Owned value stored inside a [`SysctlEntry`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SysctlValue {
    /// Signed integer value.
    Int(i64),
    /// Boolean value.
    Bool(bool),
    /// Fixed-buffer string value and its active byte length.
    Str {
        bytes: [u8; SYSCTL_MAX_STR_LEN],
        len: usize,
    },
}

impl SysctlValue {
    /// Returns the string bytes if this value is [`SysctlValue::Str`].
    #[must_use]
    pub fn as_str_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Str { bytes, len } => bytes.get(..*len),
            _ => None,
        }
    }

    /// Returns the integer value if this value is [`SysctlValue::Int`].
    #[must_use]
    pub const fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the boolean value if this value is [`SysctlValue::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        match self {
            Self::Int(v) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(v.cast_unsigned());
            }
            Self::Bool(b) => {
                hasher.write_bytes(&[2, u8::from(*b)]);
            }
            Self::Str { bytes, len } => {
                hasher.write_bytes(&[3]);
                hasher.write_u64(*len as u64);
                hasher.write_bytes(bytes.get(..*len).unwrap_or(&[]));
            }
        }
    }
}

/// Borrowed input value accepted by [`SysctlTable::set`] and [`SysctlTable::register`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SysctlInput<'a> {
    /// Signed integer input.
    Int(i64),
    /// Boolean input.
    Bool(bool),
    /// String byte-slice input.
    Str(&'a [u8]),
}

/// Single registered `sysctl` parameter.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SysctlEntry {
    key: [u8; SYSCTL_MAX_KEY_LEN],
    key_len: usize,
    kind: SysctlKind,
    perm: SysctlPerm,
    value: SysctlValue,
}

impl SysctlEntry {
    /// Returns the parameter key bytes (e.g. `b"kernel.osrelease"`).
    #[must_use]
    pub fn key_bytes(&self) -> &[u8] {
        self.key.get(..self.key_len).unwrap_or(&[])
    }

    /// Returns the parameter type and bounds descriptor.
    #[must_use]
    pub const fn kind(&self) -> SysctlKind {
        self.kind
    }

    /// Returns the parameter access permission.
    #[must_use]
    pub const fn perm(&self) -> SysctlPerm {
        self.perm
    }

    /// Returns the current parameter value.
    #[must_use]
    pub const fn value(&self) -> &SysctlValue {
        &self.value
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.key_len as u64);
        hasher.write_bytes(self.key_bytes());
        match self.kind {
            SysctlKind::Int { min, max } => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(min.cast_unsigned());
                hasher.write_u64(max.cast_unsigned());
            }
            SysctlKind::Bool => hasher.write_bytes(&[2]),
            SysctlKind::String { max_len } => {
                hasher.write_bytes(&[3]);
                hasher.write_u64(max_len as u64);
            }
        }
        let perm_tag = match self.perm {
            SysctlPerm::ReadOnly => 0u8,
            SysctlPerm::ReadWrite => 1u8,
        };
        hasher.write_bytes(&[perm_tag]);
        self.value.hash_into(hasher);
    }
}

fn validate_and_build(kind: SysctlKind, input: SysctlInput<'_>) -> Result<SysctlValue, Errno> {
    match (kind, input) {
        (SysctlKind::Int { min, max }, SysctlInput::Int(v)) => {
            if min > max {
                return Err(Errno::Einval);
            }
            if !(min..=max).contains(&v) {
                return Err(Errno::Erange);
            }
            Ok(SysctlValue::Int(v))
        }
        (SysctlKind::Bool, SysctlInput::Bool(b)) => Ok(SysctlValue::Bool(b)),
        (SysctlKind::String { max_len }, SysctlInput::Str(src)) => {
            let cap = max_len.min(SYSCTL_MAX_STR_LEN);
            if src.len() > cap {
                return Err(Errno::Erange);
            }
            let mut bytes = [0u8; SYSCTL_MAX_STR_LEN];
            if let Some(dst) = bytes.get_mut(..src.len()) {
                dst.copy_from_slice(src);
            }
            Ok(SysctlValue::Str {
                bytes,
                len: src.len(),
            })
        }
        _ => Err(Errno::Einval),
    }
}

/// Deterministic, fixed-capacity `sysctl` parameter registry.
///
/// Entries are kept in canonical lexicographical key order so iteration,
/// `list_prefix`, and `hash_state` are strictly reproducible.
#[derive(Debug)]
pub struct SysctlTable<const N: usize = SYSCTL_MAX_ENTRIES> {
    entries: [Option<SysctlEntry>; N],
    len: usize,
}

impl<const N: usize> Default for SysctlTable<N> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<const N: usize> SysctlTable<N> {
    /// Creates an empty `sysctl` registry.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            entries: [const { None }; N],
            len: 0,
        }
    }

    /// Returns the number of registered parameters.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no parameters are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the maximum number of parameters the registry can hold.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Registers a new typed parameter, maintaining canonical sorted key order.
    pub fn register(
        &mut self,
        key: &[u8],
        kind: SysctlKind,
        perm: SysctlPerm,
        initial: SysctlInput<'_>,
    ) -> Result<(), Errno> {
        if key.is_empty() || key.len() > SYSCTL_MAX_KEY_LEN {
            return Err(Errno::Einval);
        }
        if matches!(kind, SysctlKind::String { max_len } if max_len > SYSCTL_MAX_STR_LEN) {
            return Err(Errno::Einval);
        }
        if self.find_index(key).is_some() {
            return Err(Errno::Eexist);
        }
        if self.len >= N {
            return Err(Errno::Enospc);
        }

        let value = validate_and_build(kind, initial)?;
        let mut key_buf = [0u8; SYSCTL_MAX_KEY_LEN];
        if let Some(dst) = key_buf.get_mut(..key.len()) {
            dst.copy_from_slice(key);
        }

        let entry = SysctlEntry {
            key: key_buf,
            key_len: key.len(),
            kind,
            perm,
            value,
        };

        // Insert into sorted position among `0..self.len`.
        let mut insert_at = self.len;
        for idx in 0..self.len {
            if let Some(existing) = self.entries.get(idx).and_then(Option::as_ref)
                && key < existing.key_bytes()
            {
                insert_at = idx;
                break;
            }
        }

        let mut shift = self.len;
        while shift > insert_at {
            let prev = shift.saturating_sub(1);
            let moved = self.entries.get(prev).copied().flatten();
            if let Some(slot) = self.entries.get_mut(shift) {
                *slot = moved;
            }
            shift = prev;
        }

        if let Some(slot) = self.entries.get_mut(insert_at) {
            *slot = Some(entry);
        }
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    fn find_index(&self, key: &[u8]) -> Option<usize> {
        for idx in 0..self.len {
            if let Some(entry) = self.entries.get(idx).and_then(Option::as_ref)
                && entry.key_bytes() == key
            {
                return Some(idx);
            }
        }
        None
    }

    /// Returns the value of `key`, or `Err(Errno::Enoent)` if not found.
    pub fn get(&self, key: &[u8]) -> Result<&SysctlValue, Errno> {
        Ok(self.get_entry(key)?.value())
    }

    /// Returns the full entry metadata and value for `key`.
    pub fn get_entry(&self, key: &[u8]) -> Result<&SysctlEntry, Errno> {
        let idx = self.find_index(key).ok_or(Errno::Enoent)?;
        self.entries
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)
    }

    /// Updates the value of `key`, validating permissions, type, and bounds.
    ///
    /// Errors:
    /// - `Errno::Enoent`: key not registered
    /// - `Errno::Eacces`: parameter is read-only
    /// - `Errno::Einval`: input type does not match parameter schema
    /// - `Errno::Erange`: integer out of `[min, max]` or string exceeds `max_len`
    pub fn set(&mut self, key: &[u8], input: SysctlInput<'_>) -> Result<(), Errno> {
        let idx = self.find_index(key).ok_or(Errno::Enoent)?;
        let entry = self
            .entries
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;

        if entry.perm == SysctlPerm::ReadOnly {
            return Err(Errno::Eacces);
        }

        let new_val = validate_and_build(entry.kind, input)?;
        entry.value = new_val;
        Ok(())
    }

    /// Lists all keys starting with `prefix` in canonical sorted order into `out`.
    ///
    /// Returns the number of keys written (bounded by `out.len()`).
    pub fn list_prefix<'a>(&'a self, prefix: &[u8], out: &mut [&'a [u8]]) -> usize {
        let mut written = 0usize;
        for idx in 0..self.len {
            if written >= out.len() {
                break;
            }
            if let Some(entry) = self.entries.get(idx).and_then(Option::as_ref) {
                let kb = entry.key_bytes();
                if kb.starts_with(prefix)
                    && let Some(slot) = out.get_mut(written)
                {
                    *slot = kb;
                    written = written.saturating_add(1);
                }
            }
        }
        written
    }

    /// Computes a deterministic 64-bit FNV-1a digest over all registered entries.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.len as u64);
        for idx in 0..self.len {
            if let Some(entry) = self.entries.get(idx).and_then(Option::as_ref) {
                entry.hash_into(&mut hasher);
            }
        }
        hasher.finish()
    }

    /// Checks structural invariants (capacity, sorted order, value bounds).
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        if self.len > N {
            return Err("len exceeds capacity");
        }
        let mut prev_key: Option<&[u8]> = None;
        for idx in 0..self.len {
            let entry = self
                .entries
                .get(idx)
                .and_then(Option::as_ref)
                .ok_or("missing entry within len")?;
            let kb = entry.key_bytes();
            if kb.is_empty() || kb.len() > SYSCTL_MAX_KEY_LEN {
                return Err("entry key length out of bounds");
            }
            if let Some(prev) = prev_key
                && prev >= kb
            {
                return Err("entries not strictly sorted by key");
            }
            prev_key = Some(kb);
            match (entry.kind, &entry.value) {
                (SysctlKind::Int { min, max }, SysctlValue::Int(v)) => {
                    if !(min..=max).contains(v) {
                        return Err("integer value out of bounds");
                    }
                }
                (SysctlKind::Bool, SysctlValue::Bool(_)) => {}
                (SysctlKind::String { max_len }, SysctlValue::Str { len, .. }) => {
                    if *len > max_len.min(SYSCTL_MAX_STR_LEN) {
                        return Err("string value exceeds max_len");
                    }
                }
                _ => return Err("entry value type mismatch"),
            }
        }
        Ok(())
    }
}

impl SysctlTable<SYSCTL_MAX_ENTRIES> {
    /// Creates a registry pre-populated with standard Linux/Ferrux `/proc/sys` keys.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut table = Self::empty();
        let _ = table.register(
            b"kernel.hostname",
            SysctlKind::String {
                max_len: SYSCTL_MAX_STR_LEN,
            },
            SysctlPerm::ReadWrite,
            SysctlInput::Str(b"ferrux"),
        );
        let _ = table.register(
            b"kernel.domainname",
            SysctlKind::String {
                max_len: SYSCTL_MAX_STR_LEN,
            },
            SysctlPerm::ReadWrite,
            SysctlInput::Str(b"(none)"),
        );
        let _ = table.register(
            b"kernel.ostype",
            SysctlKind::String {
                max_len: SYSCTL_MAX_STR_LEN,
            },
            SysctlPerm::ReadOnly,
            SysctlInput::Str(b"Linux"),
        );
        let _ = table.register(
            b"kernel.osrelease",
            SysctlKind::String {
                max_len: SYSCTL_MAX_STR_LEN,
            },
            SysctlPerm::ReadOnly,
            SysctlInput::Str(b"7.4.0-ferrux"),
        );
        let _ = table.register(
            b"kernel.pid_max",
            SysctlKind::Int {
                min: 301,
                max: 4_194_304,
            },
            SysctlPerm::ReadWrite,
            SysctlInput::Int(32_768),
        );
        let _ = table.register(
            b"vm.swappiness",
            SysctlKind::Int { min: 0, max: 200 },
            SysctlPerm::ReadWrite,
            SysctlInput::Int(60),
        );
        let _ = table.register(
            b"net.ipv4.ip_forward",
            SysctlKind::Bool,
            SysctlPerm::ReadWrite,
            SysctlInput::Bool(false),
        );
        table
    }
}
