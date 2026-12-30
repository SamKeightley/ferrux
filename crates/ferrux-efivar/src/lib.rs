//! Deterministic, fixed-capacity UEFI variable store model (`efivarfs`) for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementation of:
//! - Variable keys `(vendor_guid: [u8; 16], name)` with bounded name/data sizes
//! - Standard UEFI attributes: [`NON_VOLATILE`], [`BOOTSERVICE_ACCESS`],
//!   [`RUNTIME_ACCESS`], and [`APPEND_WRITE`]
//! - Operations: [`EfivarStore::get`], [`EfivarStore::set`] (create/replace/append/delete-on-empty),
//!   [`EfivarStore::delete`], [`EfivarStore::list_keys`], runtime-access enforcement (`EACCES`),
//!   and fixed slot/byte quota enforcement (`ENOSPC`)
//! - Deterministic [`EfivarStore::hash_state`] helper for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::DeterministicHasher;

/// Variable persists across reboots (`EFI_VARIABLE_NON_VOLATILE`).
pub const NON_VOLATILE: u32 = 0x0000_0001;
/// Variable accessible during boot services (`EFI_VARIABLE_BOOTSERVICE_ACCESS`).
pub const BOOTSERVICE_ACCESS: u32 = 0x0000_0002;
/// Variable accessible after `ExitBootServices()` (`EFI_VARIABLE_RUNTIME_ACCESS`).
pub const RUNTIME_ACCESS: u32 = 0x0000_0004;
/// Appends write payload to an existing variable (`EFI_VARIABLE_APPEND_WRITE`).
pub const APPEND_WRITE: u32 = 0x0000_0040;

const VALID_ATTR_MASK: u32 = NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS | APPEND_WRITE;

/// Maximum UTF-8 byte length of a variable name.
pub const MAX_NAME_LEN: usize = 64;
/// Maximum byte length of a single variable payload.
pub const MAX_DATA_LEN: usize = 256;
/// Default maximum number of variables stored concurrently.
pub const DEFAULT_MAX_VARS: usize = 32;
/// Default total byte quota across all variable payloads.
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 4096;

/// Explicit error codes returned by UEFI variable store operations.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum EfivarError {
    /// Variable not found (`ENOENT`).
    Enoent = 2,
    /// Access denied, e.g. missing `RUNTIME_ACCESS` after boot services exit (`EACCES`).
    Eacces = 13,
    /// Invalid variable name or attribute bitmask (`EINVAL`).
    Einval = 22,
    /// Slot count, per-variable data limit, or total byte quota exceeded (`ENOSPC`).
    Enospc = 28,
}

impl EfivarError {
    /// Returns the negative Linux ABI syscall return value (`-errno`).
    #[must_use]
    pub const fn to_kernel_ret(self) -> isize {
        match self {
            Self::Enoent => -2,
            Self::Eacces => -13,
            Self::Einval => -22,
            Self::Enospc => -28,
        }
    }
}

/// Validated UEFI variable attributes bitmask.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct VarAttrs(u32);

impl VarAttrs {
    /// Decodes a raw `u32` attribute bitmask, rejecting unknown bits with [`EfivarError::Einval`].
    pub const fn from_raw(raw: u32) -> Result<Self, EfivarError> {
        if (raw & !VALID_ATTR_MASK) != 0 {
            return Err(EfivarError::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_non_volatile(self) -> bool {
        (self.0 & NON_VOLATILE) != 0
    }

    #[must_use]
    pub const fn is_bootservice(self) -> bool {
        (self.0 & BOOTSERVICE_ACCESS) != 0
    }

    #[must_use]
    pub const fn is_runtime(self) -> bool {
        (self.0 & RUNTIME_ACCESS) != 0
    }

    #[must_use]
    pub const fn is_append_write(self) -> bool {
        (self.0 & APPEND_WRITE) != 0
    }

    #[must_use]
    pub const fn without_append(self) -> Self {
        Self(self.0 & !APPEND_WRITE)
    }
}

/// Borrowed variable key view returned by [`EfivarStore::list_keys`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VarKeyRef<'a> {
    pub vendor_guid: [u8; 16],
    pub name: &'a [u8],
}

#[derive(Debug, Copy, Clone)]
struct VarEntry {
    vendor_guid: [u8; 16],
    name: [u8; MAX_NAME_LEN],
    name_len: usize,
    attrs: VarAttrs,
    data: [u8; MAX_DATA_LEN],
    data_len: usize,
}

impl VarEntry {
    fn name_bytes(&self) -> &[u8] {
        self.name.get(..self.name_len).unwrap_or(&[])
    }

    fn data_bytes(&self) -> &[u8] {
        self.data.get(..self.data_len).unwrap_or(&[])
    }

    fn matches(&self, vendor_guid: &[u8; 16], name: &[u8]) -> bool {
        self.vendor_guid == *vendor_guid && self.name_bytes() == name
    }
}

fn copy_into_fixed<const M: usize>(dst: &mut [u8; M], src: &[u8]) -> Result<usize, EfivarError> {
    if src.len() > M {
        return Err(EfivarError::Enospc);
    }
    dst.fill(0);
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d = *s;
    }
    Ok(src.len())
}

fn validate_name(name: &str) -> Result<&[u8], EfivarError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
        return Err(EfivarError::Einval);
    }
    Ok(bytes)
}

/// Deterministic, fixed-capacity UEFI variable store (`efivarfs`).
#[derive(Debug)]
pub struct EfivarStore<
    const N: usize = DEFAULT_MAX_VARS,
    const MAX_BYTES: usize = DEFAULT_MAX_TOTAL_BYTES,
> {
    slots: [Option<VarEntry>; N],
    len: usize,
    total_bytes: usize,
    boot_services_exited: bool,
}

impl<const N: usize, const MAX_BYTES: usize> Default for EfivarStore<N, MAX_BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const MAX_BYTES: usize> EfivarStore<N, MAX_BYTES> {
    /// Creates an empty UEFI variable store (initially in boot-services phase).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            len: 0,
            total_bytes: 0,
            boot_services_exited: false,
        }
    }

    /// Returns the number of live variables.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no variables are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed maximum number of variables.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns the current total payload bytes used across all live variables.
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the maximum total payload byte quota.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        MAX_BYTES
    }

    /// Sets whether `ExitBootServices()` has occurred.
    ///
    /// When `true`, accessing or mutating variables without [`RUNTIME_ACCESS`] fails with
    /// [`EfivarError::Eacces`].
    pub fn set_boot_services_exited(&mut self, exited: bool) {
        self.boot_services_exited = exited;
    }

    /// Returns whether boot services have exited.
    #[must_use]
    pub const fn is_boot_services_exited(&self) -> bool {
        self.boot_services_exited
    }

    fn find_slot_index(&self, vendor_guid: &[u8; 16], name: &[u8]) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some(entry) if entry.matches(vendor_guid, name)))
    }

    fn check_runtime_access(&self, attrs: VarAttrs) -> Result<(), EfivarError> {
        if self.boot_services_exited && !attrs.is_runtime() {
            return Err(EfivarError::Eacces);
        }
        Ok(())
    }

    /// Reads a variable's attributes and payload bytes.
    pub fn get(
        &self,
        vendor_guid: [u8; 16],
        name: &str,
    ) -> Result<(VarAttrs, &[u8]), EfivarError> {
        let name_bytes = validate_name(name)?;
        let idx = self
            .find_slot_index(&vendor_guid, name_bytes)
            .ok_or(EfivarError::Enoent)?;
        let entry = self
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(EfivarError::Enoent)?;
        self.check_runtime_access(entry.attrs)?;
        Ok((entry.attrs, entry.data_bytes()))
    }

    /// Creates, replaces, appends to (with [`APPEND_WRITE`]), or deletes (with empty `data`)
    /// a UEFI variable.
    pub fn set(
        &mut self,
        vendor_guid: [u8; 16],
        name: &str,
        attrs: VarAttrs,
        data: &[u8],
    ) -> Result<(), EfivarError> {
        let name_bytes = validate_name(name)?;
        self.check_runtime_access(attrs)?;

        if data.is_empty() {
            if attrs.is_append_write() {
                if let Some(idx) = self.find_slot_index(&vendor_guid, name_bytes)
                    && let Some(entry) = self.slots.get(idx).and_then(Option::as_ref)
                {
                    self.check_runtime_access(entry.attrs)?;
                }
                return Ok(());
            }
            return self.delete(vendor_guid, name);
        }

        if let Some(idx) = self.find_slot_index(&vendor_guid, name_bytes) {
            let boot_exited = self.boot_services_exited;
            let current_total = self.total_bytes;
            let entry = self
                .slots
                .get_mut(idx)
                .and_then(Option::as_mut)
                .ok_or(EfivarError::Enoent)?;
            if boot_exited && !entry.attrs.is_runtime() {
                return Err(EfivarError::Eacces);
            }

            if attrs.is_append_write() {
                let new_len = entry
                    .data_len
                    .checked_add(data.len())
                    .ok_or(EfivarError::Enospc)?;
                if new_len > MAX_DATA_LEN {
                    return Err(EfivarError::Enospc);
                }
                let new_total = current_total
                    .checked_add(data.len())
                    .ok_or(EfivarError::Enospc)?;
                if new_total > MAX_BYTES {
                    return Err(EfivarError::Enospc);
                }
                if let Some(dst) = entry.data.get_mut(entry.data_len..new_len) {
                    for (d, s) in dst.iter_mut().zip(data.iter()) {
                        *d = *s;
                    }
                } else {
                    return Err(EfivarError::Enospc);
                }
                entry.data_len = new_len;
                self.total_bytes = new_total;
            } else {
                if data.len() > MAX_DATA_LEN {
                    return Err(EfivarError::Enospc);
                }
                let base_total = current_total.saturating_sub(entry.data_len);
                let new_total = base_total
                    .checked_add(data.len())
                    .ok_or(EfivarError::Enospc)?;
                if new_total > MAX_BYTES {
                    return Err(EfivarError::Enospc);
                }
                let len = copy_into_fixed(&mut entry.data, data)?;
                entry.data_len = len;
                entry.attrs = attrs.without_append();
                self.total_bytes = new_total;
            }
            return Ok(());
        }

        // Create a new variable entry.
        if data.len() > MAX_DATA_LEN {
            return Err(EfivarError::Enospc);
        }
        let new_total = self
            .total_bytes
            .checked_add(data.len())
            .ok_or(EfivarError::Enospc)?;
        if new_total > MAX_BYTES {
            return Err(EfivarError::Enospc);
        }
        let free_idx = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(EfivarError::Enospc)?;

        let mut name_buf = [0u8; MAX_NAME_LEN];
        let name_len = copy_into_fixed(&mut name_buf, name_bytes)?;
        let mut data_buf = [0u8; MAX_DATA_LEN];
        let data_len = copy_into_fixed(&mut data_buf, data)?;

        let entry = VarEntry {
            vendor_guid,
            name: name_buf,
            name_len,
            attrs: attrs.without_append(),
            data: data_buf,
            data_len,
        };

        if let Some(slot) = self.slots.get_mut(free_idx) {
            *slot = Some(entry);
            self.len = self.len.saturating_add(1);
            self.total_bytes = new_total;
            Ok(())
        } else {
            Err(EfivarError::Enospc)
        }
    }

    /// Deletes an existing variable, freeing its slot and payload quota.
    pub fn delete(&mut self, vendor_guid: [u8; 16], name: &str) -> Result<(), EfivarError> {
        let name_bytes = validate_name(name)?;
        let idx = self
            .find_slot_index(&vendor_guid, name_bytes)
            .ok_or(EfivarError::Enoent)?;
        let existing_len = if let Some(entry) = self.slots.get(idx).and_then(Option::as_ref) {
            self.check_runtime_access(entry.attrs)?;
            entry.data_len
        } else {
            return Err(EfivarError::Enoent);
        };

        if let Some(slot) = self.slots.get_mut(idx) {
            *slot = None;
            self.len = self.len.saturating_sub(1);
            self.total_bytes = self.total_bytes.saturating_sub(existing_len);
        }
        Ok(())
    }

    /// Populates `out` with live variable keys in canonical slot order, returning the total
    /// number of live variables in the store.
    pub fn list_keys<'a>(&'a self, out: &mut [VarKeyRef<'a>]) -> usize {
        let mut written: usize = 0;
        for entry in self.slots.iter().flatten() {
            if let Some(dst) = out.get_mut(written) {
                *dst = VarKeyRef {
                    vendor_guid: entry.vendor_guid,
                    name: entry.name_bytes(),
                };
            }
            written = written.saturating_add(1);
        }
        self.len
    }

    /// Computes a deterministic FNV-1a 64-bit hash of the entire variable store state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_bytes(&[u8::from(self.boot_services_exited)]);
        h.write_u64(self.len as u64);
        h.write_u64(self.total_bytes as u64);
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot {
                h.write_u64(idx as u64);
                h.write_bytes(&entry.vendor_guid);
                h.write_u64(entry.name_len as u64);
                h.write_bytes(entry.name_bytes());
                h.write_u32(entry.attrs.bits());
                h.write_u64(entry.data_len as u64);
                h.write_bytes(entry.data_bytes());
            }
        }
        h.finish()
    }
}
