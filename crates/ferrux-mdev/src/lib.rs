// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation Linux mediated device (`mdev`) type and
//! instance lifecycle table for Ferrux (`no_std`, zero `unsafe`).
//!
//! Provides:
//! - [`MdevType`]: bounded ASCII type descriptor with `available` and
//!   `max_instances` quota tracking.
//! - [`MdevInstance`]: UUID-keyed mediated device instance record.
//! - [`MdevTable<MAX_TYPES, MAX_INSTANCES>`]: fixed-capacity lifecycle table
//!   supporting `register_type`, `create`, `remove`, `available`,
//!   `hash_state`, and `verify_invariants`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum length in bytes for a mediated device type name.
pub const MDEV_MAX_NAME_LEN: usize = 32;
/// Default maximum number of registered mediated device types.
pub const MDEV_DEFAULT_MAX_TYPES: usize = 16;
/// Default maximum number of active mediated device instances.
pub const MDEV_DEFAULT_MAX_INSTANCES: usize = 64;
/// Width of an instance UUID in bytes.
pub const MDEV_UUID_LEN: usize = 16;

const fn is_valid_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'
}

/// Mediated device (`mdev`) type descriptor and instance quota.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MdevType {
    /// Numeric type identifier.
    pub type_id: u32,
    /// Bounded ASCII type name storage.
    pub name: [u8; MDEV_MAX_NAME_LEN],
    /// Active length of `name` (`1..=MDEV_MAX_NAME_LEN`).
    pub name_len: u8,
    /// Remaining creatable instances for this type.
    pub available: u32,
    /// Maximum concurrent instances allowed for this type.
    pub max_instances: u32,
}

impl MdevType {
    /// Constructs and validates a new [`MdevType`].
    ///
    /// Returns [`Errno::Einval`] if `name` is empty, exceeds
    /// [`MDEV_MAX_NAME_LEN`], contains non-ASCII/disallowed bytes, or if
    /// `max_instances == 0`.
    pub fn new(type_id: u32, name: &[u8], max_instances: u32) -> Result<Self, Errno> {
        if name.is_empty() || name.len() > MDEV_MAX_NAME_LEN || max_instances == 0 {
            return Err(Errno::Einval);
        }
        if !name.iter().all(|&b| is_valid_name_byte(b)) {
            return Err(Errno::Einval);
        }
        let name_len = u8::try_from(name.len()).map_err(|_| Errno::Einval)?;
        let mut buf = [0u8; MDEV_MAX_NAME_LEN];
        if let Some(dst) = buf.get_mut(..name.len()) {
            dst.copy_from_slice(name);
        }
        Ok(Self {
            type_id,
            name: buf,
            name_len,
            available: max_instances,
            max_instances,
        })
    }

    /// Returns the active ASCII name bytes.
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        self.name.get(..usize::from(self.name_len)).unwrap_or(&[])
    }
}

/// Active mediated device (`mdev`) instance record.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MdevInstance {
    /// Unique 128-bit instance UUID.
    pub uuid: [u8; MDEV_UUID_LEN],
    /// Associated [`MdevType::type_id`].
    pub type_id: u32,
    /// Whether this instance is currently active.
    pub active: bool,
}

/// Deterministic, fixed-capacity mediated device (`mdev`) lifecycle table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdevTable<
    const MAX_TYPES: usize = MDEV_DEFAULT_MAX_TYPES,
    const MAX_INSTANCES: usize = MDEV_DEFAULT_MAX_INSTANCES,
> {
    types: [Option<MdevType>; MAX_TYPES],
    instances: [Option<MdevInstance>; MAX_INSTANCES],
}

impl<const MAX_TYPES: usize, const MAX_INSTANCES: usize> Default
    for MdevTable<MAX_TYPES, MAX_INSTANCES>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_TYPES: usize, const MAX_INSTANCES: usize> MdevTable<MAX_TYPES, MAX_INSTANCES> {
    /// Creates an empty mediated device lifecycle table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            types: [None; MAX_TYPES],
            instances: [None; MAX_INSTANCES],
        }
    }

    /// Registers a new mediated device type and its instance quota.
    ///
    /// Returns [`Errno::Einval`] for invalid name or zero quota,
    /// [`Errno::Eexist`] if `type_id` is already registered, and
    /// [`Errno::Enospc`] if the type table is full.
    pub fn register_type(
        &mut self,
        type_id: u32,
        name: &[u8],
        max_instances: u32,
    ) -> Result<(), Errno> {
        let entry = MdevType::new(type_id, name, max_instances)?;
        if self
            .types
            .iter()
            .any(|t| matches!(t, Some(mt) if mt.type_id == type_id))
        {
            return Err(Errno::Eexist);
        }
        let slot = self
            .types
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        *slot = Some(entry);
        Ok(())
    }

    /// Returns the remaining available instances for `type_id`.
    pub fn available(&self, type_id: u32) -> Result<u32, Errno> {
        self.types
            .iter()
            .flatten()
            .find(|mt| mt.type_id == type_id)
            .map(|mt| mt.available)
            .ok_or(Errno::Enoent)
    }

    /// Creates a new active mediated device instance identified by `uuid`.
    ///
    /// Returns [`Errno::Eexist`] for a duplicate UUID, [`Errno::Enoent`] if
    /// `type_id` is not registered, and [`Errno::Enospc`] if quota is exhausted
    /// or the instance table is full.
    pub fn create(&mut self, uuid: [u8; MDEV_UUID_LEN], type_id: u32) -> Result<(), Errno> {
        if self
            .instances
            .iter()
            .any(|i| matches!(i, Some(inst) if inst.active && inst.uuid == uuid))
        {
            return Err(Errno::Eexist);
        }
        let type_idx = self
            .types
            .iter()
            .position(|t| matches!(t, Some(mt) if mt.type_id == type_id))
            .ok_or(Errno::Enoent)?;
        let mt = self
            .types
            .get_mut(type_idx)
            .ok_or(Errno::Enoent)?
            .as_mut()
            .ok_or(Errno::Enoent)?;
        if mt.available == 0 {
            return Err(Errno::Enospc);
        }
        let inst_slot = self
            .instances
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        mt.available = mt.available.checked_sub(1).ok_or(Errno::Enospc)?;
        *inst_slot = Some(MdevInstance {
            uuid,
            type_id,
            active: true,
        });
        Ok(())
    }

    /// Removes an active mediated device instance and returns its quota slot.
    ///
    /// Returns [`Errno::Enoent`] if no active instance matches `uuid`.
    pub fn remove(&mut self, uuid: [u8; MDEV_UUID_LEN]) -> Result<(), Errno> {
        let inst_idx = self
            .instances
            .iter()
            .position(|i| matches!(i, Some(inst) if inst.active && inst.uuid == uuid))
            .ok_or(Errno::Enoent)?;
        let type_id = self
            .instances
            .get(inst_idx)
            .and_then(|s| s.as_ref())
            .map(|inst| inst.type_id)
            .ok_or(Errno::Enoent)?;
        let slot = self.instances.get_mut(inst_idx).ok_or(Errno::Enoent)?;
        *slot = None;
        if let Some(Some(mt)) = self
            .types
            .iter_mut()
            .find(|t| matches!(t, Some(mt) if mt.type_id == type_id))
        {
            mt.available = mt
                .available
                .saturating_add(1)
                .min(mt.max_instances);
        }
        Ok(())
    }

    /// Looks up an active instance by UUID.
    #[must_use]
    pub fn get_instance(&self, uuid: [u8; MDEV_UUID_LEN]) -> Option<&MdevInstance> {
        self.instances
            .iter()
            .flatten()
            .find(|inst| inst.active && inst.uuid == uuid)
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        for mt in self.types.iter().flatten() {
            h.write_u32(mt.type_id);
            h.write_u32(u32::from(mt.name_len));
            h.write_bytes(mt.name_bytes());
            h.write_u32(mt.available);
            h.write_u32(mt.max_instances);
        }
        for inst in self.instances.iter().flatten() {
            h.write_bytes(&inst.uuid);
            h.write_u32(inst.type_id);
            h.write_u32(u32::from(inst.active));
        }
        h.finish()
    }

    /// Verifies quota accounting matches active instances for every type.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        for mt in self.types.iter().flatten() {
            if mt.available > mt.max_instances {
                return false;
            }
            let active_count = self
                .instances
                .iter()
                .flatten()
                .filter(|inst| inst.active && inst.type_id == mt.type_id)
                .count();
            let expected_available = mt
                .max_instances
                .checked_sub(u32::try_from(active_count).unwrap_or(u32::MAX));
            if expected_available != Some(mt.available) {
                return false;
            }
        }
        true
    }
}
