//! Deterministic, zero-allocation Linux generic PHY subsystem lifecycle and
//! mode state machine.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`PhyMode`]: standard PHY operating modes (`Invalid`, `UsbHost`, `UsbDevice`,
//!   `UsbOtg`, `Pcie`, `Sata`, `Ethernet`, `Dp`, `MipiDsi`, `MipiCsi`).
//! - [`PhyEntry`] and fixed-capacity [`PhyTable`] tracking `init_count`,
//!   `power_count`, `bus_width`, `mode`, and `submode` with strict lifecycle
//!   ordering (`power_on` requires `init_count > 0`, `exit` requires
//!   `power_count == 0`, non-zero bus width).
//! - Deterministic [`PhyTable::hash_state`] helper.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Linux generic PHY operating mode.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PhyMode {
    #[default]
    Invalid = 0,
    UsbHost = 1,
    UsbDevice = 2,
    UsbOtg = 3,
    Pcie = 4,
    Sata = 5,
    Ethernet = 6,
    Dp = 7,
    MipiDsi = 8,
    MipiCsi = 9,
}

impl PhyMode {
    /// Returns the numeric discriminant for this mode.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a numeric discriminant into a [`PhyMode`].
    pub const fn from_u8(val: u8) -> Result<Self, Errno> {
        match val {
            0 => Ok(Self::Invalid),
            1 => Ok(Self::UsbHost),
            2 => Ok(Self::UsbDevice),
            3 => Ok(Self::UsbOtg),
            4 => Ok(Self::Pcie),
            5 => Ok(Self::Sata),
            6 => Ok(Self::Ethernet),
            7 => Ok(Self::Dp),
            8 => Ok(Self::MipiDsi),
            9 => Ok(Self::MipiCsi),
            _ => Err(Errno::Einval),
        }
    }
}

/// State tracked for a single registered generic PHY instance.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PhyEntry {
    pub id: u32,
    pub init_count: u32,
    pub power_count: u32,
    pub bus_width: u32,
    pub mode: PhyMode,
    pub submode: u32,
}

/// Fixed-capacity registry and lifecycle state machine for generic PHYs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhyTable<const MAX_PHYS: usize> {
    slots: [Option<PhyEntry>; MAX_PHYS],
    count: usize,
}

impl<const MAX_PHYS: usize> Default for PhyTable<MAX_PHYS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PHYS: usize> PhyTable<MAX_PHYS> {
    /// Creates an empty PHY table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_PHYS],
            count: 0,
        }
    }

    /// Number of currently registered PHYs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no PHYs are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn find_mut(&mut self, id: u32) -> Result<&mut PhyEntry, Errno> {
        self.slots
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|entry| entry.id == id)
            .ok_or(Errno::Enoent)
    }

    /// Looks up a registered PHY by `id`.
    pub fn get(&self, id: u32) -> Result<&PhyEntry, Errno> {
        self.slots
            .iter()
            .filter_map(Option::as_ref)
            .find(|entry| entry.id == id)
            .ok_or(Errno::Enoent)
    }

    /// Registers a new PHY with the given `id` and non-zero `bus_width`.
    pub fn register(&mut self, id: u32, bus_width: u32) -> Result<(), Errno> {
        if bus_width == 0 {
            return Err(Errno::Einval);
        }
        if self.get(id).is_ok() {
            return Err(Errno::Eexist);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enospc)?;
        *slot = Some(PhyEntry {
            id,
            init_count: 0,
            power_count: 0,
            bus_width,
            mode: PhyMode::Invalid,
            submode: 0,
        });
        self.count = self.count.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    /// Increments `init_count` for PHY `id` and returns the updated count.
    pub fn init(&mut self, id: u32) -> Result<u32, Errno> {
        let entry = self.find_mut(id)?;
        let next = entry.init_count.checked_add(1).ok_or(Errno::Eoverflow)?;
        entry.init_count = next;
        Ok(next)
    }

    /// Decrements `init_count` for PHY `id`, requiring `power_count == 0` and `init_count > 0`.
    pub fn exit(&mut self, id: u32) -> Result<u32, Errno> {
        let entry = self.find_mut(id)?;
        if entry.power_count != 0 {
            return Err(Errno::Ebusy);
        }
        if entry.init_count == 0 {
            return Err(Errno::Einval);
        }
        let next = entry.init_count.checked_sub(1).ok_or(Errno::Einval)?;
        entry.init_count = next;
        Ok(next)
    }

    /// Increments `power_count` for PHY `id`, requiring `init_count > 0`.
    pub fn power_on(&mut self, id: u32) -> Result<u32, Errno> {
        let entry = self.find_mut(id)?;
        if entry.init_count == 0 {
            return Err(Errno::Einval);
        }
        let next = entry.power_count.checked_add(1).ok_or(Errno::Eoverflow)?;
        entry.power_count = next;
        Ok(next)
    }

    /// Decrements `power_count` for PHY `id`, requiring `power_count > 0`.
    pub fn power_off(&mut self, id: u32) -> Result<u32, Errno> {
        let entry = self.find_mut(id)?;
        if entry.power_count == 0 {
            return Err(Errno::Einval);
        }
        let next = entry.power_count.checked_sub(1).ok_or(Errno::Einval)?;
        entry.power_count = next;
        Ok(next)
    }

    /// Sets `mode` and `submode` for PHY `id`, rejecting [`PhyMode::Invalid`].
    pub fn set_mode(&mut self, id: u32, mode: PhyMode, submode: u32) -> Result<(), Errno> {
        if mode == PhyMode::Invalid {
            return Err(Errno::Einval);
        }
        let entry = self.find_mut(id)?;
        entry.mode = mode;
        entry.submode = submode;
        Ok(())
    }

    /// Updates `bus_width` for PHY `id`, rejecting zero width.
    pub fn set_bus_width(&mut self, id: u32, width: u32) -> Result<(), Errno> {
        if width == 0 {
            return Err(Errno::Einval);
        }
        let entry = self.find_mut(id)?;
        entry.bus_width = width;
        Ok(())
    }

    /// Computes a deterministic FNV-1a digest of the table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.count as u64);
        for slot in &self.slots {
            match slot {
                None => hasher.write_bytes(&[0]),
                Some(entry) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_u32(entry.id);
                    hasher.write_u32(entry.init_count);
                    hasher.write_u32(entry.power_count);
                    hasher.write_u32(entry.bus_width);
                    hasher.write_bytes(&[entry.mode.as_u8()]);
                    hasher.write_u32(entry.submode);
                }
            }
        }
        hasher.finish()
    }
}
