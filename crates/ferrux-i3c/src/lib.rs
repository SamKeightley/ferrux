#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default fixed capacity of an [`I3cBusTable`].
pub const DEFAULT_I3C_CAPACITY: usize = 16;

/// Maximum 7-bit I3C target address.
pub const I3C_MAX_ADDR: u8 = 0x7F;
/// MIPI I3C reserved broadcast address.
pub const I3C_BROADCAST_ADDR: u8 = 0x7E;
/// Highest reserved low 7-bit address (`0x00..=0x07`).
pub const I3C_RESERVED_LOW_MAX: u8 = 0x07;
/// 48-bit mask for MIPI I3C Provisioned IDs (PID).
pub const I3C_PID_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Standard MIPI I3C Common Command Code (CCC) constants.
pub const CCC_ENEC: u8 = 0x00;
pub const CCC_DISEC: u8 = 0x01;
pub const CCC_RSTDAA: u8 = 0x06;
pub const CCC_ENTDAA: u8 = 0x07;
pub const CCC_SETDASA: u8 = 0x87;
pub const CCC_SETNEWDA: u8 = 0x88;
pub const CCC_GETPID: u8 = 0x8D;
pub const CCC_GETBCR: u8 = 0x8E;
pub const CCC_GETDCR: u8 = 0x8F;
pub const CCC_GETSTATUS: u8 = 0x90;

/// Returns `true` if `addr` is a valid assignable 7-bit I3C dynamic address
/// (excluding `0x00..=0x07`, `0x7E` broadcast, and values `> 0x7F`).
#[must_use]
pub const fn is_valid_dynamic_addr(addr: u8) -> bool {
    addr > I3C_RESERVED_LOW_MAX && addr <= I3C_MAX_ADDR && addr != I3C_BROADCAST_ADDR
}

/// Encodes a 7-bit I3C dynamic address into the 8-bit ENTDAA wire byte
/// `(addr << 1) | odd_parity_bit`, returning `Err(Errno::Einval)` if `addr > 0x7F`.
pub const fn addr_odd_parity(addr: u8) -> Result<u8, Errno> {
    if addr > I3C_MAX_ADDR {
        return Err(Errno::Einval);
    }
    let parity = if addr.count_ones().is_multiple_of(2) {
        1u8
    } else {
        0u8
    };
    Ok((addr << 1) | parity)
}

/// Registered MIPI I3C device entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct I3cDevice {
    pub pid: u64,
    pub addr: u8,
    pub bcr: u8,
    pub dcr: u8,
}

impl I3cDevice {
    /// Deterministically hashes all fields of this device entry.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.pid);
        hasher.write_bytes(&[self.addr, self.bcr, self.dcr]);
    }
}

/// Deterministic, fixed-capacity table of MIPI I3C devices keyed by 48-bit PID and 7-bit dynamic address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I3cBusTable<const N: usize = DEFAULT_I3C_CAPACITY> {
    devices: [Option<I3cDevice>; N],
    len: usize,
}

impl<const N: usize> Default for I3cBusTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> I3cBusTable<N> {
    /// Creates an empty I3C bus table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            devices: [None; N],
            len: 0,
        }
    }

    /// Returns the number of registered devices.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no devices are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed maximum capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Looks up a device by 48-bit masked Provisioned ID.
    #[must_use]
    pub fn get_by_pid(&self, pid: u64) -> Option<I3cDevice> {
        let masked = pid & I3C_PID_MASK;
        self.devices
            .iter()
            .take(self.len)
            .flatten()
            .find(|d| d.pid == masked)
            .copied()
    }

    /// Looks up a device by 7-bit dynamic address.
    #[must_use]
    pub fn get_by_addr(&self, addr: u8) -> Option<I3cDevice> {
        self.devices
            .iter()
            .take(self.len)
            .flatten()
            .find(|d| d.addr == addr)
            .copied()
    }

    /// Registers a device with a 48-bit masked PID and a valid unique 7-bit dynamic address.
    pub fn register(&mut self, pid: u64, addr: u8, bcr: u8, dcr: u8) -> Result<(), Errno> {
        if !is_valid_dynamic_addr(addr) {
            return Err(Errno::Einval);
        }
        let masked = pid & I3C_PID_MASK;
        if self.get_by_pid(masked).is_some() || self.get_by_addr(addr).is_some() {
            return Err(Errno::Eexist);
        }
        if self.len >= N {
            return Err(Errno::Enospc);
        }
        let slot_idx = self.len;
        if let Some(slot) = self.devices.get_mut(slot_idx) {
            *slot = Some(I3cDevice {
                pid: masked,
                addr,
                bcr,
                dcr,
            });
        }
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Reassigns a registered device's dynamic address (as in `SETNEWDA`).
    pub fn reassign_addr(&mut self, pid: u64, new_addr: u8) -> Result<(), Errno> {
        if !is_valid_dynamic_addr(new_addr) {
            return Err(Errno::Einval);
        }
        let masked = pid & I3C_PID_MASK;
        if let Some(owner) = self.get_by_addr(new_addr)
            && owner.pid != masked
        {
            return Err(Errno::Eexist);
        }
        let dev = self
            .devices
            .iter_mut()
            .take(self.len)
            .flatten()
            .find(|d| d.pid == masked)
            .ok_or(Errno::Enoent)?;
        dev.addr = new_addr;
        Ok(())
    }

    /// Removes and returns the device matching the 48-bit masked PID.
    pub fn remove(&mut self, pid: u64) -> Result<I3cDevice, Errno> {
        let masked = pid & I3C_PID_MASK;
        let mut found: Option<(usize, I3cDevice)> = None;
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(dev)) = self.devices.get(idx)
                && dev.pid == masked
            {
                found = Some((idx, *dev));
                break;
            }
            idx = idx.saturating_add(1);
        }

        let Some((pos, removed)) = found else {
            return Err(Errno::Enoent);
        };

        let last = self.len.saturating_sub(1);
        let mut shift = pos;
        while shift < last {
            let next_idx = shift.saturating_add(1);
            let next_val = self.devices.get(next_idx).copied().flatten();
            if let Some(slot) = self.devices.get_mut(shift) {
                *slot = next_val;
            }
            shift = next_idx;
        }
        if let Some(slot) = self.devices.get_mut(last) {
            *slot = None;
        }
        self.len = last;
        Ok(removed)
    }

    /// Deterministically hashes the table length and all registered device entries.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(Some(dev)) = self.devices.get(idx) {
                dev.hash_state(hasher);
            }
            idx = idx.saturating_add(1);
        }
    }
}
