//! Deterministic, zero-allocation I2C bus/adapter and message framing model for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, fixed-capacity model of:
//! - 7-bit (`0x00..=0x7F`, configurable reserved-range rejection) and 10-bit
//!   (`0x000..=0x3FF`) [`I2cAddr`] validation
//! - Linux-compatible [`I2cMsg`] (`addr`, `flags`, `buf`) and [`I2cFlags`]
//! - Fixed-capacity simulated [`I2cBus`] with registered [`I2cDevice`] handlers,
//!   combined write-then-read [`I2cBus::transfer`], NACK / missing-device `ENXIO`,
//!   and SMBus byte/word register helpers
//! - Deterministic [`I2cBus::hash_state`] helper for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Read data from target to controller (`I2C_M_RD`).
pub const I2C_M_RD: u16 = 0x0001;
/// Target address is 10-bit (`I2C_M_TEN`).
pub const I2C_M_TEN: u16 = 0x0010;
/// Length will be first received byte (`I2C_M_RECV_LEN`).
pub const I2C_M_RECV_LEN: u16 = 0x0400;
/// In a read message, skip master ACK/NACK (`I2C_M_NO_RD_ACK`).
pub const I2C_M_NO_RD_ACK: u16 = 0x0800;
/// Ignore NACK from target (`I2C_M_IGNORE_NAK`).
pub const I2C_M_IGNORE_NAK: u16 = 0x1000;
/// Reverse direction bit in address (`I2C_M_REV_DIR_ADDR`).
pub const I2C_M_REV_DIR_ADDR: u16 = 0x2000;
/// Omit repeated START condition (`I2C_M_NOSTART`).
pub const I2C_M_NOSTART: u16 = 0x4000;
/// Force STOP condition after message (`I2C_M_STOP`).
pub const I2C_M_STOP: u16 = 0x8000;

const I2C_VALID_FLAGS: u16 = I2C_M_RD
    | I2C_M_TEN
    | I2C_M_RECV_LEN
    | I2C_M_NO_RD_ACK
    | I2C_M_IGNORE_NAK
    | I2C_M_REV_DIR_ADDR
    | I2C_M_NOSTART
    | I2C_M_STOP;

/// Maximum valid 7-bit I2C address.
pub const I2C_MAX_ADDR_7BIT: u16 = 0x007F;
/// Maximum valid 10-bit I2C address.
pub const I2C_MAX_ADDR_10BIT: u16 = 0x03FF;

/// Default maximum number of devices registered on an [`I2cBus`].
pub const DEFAULT_MAX_DEVICES: usize = 16;
/// Default register bank size for a simulated [`I2cDevice`].
pub const DEFAULT_MAX_REGS: usize = 256;

/// Validated I2C target address (7-bit or 10-bit).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I2cAddr {
    SevenBit(u16),
    TenBit(u16),
}

impl I2cAddr {
    /// Returns `true` if a 7-bit address falls in the I2C reserved ranges
    /// (`0x00..=0x07` or `0x78..=0x7F`).
    #[must_use]
    pub const fn is_reserved_7bit(addr: u16) -> bool {
        addr <= 0x0007 || (addr >= 0x0078 && addr <= I2C_MAX_ADDR_7BIT)
    }

    /// Validates a 7-bit I2C address (`0x00..=0x7F`), optionally rejecting reserved ranges.
    pub const fn new_7bit(addr: u16, allow_reserved: bool) -> Result<Self, Errno> {
        if addr > I2C_MAX_ADDR_7BIT {
            return Err(Errno::Einval);
        }
        if !allow_reserved && Self::is_reserved_7bit(addr) {
            return Err(Errno::Einval);
        }
        Ok(Self::SevenBit(addr))
    }

    /// Validates a 10-bit I2C address (`0x000..=0x3FF`).
    pub const fn new_10bit(addr: u16) -> Result<Self, Errno> {
        if addr > I2C_MAX_ADDR_10BIT {
            return Err(Errno::Einval);
        }
        Ok(Self::TenBit(addr))
    }

    /// Decodes a raw address paired with an `I2C_M_TEN` flag.
    pub const fn from_raw(addr: u16, ten_bit: bool, allow_reserved: bool) -> Result<Self, Errno> {
        if ten_bit {
            Self::new_10bit(addr)
        } else {
            Self::new_7bit(addr, allow_reserved)
        }
    }

    #[must_use]
    pub const fn raw(self) -> u16 {
        match self {
            Self::SevenBit(a) | Self::TenBit(a) => a,
        }
    }

    #[must_use]
    pub const fn is_ten_bit(self) -> bool {
        matches!(self, Self::TenBit(_))
    }
}

/// Validated I2C message flags (`I2C_M_*`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct I2cFlags(u16);

impl I2cFlags {
    /// Decodes raw `I2C_M_*` flags, rejecting unknown bits with [`Errno::Einval`].
    pub const fn from_raw(raw: u16) -> Result<Self, Errno> {
        if (raw & !I2C_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    #[must_use]
    pub const fn is_read(self) -> bool {
        (self.0 & I2C_M_RD) != 0
    }

    #[must_use]
    pub const fn is_ten_bit(self) -> bool {
        (self.0 & I2C_M_TEN) != 0
    }

    #[must_use]
    pub const fn is_ignore_nak(self) -> bool {
        (self.0 & I2C_M_IGNORE_NAK) != 0
    }
}

/// Linux `struct i2c_msg` frame referencing caller-owned buffer storage.
#[derive(Debug)]
pub struct I2cMsg<'a> {
    pub addr: u16,
    pub flags: u16,
    pub buf: &'a mut [u8],
}

impl<'a> I2cMsg<'a> {
    /// Creates a write message (`I2C_M_RD` cleared).
    #[must_use]
    pub fn write(addr: I2cAddr, extra_flags: u16, buf: &'a mut [u8]) -> Self {
        let ten = if addr.is_ten_bit() { I2C_M_TEN } else { 0 };
        Self {
            addr: addr.raw(),
            flags: (extra_flags & !I2C_M_RD) | ten,
            buf,
        }
    }

    /// Creates a read message (`I2C_M_RD` set).
    #[must_use]
    pub fn read(addr: I2cAddr, extra_flags: u16, buf: &'a mut [u8]) -> Self {
        let ten = if addr.is_ten_bit() { I2C_M_TEN } else { 0 };
        Self {
            addr: addr.raw(),
            flags: extra_flags | I2C_M_RD | ten,
            buf,
        }
    }
}

/// Deterministic register-backed simulated I2C target device.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct I2cDevice<const REGS: usize = DEFAULT_MAX_REGS> {
    regs: [u8; REGS],
    reg_ptr: usize,
    nack: bool,
}

impl<const REGS: usize> Default for I2cDevice<REGS> {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl<const REGS: usize> I2cDevice<REGS> {
    /// Creates a device with all registers zeroed.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            regs: [0u8; REGS],
            reg_ptr: 0,
            nack: false,
        }
    }

    /// Creates a device initialized from an explicit register array.
    #[must_use]
    pub const fn new(regs: [u8; REGS]) -> Self {
        Self {
            regs,
            reg_ptr: 0,
            nack: false,
        }
    }

    /// Configures whether the device responds with NACK (`ENXIO`).
    pub fn set_nack(&mut self, nack: bool) {
        self.nack = nack;
    }

    /// Returns whether the device is currently configured to NACK.
    #[must_use]
    pub const fn is_nack(&self) -> bool {
        self.nack
    }

    /// Returns the current internal register pointer.
    #[must_use]
    pub const fn reg_ptr(&self) -> usize {
        self.reg_ptr
    }

    /// Reads a register byte by index without advancing `reg_ptr`.
    #[must_use]
    pub fn reg(&self, index: usize) -> Option<u8> {
        self.regs.get(index).copied()
    }

    /// Sets a register byte by index without advancing `reg_ptr`.
    pub fn set_reg(&mut self, index: usize, value: u8) -> Result<(), Errno> {
        let slot = self.regs.get_mut(index).ok_or(Errno::Einval)?;
        *slot = value;
        Ok(())
    }

    fn advance_ptr(&mut self) {
        if REGS == 0 {
            self.reg_ptr = 0;
            return;
        }
        let next = self.reg_ptr.saturating_add(1);
        self.reg_ptr = next.checked_rem(REGS).unwrap_or(0);
    }

    fn handle_write(&mut self, data: &[u8]) {
        if REGS == 0 {
            return;
        }
        let mut iter = data.iter().copied();
        if let Some(start_reg) = iter.next() {
            self.reg_ptr = usize::from(start_reg).checked_rem(REGS).unwrap_or(0);
            for byte in iter {
                if let Some(slot) = self.regs.get_mut(self.reg_ptr) {
                    *slot = byte;
                }
                self.advance_ptr();
            }
        }
    }

    fn handle_read(&mut self, out: &mut [u8]) {
        if REGS == 0 {
            out.fill(0);
            return;
        }
        for dst in out.iter_mut() {
            *dst = self.regs.get(self.reg_ptr).copied().unwrap_or(0);
            self.advance_ptr();
        }
    }
}

#[derive(Debug, Copy, Clone)]
struct DeviceSlot<const REGS: usize> {
    addr: I2cAddr,
    device: I2cDevice<REGS>,
}

/// Fixed-capacity simulated I2C controller/bus with deterministic state hashing.
#[derive(Debug)]
pub struct I2cBus<const MAX_DEVS: usize = DEFAULT_MAX_DEVICES, const REGS: usize = DEFAULT_MAX_REGS>
{
    slots: [Option<DeviceSlot<REGS>>; MAX_DEVS],
    len: usize,
    allow_reserved: bool,
    tx_count: u64,
    bytes_transferred: u64,
}

impl<const MAX_DEVS: usize, const REGS: usize> Default for I2cBus<MAX_DEVS, REGS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize, const REGS: usize> I2cBus<MAX_DEVS, REGS> {
    /// Creates an empty I2C bus that rejects reserved 7-bit addresses (`0x00..=0x07`, `0x78..=0x7F`).
    #[must_use]
    pub const fn new() -> Self {
        Self::with_allow_reserved(false)
    }

    /// Creates an empty I2C bus with configurable reserved 7-bit address handling.
    #[must_use]
    pub const fn with_allow_reserved(allow_reserved: bool) -> Self {
        Self {
            slots: [const { None }; MAX_DEVS],
            len: 0,
            allow_reserved,
            tx_count: 0,
            bytes_transferred: 0,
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

    /// Returns the fixed maximum number of devices on this bus.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_DEVS
    }

    /// Returns the total number of completed [`I2cBus::transfer`] calls.
    #[must_use]
    pub const fn tx_count(&self) -> u64 {
        self.tx_count
    }

    /// Returns the total number of bytes transferred across completed messages.
    #[must_use]
    pub const fn bytes_transferred(&self) -> u64 {
        self.bytes_transferred
    }

    fn find_slot_index(&self, addr: I2cAddr) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some(entry) if entry.addr == addr))
    }

    /// Registers a simulated device at `addr`.
    pub fn register_device(&mut self, addr: I2cAddr, device: I2cDevice<REGS>) -> Result<(), Errno> {
        if !addr.is_ten_bit() && !self.allow_reserved && I2cAddr::is_reserved_7bit(addr.raw()) {
            return Err(Errno::Einval);
        }
        if self.find_slot_index(addr).is_some() {
            return Err(Errno::Eexist);
        }
        let free_idx = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Enospc)?;
        if let Some(slot) = self.slots.get_mut(free_idx) {
            *slot = Some(DeviceSlot { addr, device });
            self.len = self.len.saturating_add(1);
            Ok(())
        } else {
            Err(Errno::Enospc)
        }
    }

    /// Removes and returns the device registered at `addr`.
    pub fn unregister_device(&mut self, addr: I2cAddr) -> Result<I2cDevice<REGS>, Errno> {
        let idx = self.find_slot_index(addr).ok_or(Errno::Enxio)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Enxio)?;
        let removed = slot.take().ok_or(Errno::Enxio)?;
        self.len = self.len.saturating_sub(1);
        Ok(removed.device)
    }

    /// Returns a shared reference to the device at `addr`.
    #[must_use]
    pub fn device(&self, addr: I2cAddr) -> Option<&I2cDevice<REGS>> {
        let idx = self.find_slot_index(addr)?;
        self.slots
            .get(idx)
            .and_then(Option::as_ref)
            .map(|entry| &entry.device)
    }

    /// Returns a mutable reference to the device at `addr`.
    #[must_use]
    pub fn device_mut(&mut self, addr: I2cAddr) -> Option<&mut I2cDevice<REGS>> {
        let idx = self.find_slot_index(addr)?;
        self.slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .map(|entry| &mut entry.device)
    }

    /// Executes a sequence of I2C messages (supporting combined write-then-read transactions).
    ///
    /// Returns the number of messages transferred (`msgs.len()`), `Err(Errno::Einval)` for
    /// invalid flags or addresses, or `Err(Errno::Enxio)` when a target device is absent or NACKs
    /// without `I2C_M_IGNORE_NAK`.
    pub fn transfer(&mut self, msgs: &mut [I2cMsg<'_>]) -> Result<usize, Errno> {
        // Validate every message upfront before mutating any device state.
        for msg in msgs.iter() {
            let flags = I2cFlags::from_raw(msg.flags)?;
            let _ = I2cAddr::from_raw(msg.addr, flags.is_ten_bit(), self.allow_reserved)?;
        }

        let mut transferred_bytes: u64 = 0;
        for msg in msgs.iter_mut() {
            let flags = I2cFlags::from_raw(msg.flags)?;
            let addr = I2cAddr::from_raw(msg.addr, flags.is_ten_bit(), self.allow_reserved)?;
            let idx = self.find_slot_index(addr).ok_or(Errno::Enxio)?;
            let slot = self
                .slots
                .get_mut(idx)
                .and_then(Option::as_mut)
                .ok_or(Errno::Enxio)?;

            if slot.device.nack && !flags.is_ignore_nak() {
                return Err(Errno::Enxio);
            }

            if flags.is_read() {
                slot.device.handle_read(msg.buf);
            } else {
                slot.device.handle_write(msg.buf);
            }
            transferred_bytes = transferred_bytes.saturating_add(msg.buf.len() as u64);
        }

        self.tx_count = self.tx_count.saturating_add(1);
        self.bytes_transferred = self.bytes_transferred.saturating_add(transferred_bytes);
        Ok(msgs.len())
    }

    /// SMBus read-byte-data helper: combined 1-byte register write followed by 1-byte read.
    pub fn smbus_read_byte_data(&mut self, addr: I2cAddr, reg: u8) -> Result<u8, Errno> {
        let mut reg_buf = [reg];
        let mut rx_buf = [0u8; 1];
        let mut msgs = [
            I2cMsg::write(addr, 0, &mut reg_buf),
            I2cMsg::read(addr, 0, &mut rx_buf),
        ];
        let _ = self.transfer(&mut msgs)?;
        Ok(rx_buf.first().copied().unwrap_or(0))
    }

    /// SMBus write-byte-data helper: 2-byte write `[reg, val]`.
    pub fn smbus_write_byte_data(&mut self, addr: I2cAddr, reg: u8, val: u8) -> Result<(), Errno> {
        let mut tx_buf = [reg, val];
        let mut msgs = [I2cMsg::write(addr, 0, &mut tx_buf)];
        let _ = self.transfer(&mut msgs)?;
        Ok(())
    }

    /// SMBus read-word-data helper: combined 1-byte register write followed by 2-byte LE read.
    pub fn smbus_read_word_data(&mut self, addr: I2cAddr, reg: u8) -> Result<u16, Errno> {
        let mut reg_buf = [reg];
        let mut rx_buf = [0u8; 2];
        let mut msgs = [
            I2cMsg::write(addr, 0, &mut reg_buf),
            I2cMsg::read(addr, 0, &mut rx_buf),
        ];
        let _ = self.transfer(&mut msgs)?;
        let lo = rx_buf.first().copied().unwrap_or(0);
        let hi = rx_buf.get(1).copied().unwrap_or(0);
        Ok(u16::from_le_bytes([lo, hi]))
    }

    /// SMBus write-word-data helper: 3-byte write `[reg, lo, hi]` (little-endian).
    pub fn smbus_write_word_data(&mut self, addr: I2cAddr, reg: u8, val: u16) -> Result<(), Errno> {
        let [lo, hi] = val.to_le_bytes();
        let mut tx_buf = [reg, lo, hi];
        let mut msgs = [I2cMsg::write(addr, 0, &mut tx_buf)];
        let _ = self.transfer(&mut msgs)?;
        Ok(())
    }

    /// Computes a deterministic FNV-1a 64-bit hash of the bus and all registered devices.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_bytes(&[u8::from(self.allow_reserved)]);
        h.write_u64(self.len as u64);
        h.write_u64(self.tx_count);
        h.write_u64(self.bytes_transferred);
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot {
                h.write_u64(idx as u64);
                h.write_bytes(&[
                    u8::from(entry.addr.is_ten_bit()),
                    u8::from(entry.device.nack),
                ]);
                h.write_u32(u32::from(entry.addr.raw()));
                h.write_u64(entry.device.reg_ptr as u64);
                h.write_bytes(&entry.device.regs);
            }
        }
        h.finish()
    }
}
