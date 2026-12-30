// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation SPI controller & transfer model for Ferrux
//! (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`SpiMode`] (`Mode0`..`Mode3` derived from `cpol`/`cpha`), [`BitOrder`]
//!   (`MsbFirst`, `LsbFirst`), [`SpiConfig`], and bounded [`SpiTransfer`] buffers.
//! - Chip-select bounds checking (`0..SPI_MAX_CS`) and electrical active-low /
//!   active-high line tracking.
//! - Full-duplex loopback and register-file transfer engine with `cs_change`
//!   semantics and explicit `Errno::Einval` / `Errno::Enodev` errors.
//! - Deterministic [`SpiController::hash_state`] and
//!   [`SpiController::verify_invariants`] helpers for DST.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum number of chip-select lines per controller.
pub const SPI_MAX_CS: usize = 4;
/// Maximum byte length of a single bounded SPI transfer.
pub const SPI_MAX_TRANSFER_LEN: usize = 64;
/// Number of 8-bit registers in a simulated register-file SPI device.
pub const SPI_REG_COUNT: usize = 32;
/// Command bit indicating a write in the register-file protocol (`0x80`).
pub const SPI_REG_WRITE_BIT: u8 = 0x80;

/// Standard SPI clock polarity/phase modes (Mode 0..3).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum SpiMode {
    Mode0,
    Mode1,
    Mode2,
    Mode3,
}

impl SpiMode {
    /// Constructs an [`SpiMode`] from clock polarity (`cpol`) and phase (`cpha`).
    #[must_use]
    pub const fn from_cpol_cpha(cpol: bool, cpha: bool) -> Self {
        match (cpol, cpha) {
            (false, false) => Self::Mode0,
            (false, true) => Self::Mode1,
            (true, false) => Self::Mode2,
            (true, true) => Self::Mode3,
        }
    }

    /// Returns the clock polarity (`CPOL`).
    #[must_use]
    pub const fn cpol(self) -> bool {
        matches!(self, Self::Mode2 | Self::Mode3)
    }

    /// Returns the clock phase (`CPHA`).
    #[must_use]
    pub const fn cpha(self) -> bool {
        matches!(self, Self::Mode1 | Self::Mode3)
    }

    /// Returns the numeric mode (`0..=3`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Mode0 => 0,
            Self::Mode1 => 1,
            Self::Mode2 => 2,
            Self::Mode3 => 3,
        }
    }

    /// Decodes a numeric mode (`0..=3`).
    pub const fn from_u8(raw: u8) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Mode0),
            1 => Ok(Self::Mode1),
            2 => Ok(Self::Mode2),
            3 => Ok(Self::Mode3),
            _ => Err(Errno::Einval),
        }
    }
}

/// Bit transmission order on the SPI wire.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum BitOrder {
    MsbFirst,
    LsbFirst,
}

impl BitOrder {
    const fn tag(self) -> u32 {
        match self {
            Self::MsbFirst => 1,
            Self::LsbFirst => 2,
        }
    }

    /// Converts a byte between host order and wire order.
    #[must_use]
    pub const fn transform_byte(self, byte: u8) -> u8 {
        match self {
            Self::MsbFirst => byte,
            Self::LsbFirst => byte.reverse_bits(),
        }
    }
}

/// Per-device SPI bus configuration.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SpiConfig {
    pub mode: SpiMode,
    pub bit_order: BitOrder,
    pub cs_active_low: bool,
    pub max_speed_hz: u32,
}

impl Default for SpiConfig {
    fn default() -> Self {
        Self {
            mode: SpiMode::Mode0,
            bit_order: BitOrder::MsbFirst,
            cs_active_low: true,
            max_speed_hz: 1_000_000,
        }
    }
}

impl SpiConfig {
    fn idle_cs_high(self) -> bool {
        self.cs_active_low
    }

    fn asserted_cs_high(self) -> bool {
        !self.cs_active_low
    }

    fn hash_into(self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.mode.as_u8()));
        hasher.write_u32(self.bit_order.tag());
        hasher.write_u32(u32::from(self.cs_active_low));
        hasher.write_u32(self.max_speed_hz);
    }
}

/// Bounded full-duplex SPI transfer descriptor with fixed TX/RX buffers.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SpiTransfer {
    tx: [u8; SPI_MAX_TRANSFER_LEN],
    rx: [u8; SPI_MAX_TRANSFER_LEN],
    len: usize,
    pub cs_change: bool,
}

impl SpiTransfer {
    /// Creates a new [`SpiTransfer`] initialized with `tx_data`.
    pub fn new(tx_data: &[u8], cs_change: bool) -> Result<Self, Errno> {
        if tx_data.len() > SPI_MAX_TRANSFER_LEN {
            return Err(Errno::Einval);
        }
        let mut tx = [0u8; SPI_MAX_TRANSFER_LEN];
        for (idx, &byte) in tx_data.iter().enumerate() {
            let slot = tx.get_mut(idx).ok_or(Errno::Einval)?;
            *slot = byte;
        }
        Ok(Self {
            tx,
            rx: [0u8; SPI_MAX_TRANSFER_LEN],
            len: tx_data.len(),
            cs_change,
        })
    }

    /// Returns the TX slice for this transfer.
    #[must_use]
    pub fn tx(&self) -> &[u8] {
        self.tx.get(..self.len).unwrap_or(&[])
    }

    /// Returns the RX slice populated after transfer completion.
    #[must_use]
    pub fn rx(&self) -> &[u8] {
        self.rx.get(..self.len).unwrap_or(&[])
    }

    /// Returns the number of bytes in this transfer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if this transfer contains zero bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Simulated peripheral device attached to a chip-select line.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SpiDeviceKind {
    /// Echoes every transmitted byte directly back onto MISO.
    Loopback,
    /// Simple register file: byte 0 selects `[write_bit | reg_addr]`,
    /// subsequent bytes read or write consecutive registers.
    RegisterFile([u8; SPI_REG_COUNT]),
}

impl SpiDeviceKind {
    fn execute(&mut self, bit_order: BitOrder, tx: &[u8], rx: &mut [u8]) {
        match self {
            Self::Loopback => {
                for (i, &host_byte) in tx.iter().enumerate() {
                    let wire = bit_order.transform_byte(host_byte);
                    let echoed = bit_order.transform_byte(wire);
                    if let Some(dst) = rx.get_mut(i) {
                        *dst = echoed;
                    }
                }
            }
            Self::RegisterFile(regs) => {
                let mut is_write = false;
                let mut addr: usize = 0;
                for (i, &host_byte) in tx.iter().enumerate() {
                    let wire = bit_order.transform_byte(host_byte);
                    let decoded = bit_order.transform_byte(wire);
                    if i == 0 {
                        is_write = (decoded & SPI_REG_WRITE_BIT) != 0;
                        addr = usize::from(decoded & !SPI_REG_WRITE_BIT);
                        if let Some(dst) = rx.get_mut(i) {
                            *dst = 0;
                        }
                    } else if is_write {
                        let prev = regs.get(addr).copied().unwrap_or(0xff);
                        if let Some(reg) = regs.get_mut(addr) {
                            *reg = decoded;
                        }
                        if let Some(dst) = rx.get_mut(i) {
                            *dst = prev;
                        }
                        addr = addr.saturating_add(1);
                    } else {
                        let val = regs.get(addr).copied().unwrap_or(0xff);
                        if let Some(dst) = rx.get_mut(i) {
                            *dst = val;
                        }
                        addr = addr.saturating_add(1);
                    }
                }
            }
        }
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        match self {
            Self::Loopback => hasher.write_u32(1),
            Self::RegisterFile(regs) => {
                hasher.write_u32(2);
                hasher.write_bytes(regs);
            }
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct SpiDeviceSlot {
    config: SpiConfig,
    kind: SpiDeviceKind,
}

impl SpiDeviceSlot {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        self.config.hash_into(hasher);
        self.kind.hash_into(hasher);
    }
}

/// Deterministic zero-allocation SPI bus controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpiController {
    active_cs: Option<u8>,
    cs_line_high: [bool; SPI_MAX_CS],
    devices: [Option<SpiDeviceSlot>; SPI_MAX_CS],
    transfer_count: u64,
    bytes_transferred: u64,
}

impl Default for SpiController {
    fn default() -> Self {
        Self::new()
    }
}

impl SpiController {
    /// Creates a new [`SpiController`] with no attached devices.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_cs: None,
            cs_line_high: [true; SPI_MAX_CS],
            devices: [None; SPI_MAX_CS],
            transfer_count: 0,
            bytes_transferred: 0,
        }
    }

    fn cs_index(cs: u8) -> Result<usize, Errno> {
        let idx = usize::from(cs);
        if idx >= SPI_MAX_CS {
            Err(Errno::Einval)
        } else {
            Ok(idx)
        }
    }

    /// Attaches a device to chip-select line `cs` (`0..SPI_MAX_CS`).
    pub fn attach_device(
        &mut self,
        cs: u8,
        config: SpiConfig,
        kind: SpiDeviceKind,
    ) -> Result<(), Errno> {
        let idx = Self::cs_index(cs)?;
        if config.max_speed_hz == 0 {
            return Err(Errno::Einval);
        }
        let slot = self.devices.get_mut(idx).ok_or(Errno::Einval)?;
        *slot = Some(SpiDeviceSlot { config, kind });
        if let Some(line) = self.cs_line_high.get_mut(idx) {
            *line = config.idle_cs_high();
        }
        if self.active_cs == Some(cs) {
            self.active_cs = None;
        }
        Ok(())
    }

    /// Detaches any device on chip-select line `cs`.
    pub fn detach_device(&mut self, cs: u8) -> Result<(), Errno> {
        let idx = Self::cs_index(cs)?;
        let slot = self.devices.get_mut(idx).ok_or(Errno::Einval)?;
        if slot.is_none() {
            return Err(Errno::Enodev);
        }
        *slot = None;
        if let Some(line) = self.cs_line_high.get_mut(idx) {
            *line = true;
        }
        if self.active_cs == Some(cs) {
            self.active_cs = None;
        }
        Ok(())
    }

    /// Returns the currently asserted chip-select line, if any.
    #[must_use]
    pub const fn active_cs(&self) -> Option<u8> {
        self.active_cs
    }

    /// Returns the electrical level of chip-select line `cs` (`true` = HIGH, `false` = LOW).
    pub fn cs_line_level(&self, cs: u8) -> Result<bool, Errno> {
        let idx = Self::cs_index(cs)?;
        self.cs_line_high.get(idx).copied().ok_or(Errno::Einval)
    }

    /// Deasserts any currently active chip-select line back to its idle electrical level.
    pub fn deassert_cs(&mut self) {
        if let Some(prev_cs) = self.active_cs.take()
            && let Ok(idx) = Self::cs_index(prev_cs)
            && let Some(Some(dev)) = self.devices.get(idx)
            && let Some(line) = self.cs_line_high.get_mut(idx)
        {
            *line = dev.config.idle_cs_high();
        }
    }

    /// Executes a full-duplex SPI transfer on chip-select line `cs`.
    ///
    /// When `xfer.cs_change` is `true`, CS is deasserted after the transfer;
    /// when `false`, CS remains asserted for subsequent transfers until
    /// [`Self::deassert_cs`] or another CS line is selected.
    pub fn transfer(&mut self, cs: u8, xfer: &mut SpiTransfer) -> Result<(), Errno> {
        let idx = Self::cs_index(cs)?;
        if self.devices.get(idx).and_then(Option::as_ref).is_none() {
            return Err(Errno::Enodev);
        }
        if self.active_cs != Some(cs) {
            self.deassert_cs();
        }

        let dev = self
            .devices
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enodev)?;
        let cfg = dev.config;

        // Assert CS line electrically according to active-low / active-high polarity.
        if let Some(line) = self.cs_line_high.get_mut(idx) {
            *line = cfg.asserted_cs_high();
        }
        self.active_cs = Some(cs);

        let len = xfer.len;
        if let (Some(tx_slice), Some(rx_slice)) = (xfer.tx.get(..len), xfer.rx.get_mut(..len)) {
            dev.kind.execute(cfg.bit_order, tx_slice, rx_slice);
        }

        self.transfer_count = self.transfer_count.saturating_add(1);
        self.bytes_transferred = self
            .bytes_transferred
            .saturating_add(u64::try_from(len).unwrap_or(0));

        if xfer.cs_change {
            self.deassert_cs();
        }
        Ok(())
    }

    /// Returns total completed transfers and bytes shifted.
    #[must_use]
    pub const fn stats(&self) -> (u64, u64) {
        (self.transfer_count, self.bytes_transferred)
    }

    /// Verifies controller and chip-select line invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if let Some(active) = self.active_cs {
            let Ok(idx) = Self::cs_index(active) else {
                return false;
            };
            let Some(Some(dev)) = self.devices.get(idx) else {
                return false;
            };
            let Some(&line) = self.cs_line_high.get(idx) else {
                return false;
            };
            if line != dev.config.asserted_cs_high() {
                return false;
            }
        }
        for (idx, slot) in self.devices.iter().enumerate() {
            if let Some(dev) = slot {
                if dev.config.max_speed_hz == 0 {
                    return false;
                }
                if self.active_cs.map(usize::from) != Some(idx) {
                    let Some(&line) = self.cs_line_high.get(idx) else {
                        return false;
                    };
                    if line != dev.config.idle_cs_high() {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Computes a deterministic 64-bit FNV-1a state digest of the SPI controller.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        match self.active_cs {
            None => hasher.write_u32(0),
            Some(cs) => {
                hasher.write_u32(1);
                hasher.write_u32(u32::from(cs));
            }
        }
        for &high in &self.cs_line_high {
            hasher.write_u32(u32::from(high));
        }
        hasher.write_u64(self.transfer_count);
        hasher.write_u64(self.bytes_transferred);
        for slot in &self.devices {
            match slot {
                None => hasher.write_u32(0),
                Some(dev) => {
                    hasher.write_u32(1);
                    dev.hash_into(&mut hasher);
                }
            }
        }
        hasher.finish()
    }
}
