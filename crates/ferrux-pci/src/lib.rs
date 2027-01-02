//! Deterministic, zero-allocation PCI configuration space model for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` primitives for:
//! - [`Bdf`] (`bus`, `device`, `function`) addressing with bounds validation and ECAM offset
//!   calculation.
//! - 256-byte standard PCI Type 0 configuration header little-endian encode/decode
//!   ([`PciHeaderType0`]), including bounded slice decoding and unpopulated-slot detection.
//! - [`PciBar`] decoding, BAR sizing (`decode_bar_size`), and alignment/overflow validation
//!   (`validate_bar_alignment`, `decode_bar_with_size`) for 32-bit memory, 64-bit memory, and I/O
//!   space BARs.
//! - Bounded PCI capability linked-list traversal ([`PciCapIter`]) with cycle and truncation
//!   detection.
//! - Bounded PCIe extended capability linked-list traversal ([`PciExtCapIter`]) over ECAM slices
//!   with fixed-bitset cycle detection.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod aer;

use ferrux_types::Errno;

/// Standard PCI configuration space size (non-extended).
pub const PCI_CONFIG_SIZE: usize = 256;
/// Standard PCI configuration header size in bytes (Type 0/1/2 common + header fields).
pub const PCI_HEADER_SIZE: usize = 64;
/// PCIe ECAM per-function configuration space size (4 KiB).
pub const PCI_ECAM_FUNC_SIZE: u16 = 4096;
/// Starting byte offset of the PCIe extended capability list in ECAM space.
pub const PCI_EXT_CAP_START: usize = 0x100;
/// Maximum valid PCI device number per bus (`0..32`).
pub const PCI_MAX_DEVICES: u8 = 32;
/// Maximum valid PCI function number per device (`0..8`).
pub const PCI_MAX_FUNCTIONS: u8 = 8;
/// Vendor ID returned by unpopulated PCI functions.
pub const PCI_VENDOR_ID_NONE: u16 = 0xFFFF;

/// PCI Status Register bit indicating a valid capabilities linked list at offset `0x34`.
pub const PCI_STATUS_CAP_LIST: u16 = 1 << 4;

/// Maximum number of 4-byte-aligned offsets in a 256-byte configuration space.
const CAP_OFFSET_MASK: u8 = 0xFC;
/// Bitmask for DWORD-aligned 12-bit extended capability next pointers.
const EXT_CAP_OFFSET_MASK: u16 = 0x0FFC;
/// Minimum valid size for a PCI memory BAR (16 bytes, due to 4 low attribute bits).
const PCI_MEM_BAR_MIN_SIZE: u64 = 16;
/// Minimum valid size for a PCI I/O BAR (4 bytes, due to 2 low attribute bits).
const PCI_IO_BAR_MIN_SIZE: u64 = 4;

/// PCI Bus/Device/Function address.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bdf {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl Bdf {
    /// Constructs a validated `Bdf` (`device < 32`, `function < 8`).
    pub const fn new(bus: u8, device: u8, function: u8) -> Result<Self, Errno> {
        if device >= PCI_MAX_DEVICES || function >= PCI_MAX_FUNCTIONS {
            return Err(Errno::Einval);
        }
        Ok(Self {
            bus,
            device,
            function,
        })
    }

    /// Returns `true` if `device < 32` and `function < 8`.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.device < PCI_MAX_DEVICES && self.function < PCI_MAX_FUNCTIONS
    }

    /// Computes the PCIe ECAM byte offset for `reg_offset` within this function's 4 KiB window.
    pub const fn ecam_offset(self, reg_offset: u16) -> Result<u64, Errno> {
        if !self.is_valid() || reg_offset >= PCI_ECAM_FUNC_SIZE {
            return Err(Errno::Einval);
        }
        let bus = (self.bus as u64) << 20;
        let dev = (self.device as u64) << 15;
        let func = (self.function as u64) << 12;
        Ok(bus | dev | func | (reg_offset as u64))
    }
}

/// Returns `true` when `vendor_id` represents a populated PCI function (not `0xFFFF`).
#[must_use]
pub const fn is_vendor_present(vendor_id: u16) -> bool {
    vendor_id != PCI_VENDOR_ID_NONE
}

/// Standard 256-byte PCI Type 0 configuration header (endpoints).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct PciHeaderType0 {
    pub vendor_id: u16,
    pub device_id: u16,
    pub command: u16,
    pub status: u16,
    pub revision_id: u8,
    pub prog_if: u8,
    pub subclass: u8,
    pub class_code: u8,
    pub cache_line_size: u8,
    pub latency_timer: u8,
    pub header_type: u8,
    pub bist: u8,
    pub bars: [u32; 6],
    pub cardbus_cis_ptr: u32,
    pub subsystem_vendor_id: u16,
    pub subsystem_id: u16,
    pub expansion_rom_base: u32,
    pub capabilities_ptr: u8,
    pub interrupt_line: u8,
    pub interrupt_pin: u8,
    pub min_grant: u8,
    pub max_latency: u8,
}

impl PciHeaderType0 {
    /// Returns `true` if bit 7 of `header_type` indicates a multi-function device.
    #[must_use]
    pub const fn is_multifunction(&self) -> bool {
        (self.header_type & 0x80) != 0
    }

    /// Returns `true` if the Status register advertises a PCI capability linked list.
    #[must_use]
    pub const fn has_cap_list(&self) -> bool {
        (self.status & PCI_STATUS_CAP_LIST) != 0
    }

    /// Returns `true` if `vendor_id` is not `0xFFFF`.
    #[must_use]
    pub const fn is_present(&self) -> bool {
        is_vendor_present(self.vendor_id)
    }

    /// Encodes this Type 0 header into the first 64 bytes of a 256-byte LE config buffer.
    pub fn encode(&self, buf: &mut [u8; PCI_CONFIG_SIZE]) {
        write_u16_le(buf, 0x00, self.vendor_id);
        write_u16_le(buf, 0x02, self.device_id);
        write_u16_le(buf, 0x04, self.command);
        write_u16_le(buf, 0x06, self.status);
        write_u8(buf, 0x08, self.revision_id);
        write_u8(buf, 0x09, self.prog_if);
        write_u8(buf, 0x0A, self.subclass);
        write_u8(buf, 0x0B, self.class_code);
        write_u8(buf, 0x0C, self.cache_line_size);
        write_u8(buf, 0x0D, self.latency_timer);
        write_u8(buf, 0x0E, self.header_type);
        write_u8(buf, 0x0F, self.bist);

        for (i, &bar) in self.bars.iter().enumerate() {
            if let Some(off) = i.checked_mul(4).and_then(|v| v.checked_add(0x10)) {
                write_u32_le(buf, off, bar);
            }
        }

        write_u32_le(buf, 0x28, self.cardbus_cis_ptr);
        write_u16_le(buf, 0x2C, self.subsystem_vendor_id);
        write_u16_le(buf, 0x2E, self.subsystem_id);
        write_u32_le(buf, 0x30, self.expansion_rom_base);
        write_u8(buf, 0x34, self.capabilities_ptr);
        write_u8(buf, 0x3C, self.interrupt_line);
        write_u8(buf, 0x3D, self.interrupt_pin);
        write_u8(buf, 0x3E, self.min_grant);
        write_u8(buf, 0x3F, self.max_latency);
    }

    /// Decodes a standard Type 0 header from a 256-byte LE config buffer.
    ///
    /// Rejects non-Type-0 headers (`(header_type & 0x7F) != 0`) with [`Errno::Einval`].
    pub fn decode(buf: &[u8; PCI_CONFIG_SIZE]) -> Result<Self, Errno> {
        Self::decode_slice(buf)
    }

    /// Decodes a standard Type 0 header from a bounded byte slice of at least
    /// [`PCI_HEADER_SIZE`] (64) bytes.
    ///
    /// Rejects truncated buffers and non-Type-0 headers with [`Errno::Einval`].
    pub fn decode_slice(buf: &[u8]) -> Result<Self, Errno> {
        let header = buf.get(0..PCI_HEADER_SIZE).ok_or(Errno::Einval)?;
        let header_type = read_u8_slice(header, 0x0E)?;
        if (header_type & 0x7F) != 0 {
            return Err(Errno::Einval);
        }

        let mut bars = [0u32; 6];
        for (i, slot) in bars.iter_mut().enumerate() {
            let off = i
                .checked_mul(4)
                .and_then(|v| v.checked_add(0x10))
                .ok_or(Errno::Einval)?;
            *slot = read_u32_le_slice(header, off)?;
        }

        Ok(Self {
            vendor_id: read_u16_le_slice(header, 0x00)?,
            device_id: read_u16_le_slice(header, 0x02)?,
            command: read_u16_le_slice(header, 0x04)?,
            status: read_u16_le_slice(header, 0x06)?,
            revision_id: read_u8_slice(header, 0x08)?,
            prog_if: read_u8_slice(header, 0x09)?,
            subclass: read_u8_slice(header, 0x0A)?,
            class_code: read_u8_slice(header, 0x0B)?,
            cache_line_size: read_u8_slice(header, 0x0C)?,
            latency_timer: read_u8_slice(header, 0x0D)?,
            header_type,
            bist: read_u8_slice(header, 0x0F)?,
            bars,
            cardbus_cis_ptr: read_u32_le_slice(header, 0x28)?,
            subsystem_vendor_id: read_u16_le_slice(header, 0x2C)?,
            subsystem_id: read_u16_le_slice(header, 0x2E)?,
            expansion_rom_base: read_u32_le_slice(header, 0x30)?,
            capabilities_ptr: read_u8_slice(header, 0x34)?,
            interrupt_line: read_u8_slice(header, 0x3C)?,
            interrupt_pin: read_u8_slice(header, 0x3D)?,
            min_grant: read_u8_slice(header, 0x3E)?,
            max_latency: read_u8_slice(header, 0x3F)?,
        })
    }

    /// Decodes a standard Type 0 header from a bounded byte slice, returning
    /// [`Errno::Enodev`] if the slot is unpopulated (`vendor_id == 0xFFFF`).
    pub fn decode_present(buf: &[u8]) -> Result<Self, Errno> {
        let header = buf.get(0..PCI_HEADER_SIZE).ok_or(Errno::Einval)?;
        let vendor_id = read_u16_le_slice(header, 0x00)?;
        if !is_vendor_present(vendor_id) {
            return Err(Errno::Enodev);
        }
        Self::decode_slice(header)
    }
}

/// Decoded PCI Base Address Register (BAR).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum PciBar {
    /// Unimplemented / zero BAR.
    None,
    /// 32-bit memory-mapped BAR.
    Memory32 { base: u32, prefetchable: bool },
    /// 64-bit memory-mapped BAR spanning two consecutive BAR slots.
    Memory64 { base: u64, prefetchable: bool },
    /// Port I/O BAR.
    Io { base: u32 },
}

impl PciBar {
    /// Returns the decoded base address for populated BARs, or `None` for [`PciBar::None`].
    #[must_use]
    pub const fn base_address(&self) -> Option<u64> {
        match *self {
            Self::None => None,
            Self::Memory32 { base, .. } | Self::Io { base } => Some(base as u64),
            Self::Memory64 { base, .. } => Some(base),
        }
    }

    /// Returns `true` if `size` is a valid power-of-two window for this BAR type,
    /// `base` is naturally aligned to `size`, and `base + (size - 1)` does not overflow
    /// the BAR's address space.
    #[must_use]
    pub const fn is_aligned(&self, size: u64) -> bool {
        validate_bar_alignment(*self, size).is_ok()
    }
}

/// Decoded BAR with its probed window size in bytes.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PciBarInfo {
    pub bar: PciBar,
    pub size: u64,
    pub slots_consumed: usize,
}

/// Decodes BAR at `index` from a Type 0 BAR array, returning `(decoded_bar, slots_consumed)`.
///
/// 64-bit memory BARs consume 2 slots; all other BARs consume 1 slot.
pub fn decode_bar(bars: &[u32; 6], index: usize) -> Result<(PciBar, usize), Errno> {
    let raw = *bars.get(index).ok_or(Errno::Einval)?;
    if raw == 0 {
        return Ok((PciBar::None, 1));
    }

    if (raw & 0x1) != 0 {
        // I/O space BAR: bits [31:2] hold base address.
        return Ok((PciBar::Io { base: raw & !0x3 }, 1));
    }

    let mem_type = (raw >> 1) & 0x3;
    let prefetchable = (raw & 0x8) != 0;
    let lo_base = raw & !0xF;

    match mem_type {
        0 => Ok((
            PciBar::Memory32 {
                base: lo_base,
                prefetchable,
            },
            1,
        )),
        2 => {
            let hi_idx = index.checked_add(1).ok_or(Errno::Einval)?;
            let hi = *bars.get(hi_idx).ok_or(Errno::Einval)?;
            let base = (u64::from(hi) << 32) | u64::from(lo_base);
            Ok((PciBar::Memory64 { base, prefetchable }, 2))
        }
        _ => Err(Errno::Einval),
    }
}

/// Computes the byte size of BAR at `index` from the raw mask values read back after
/// writing `0xFFFF_FFFF` to the BAR register(s) during sizing.
///
/// Returns `(size_bytes, slots_consumed)`. Unimplemented (`0`) masks return `(0, 1)`.
/// Rejects truncated 64-bit masks, reserved memory types, zero address masks, and
/// non-power-of-two sizes with [`Errno::Einval`].
pub fn decode_bar_size(masks: &[u32; 6], index: usize) -> Result<(u64, usize), Errno> {
    let raw = *masks.get(index).ok_or(Errno::Einval)?;
    if raw == 0 {
        return Ok((0, 1));
    }

    if (raw & 0x1) != 0 {
        let masked = raw & !0x3;
        if masked == 0 {
            return Err(Errno::Einval);
        }
        let size = u64::from((!masked).wrapping_add(1));
        if size < PCI_IO_BAR_MIN_SIZE || !size.is_power_of_two() {
            return Err(Errno::Einval);
        }
        return Ok((size, 1));
    }

    let mem_type = (raw >> 1) & 0x3;
    let lo_mask = raw & !0xF;

    match mem_type {
        0 => {
            if lo_mask == 0 {
                return Err(Errno::Einval);
            }
            let size = u64::from((!lo_mask).wrapping_add(1));
            if size < PCI_MEM_BAR_MIN_SIZE || !size.is_power_of_two() {
                return Err(Errno::Einval);
            }
            Ok((size, 1))
        }
        2 => {
            let hi_idx = index.checked_add(1).ok_or(Errno::Einval)?;
            let hi_mask = *masks.get(hi_idx).ok_or(Errno::Einval)?;
            let combined = (u64::from(hi_mask) << 32) | u64::from(lo_mask);
            if combined == 0 {
                return Err(Errno::Einval);
            }
            let inv = !combined;
            let size = inv.checked_add(1).ok_or(Errno::Einval)?;
            if size < PCI_MEM_BAR_MIN_SIZE || !size.is_power_of_two() {
                return Err(Errno::Einval);
            }
            Ok((size, 2))
        }
        _ => Err(Errno::Einval),
    }
}

/// Validates that `bar` has a valid power-of-two `size` for its space, that its base address
/// is naturally aligned to `size`, and that the inclusive end address does not overflow.
pub const fn validate_bar_alignment(bar: PciBar, size: u64) -> Result<(), Errno> {
    match bar {
        PciBar::None => {
            if size == 0 {
                Ok(())
            } else {
                Err(Errno::Einval)
            }
        }
        PciBar::Io { base } => {
            if size < PCI_IO_BAR_MIN_SIZE || !size.is_power_of_two() || size > (u32::MAX as u64) {
                return Err(Errno::Einval);
            }
            let base_u64 = base as u64;
            let mask = size.wrapping_sub(1);
            if (base_u64 & mask) != 0 {
                return Err(Errno::Einval);
            }
            match base_u64.checked_add(mask) {
                Some(end) if end <= (u32::MAX as u64) => Ok(()),
                _ => Err(Errno::Einval),
            }
        }
        PciBar::Memory32 { base, .. } => {
            if size < PCI_MEM_BAR_MIN_SIZE || !size.is_power_of_two() || size > (u32::MAX as u64) {
                return Err(Errno::Einval);
            }
            let base_u64 = base as u64;
            let mask = size.wrapping_sub(1);
            if (base_u64 & mask) != 0 {
                return Err(Errno::Einval);
            }
            match base_u64.checked_add(mask) {
                Some(end) if end <= (u32::MAX as u64) => Ok(()),
                _ => Err(Errno::Einval),
            }
        }
        PciBar::Memory64 { base, .. } => {
            if size < PCI_MEM_BAR_MIN_SIZE || !size.is_power_of_two() {
                return Err(Errno::Einval);
            }
            let mask = size.wrapping_sub(1);
            if (base & mask) != 0 {
                return Err(Errno::Einval);
            }
            match base.checked_add(mask) {
                Some(_) => Ok(()),
                None => Err(Errno::Einval),
            }
        }
    }
}

/// Decodes a BAR and its sizing mask together, verifying that both consume the same number
/// of slots and that the programmed base address is naturally aligned and non-overflowing.
pub fn decode_bar_with_size(
    bars: &[u32; 6],
    masks: &[u32; 6],
    index: usize,
) -> Result<PciBarInfo, Errno> {
    let (bar, bar_slots) = decode_bar(bars, index)?;
    let (size, mask_slots) = decode_bar_size(masks, index)?;
    if bar != PciBar::None && bar_slots != mask_slots {
        return Err(Errno::Einval);
    }
    validate_bar_alignment(bar, size)?;
    Ok(PciBarInfo {
        bar,
        size,
        slots_consumed: bar_slots,
    })
}

/// Entry read from the PCI capability linked list.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PciCap {
    pub id: u8,
    pub offset: u8,
    pub next: u8,
}

/// Bounded iterator over a PCI device's capability linked list with cycle detection.
#[derive(Debug, Clone)]
pub struct PciCapIter<'a> {
    config: &'a [u8; PCI_CONFIG_SIZE],
    current: u8,
    visited_mask: u64,
    steps: usize,
    max_steps: usize,
    cycle_detected: bool,
}

impl PciCapIter<'_> {
    /// Returns `true` if traversal stopped because a cycle was encountered.
    #[must_use]
    pub const fn cycle_detected(&self) -> bool {
        self.cycle_detected
    }

    /// Returns `true` if traversal hit `max_steps` while another capability offset remained.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.steps >= self.max_steps && self.current >= 0x40
    }
}

/// Returns a bounded iterator over PCI capabilities in `config`, terminating after `max_steps`
/// entries or immediately upon encountering a cycle, zero pointer, or invalid offset.
#[must_use]
pub fn iter_capabilities(config: &[u8; PCI_CONFIG_SIZE], max_steps: usize) -> PciCapIter<'_> {
    let status = read_u16_le(config, 0x06).unwrap_or(0);
    let head = if (status & PCI_STATUS_CAP_LIST) != 0 {
        read_u8(config, 0x34).unwrap_or(0) & CAP_OFFSET_MASK
    } else {
        0
    };
    PciCapIter {
        config,
        current: head,
        visited_mask: 0,
        steps: 0,
        max_steps,
        cycle_detected: false,
    }
}

impl Iterator for PciCapIter<'_> {
    type Item = PciCap;

    fn next(&mut self) -> Option<Self::Item> {
        if self.steps >= self.max_steps || self.current < 0x40 {
            return None;
        }
        let offset = self.current & CAP_OFFSET_MASK;
        let bit_idx = u32::from(offset >> 2);
        let bit = 1u64.checked_shl(bit_idx)?;
        if (self.visited_mask & bit) != 0 {
            // Cycle detected; terminate cleanly.
            self.cycle_detected = true;
            self.current = 0;
            return None;
        }
        self.visited_mask |= bit;

        let off_usize = usize::from(offset);
        let id = read_u8(self.config, off_usize).ok()?;
        let next_off = off_usize.checked_add(1)?;
        let raw_next = read_u8(self.config, next_off).ok()?;
        let next = raw_next & CAP_OFFSET_MASK;

        self.steps = self.steps.saturating_add(1);
        self.current = next;

        Some(PciCap { id, offset, next })
    }
}

/// Entry read from the PCIe Extended Capability linked list in ECAM space (`>= 0x100`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PciExtCap {
    pub id: u16,
    pub version: u8,
    pub offset: u16,
    pub next: u16,
}

/// Bounded iterator over a PCIe function's extended capability linked list with
/// fixed-bitset cycle detection (zero heap allocation).
#[derive(Debug, Clone)]
pub struct PciExtCapIter<'a> {
    ecam: &'a [u8],
    current: u16,
    /// Covers DWORD offsets `0x100..0x1000` (960 possible positions <= 1024 bits).
    visited: [u64; 16],
    steps: usize,
    max_steps: usize,
    cycle_detected: bool,
}

impl PciExtCapIter<'_> {
    /// Returns `true` if traversal stopped because a cycle was encountered.
    #[must_use]
    pub const fn cycle_detected(&self) -> bool {
        self.cycle_detected
    }

    /// Returns `true` if traversal hit `max_steps` while another extended capability remained.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.steps >= self.max_steps && self.current >= 0x100
    }
}

/// Returns a bounded iterator over PCIe extended capabilities in `ecam`, terminating after
/// `max_steps` entries or immediately upon encountering a cycle, zero header, zero pointer,
/// out-of-bounds offset, or unaligned pointer.
#[must_use]
pub fn iter_ext_capabilities(ecam: &[u8], max_steps: usize) -> PciExtCapIter<'_> {
    let head = if ecam.len() >= 0x104 { 0x100 } else { 0 };
    PciExtCapIter {
        ecam,
        current: head,
        visited: [0u64; 16],
        steps: 0,
        max_steps,
        cycle_detected: false,
    }
}

impl Iterator for PciExtCapIter<'_> {
    type Item = PciExtCap;

    fn next(&mut self) -> Option<Self::Item> {
        if self.steps >= self.max_steps || self.current < 0x100 {
            return None;
        }
        let offset = self.current & EXT_CAP_OFFSET_MASK;
        let off_usize = usize::from(offset);
        if off_usize < PCI_EXT_CAP_START || off_usize.checked_add(4)? > self.ecam.len() {
            self.current = 0;
            return None;
        }

        let slot_idx = usize::from(offset.checked_sub(0x100)? >> 2);
        let word_idx = slot_idx >> 6;
        let bit_idx = u32::try_from(slot_idx & 63).ok()?;
        let bit = 1u64.checked_shl(bit_idx)?;
        let word = self.visited.get_mut(word_idx)?;
        if (*word & bit) != 0 {
            self.cycle_detected = true;
            self.current = 0;
            return None;
        }
        *word |= bit;

        let raw = read_u32_le_slice(self.ecam, off_usize).ok()?;
        if raw == 0 {
            self.current = 0;
            return None;
        }

        let id = u16::try_from(raw & 0xFFFF).ok()?;
        let version = u8::try_from((raw >> 16) & 0x0F).ok()?;
        let raw_next = u16::try_from((raw >> 20) & 0x0FFF).ok()?;
        let next = if (raw_next & 0x3) != 0 || raw_next < 0x100 {
            0
        } else {
            raw_next
        };

        self.steps = self.steps.saturating_add(1);
        self.current = next;

        Some(PciExtCap {
            id,
            version,
            offset,
            next,
        })
    }
}

fn read_u8(buf: &[u8; PCI_CONFIG_SIZE], offset: usize) -> Result<u8, Errno> {
    read_u8_slice(buf, offset)
}

fn read_u16_le(buf: &[u8; PCI_CONFIG_SIZE], offset: usize) -> Result<u16, Errno> {
    read_u16_le_slice(buf, offset)
}

fn read_u8_slice(buf: &[u8], offset: usize) -> Result<u8, Errno> {
    buf.get(offset).copied().ok_or(Errno::Einval)
}

fn read_u16_le_slice(buf: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let bytes = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *bytes.first().ok_or(Errno::Einval)?;
    let b1 = *bytes.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_u32_le_slice(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let bytes = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *bytes.first().ok_or(Errno::Einval)?;
    let b1 = *bytes.get(1).ok_or(Errno::Einval)?;
    let b2 = *bytes.get(2).ok_or(Errno::Einval)?;
    let b3 = *bytes.get(3).ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn write_u8(buf: &mut [u8; PCI_CONFIG_SIZE], offset: usize, val: u8) {
    if let Some(slot) = buf.get_mut(offset) {
        *slot = val;
    }
}

fn write_u16_le(buf: &mut [u8; PCI_CONFIG_SIZE], offset: usize, val: u16) {
    if let Some(end) = offset.checked_add(2)
        && let Some(dst) = buf.get_mut(offset..end)
    {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn write_u32_le(buf: &mut [u8; PCI_CONFIG_SIZE], offset: usize, val: u32) {
    if let Some(end) = offset.checked_add(4)
        && let Some(dst) = buf.get_mut(offset..end)
    {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}
