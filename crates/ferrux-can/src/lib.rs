//! Deterministic, zero-allocation SocketCAN frame and filter crate.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`CanFrame`]: 16-byte classical CAN 2.0 frame (`DLC 0..=8`) LE encode/decode.
//! - [`CanFdFrame`]: 72-byte CAN FD frame (`len 0..=64`) LE encode/decode.
//! - [`CanFilter`] and fixed-capacity [`CanFilterSet`] matching.
//! - Deterministic `hash_state` helpers using [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of a classical SocketCAN frame (`sizeof(struct can_frame)`).
pub const CAN_FRAME_LEN: usize = 16;
/// Byte length of a SocketCAN FD frame (`sizeof(struct canfd_frame)`).
pub const CANFD_FRAME_LEN: usize = 72;
/// Maximum payload length for classical CAN 2.0.
pub const CAN_MAX_DLEN: usize = 8;
/// Maximum payload length for CAN FD.
pub const CANFD_MAX_DLEN: usize = 64;

/// Extended frame format flag (29-bit identifier).
pub const CAN_EFF_FLAG: u32 = 0x8000_0000;
/// Remote transmission request flag.
pub const CAN_RTR_FLAG: u32 = 0x4000_0000;
/// Error message frame flag.
pub const CAN_ERR_FLAG: u32 = 0x2000_0000;
/// Inverted filter flag (set in `CanFilter::can_id` to negate the match).
pub const CAN_INV_FILTER: u32 = 0x2000_0000;

/// Mask for standard 11-bit CAN identifier.
pub const CAN_SFF_MASK: u32 = 0x0000_07FF;
/// Mask for extended 29-bit CAN identifier.
pub const CAN_EFF_MASK: u32 = 0x1FFF_FFFF;
/// Mask for error message frame bits.
pub const CAN_ERR_MASK: u32 = 0x1FFF_FFFF;

/// CAN FD bit rate switch flag.
pub const CANFD_BRS: u8 = 0x01;
/// CAN FD error state indicator flag.
pub const CANFD_ESI: u8 = 0x02;
/// CAN FD frame format indicator flag.
pub const CANFD_FDF: u8 = 0x04;
const CANFD_VALID_FLAGS: u8 = CANFD_BRS | CANFD_ESI | CANFD_FDF;

/// Default maximum number of filters in [`CanFilterSet`].
pub const DEFAULT_MAX_FILTERS: usize = 16;

/// Validates a SocketCAN `can_id` word.
///
/// Standard frames (neither `CAN_EFF_FLAG` nor `CAN_ERR_FLAG` set) must not
/// exceed the 11-bit `CAN_SFF_MASK`.
pub const fn validate_can_id(can_id: u32) -> Result<(), Errno> {
    let is_eff = (can_id & CAN_EFF_FLAG) != 0;
    let is_err = (can_id & CAN_ERR_FLAG) != 0;
    if !is_eff && !is_err && (can_id & CAN_EFF_MASK) > CAN_SFF_MASK {
        return Err(Errno::Einval);
    }
    Ok(())
}

fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(slice);
    Ok(u32::from_le_bytes(bytes))
}

fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// 16-byte classical SocketCAN 2.0 frame (`struct can_frame`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct CanFrame {
    pub can_id: u32,
    pub can_dlc: u8,
    pub pad: u8,
    pub res0: u8,
    pub len8_dlc: u8,
    pub data: [u8; CAN_MAX_DLEN],
}

impl CanFrame {
    /// Constructs a validated classical CAN frame from `can_id` and `payload` (`<= 8` bytes).
    pub fn new(can_id: u32, payload: &[u8]) -> Result<Self, Errno> {
        validate_can_id(can_id)?;
        if payload.len() > CAN_MAX_DLEN {
            return Err(Errno::Einval);
        }
        let mut data = [0u8; CAN_MAX_DLEN];
        if let Some(dst) = data.get_mut(..payload.len()) {
            dst.copy_from_slice(payload);
        }
        let can_dlc = u8::try_from(payload.len()).map_err(|_| Errno::Einval)?;
        Ok(Self {
            can_id,
            can_dlc,
            pad: 0,
            res0: 0,
            len8_dlc: 0,
            data,
        })
    }

    #[must_use]
    pub const fn is_extended(&self) -> bool {
        (self.can_id & CAN_EFF_FLAG) != 0
    }

    #[must_use]
    pub const fn is_rtr(&self) -> bool {
        (self.can_id & CAN_RTR_FLAG) != 0
    }

    #[must_use]
    pub const fn is_error(&self) -> bool {
        (self.can_id & CAN_ERR_FLAG) != 0
    }

    #[must_use]
    pub const fn id_value(&self) -> u32 {
        if self.is_extended() || self.is_error() {
            self.can_id & CAN_EFF_MASK
        } else {
            self.can_id & CAN_SFF_MASK
        }
    }

    /// Encodes the frame into the first 16 bytes of `dst` in little-endian layout,
    /// zeroing unused padding bytes `data[can_dlc..]`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        validate_can_id(self.can_id)?;
        let dlc = usize::from(self.can_dlc);
        if dlc > CAN_MAX_DLEN {
            return Err(Errno::Einval);
        }
        if dst.len() < CAN_FRAME_LEN {
            return Err(Errno::Enospc);
        }
        write_u32_le(dst, 0, self.can_id)?;
        if let Some(b) = dst.get_mut(4) {
            *b = self.can_dlc;
        }
        if let Some(b) = dst.get_mut(5) {
            *b = self.pad;
        }
        if let Some(b) = dst.get_mut(6) {
            *b = self.res0;
        }
        if let Some(b) = dst.get_mut(7) {
            *b = self.len8_dlc;
        }
        if let Some(data_dst) = dst.get_mut(8..CAN_FRAME_LEN) {
            data_dst.fill(0);
            if let (Some(d), Some(s)) = (data_dst.get_mut(..dlc), self.data.get(..dlc)) {
                d.copy_from_slice(s);
            }
        }
        Ok(CAN_FRAME_LEN)
    }

    /// Decodes a 16-byte little-endian classical CAN frame from `src`,
    /// zeroing unused padding bytes `data[can_dlc..]`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < CAN_FRAME_LEN {
            return Err(Errno::Einval);
        }
        let can_id = read_u32_le(src, 0)?;
        validate_can_id(can_id)?;
        let can_dlc = *src.get(4).ok_or(Errno::Einval)?;
        let dlc = usize::from(can_dlc);
        if dlc > CAN_MAX_DLEN {
            return Err(Errno::Einval);
        }
        let pad = *src.get(5).ok_or(Errno::Einval)?;
        let res0 = *src.get(6).ok_or(Errno::Einval)?;
        let len8_dlc = *src.get(7).ok_or(Errno::Einval)?;
        let data_slice = src.get(8..CAN_FRAME_LEN).ok_or(Errno::Einval)?;
        let mut data = [0u8; CAN_MAX_DLEN];
        if let (Some(d), Some(s)) = (data.get_mut(..dlc), data_slice.get(..dlc)) {
            d.copy_from_slice(s);
        }
        Ok(Self {
            can_id,
            can_dlc,
            pad,
            res0,
            len8_dlc,
            data,
        })
    }

    /// Computes a deterministic FNV-1a digest of this frame.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.can_id);
        hasher.write_bytes(&[self.can_dlc, self.pad, self.res0, self.len8_dlc]);
        hasher.write_bytes(&self.data);
        hasher.finish()
    }
}

/// 72-byte SocketCAN FD frame (`struct canfd_frame`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CanFdFrame {
    pub can_id: u32,
    pub len: u8,
    pub flags: u8,
    pub res0: u8,
    pub res1: u8,
    pub data: [u8; CANFD_MAX_DLEN],
}

impl Default for CanFdFrame {
    fn default() -> Self {
        Self {
            can_id: 0,
            len: 0,
            flags: 0,
            res0: 0,
            res1: 0,
            data: [0u8; CANFD_MAX_DLEN],
        }
    }
}

impl CanFdFrame {
    /// Constructs a validated CAN FD frame from `can_id`, `flags`, and `payload` (`<= 64` bytes).
    ///
    /// Rejects `CAN_RTR_FLAG` because CAN FD does not support remote transmission requests.
    pub fn new(can_id: u32, flags: u8, payload: &[u8]) -> Result<Self, Errno> {
        validate_can_id(can_id)?;
        if (can_id & CAN_RTR_FLAG) != 0 {
            return Err(Errno::Einval);
        }
        if (flags & !CANFD_VALID_FLAGS) != 0 || payload.len() > CANFD_MAX_DLEN {
            return Err(Errno::Einval);
        }
        let mut data = [0u8; CANFD_MAX_DLEN];
        if let Some(dst) = data.get_mut(..payload.len()) {
            dst.copy_from_slice(payload);
        }
        let len = u8::try_from(payload.len()).map_err(|_| Errno::Einval)?;
        Ok(Self {
            can_id,
            len,
            flags,
            res0: 0,
            res1: 0,
            data,
        })
    }

    #[must_use]
    pub const fn is_extended(&self) -> bool {
        (self.can_id & CAN_EFF_FLAG) != 0
    }

    #[must_use]
    pub const fn is_rtr(&self) -> bool {
        (self.can_id & CAN_RTR_FLAG) != 0
    }

    #[must_use]
    pub const fn is_error(&self) -> bool {
        (self.can_id & CAN_ERR_FLAG) != 0
    }

    #[must_use]
    pub const fn id_value(&self) -> u32 {
        if self.is_extended() || self.is_error() {
            self.can_id & CAN_EFF_MASK
        } else {
            self.can_id & CAN_SFF_MASK
        }
    }

    /// Encodes the frame into the first 72 bytes of `dst` in little-endian layout,
    /// rejecting `CAN_RTR_FLAG` and zeroing unused padding bytes `data[len..]`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        validate_can_id(self.can_id)?;
        let len = usize::from(self.len);
        if (self.can_id & CAN_RTR_FLAG) != 0
            || (self.flags & !CANFD_VALID_FLAGS) != 0
            || len > CANFD_MAX_DLEN
        {
            return Err(Errno::Einval);
        }
        if dst.len() < CANFD_FRAME_LEN {
            return Err(Errno::Enospc);
        }
        write_u32_le(dst, 0, self.can_id)?;
        if let Some(b) = dst.get_mut(4) {
            *b = self.len;
        }
        if let Some(b) = dst.get_mut(5) {
            *b = self.flags;
        }
        if let Some(b) = dst.get_mut(6) {
            *b = self.res0;
        }
        if let Some(b) = dst.get_mut(7) {
            *b = self.res1;
        }
        if let Some(data_dst) = dst.get_mut(8..CANFD_FRAME_LEN) {
            data_dst.fill(0);
            if let (Some(d), Some(s)) = (data_dst.get_mut(..len), self.data.get(..len)) {
                d.copy_from_slice(s);
            }
        }
        Ok(CANFD_FRAME_LEN)
    }

    /// Decodes a 72-byte little-endian CAN FD frame from `src`,
    /// rejecting `CAN_RTR_FLAG` and zeroing unused padding bytes `data[len..]`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < CANFD_FRAME_LEN {
            return Err(Errno::Einval);
        }
        let can_id = read_u32_le(src, 0)?;
        validate_can_id(can_id)?;
        if (can_id & CAN_RTR_FLAG) != 0 {
            return Err(Errno::Einval);
        }
        let len = *src.get(4).ok_or(Errno::Einval)?;
        let len_usize = usize::from(len);
        if len_usize > CANFD_MAX_DLEN {
            return Err(Errno::Einval);
        }
        let flags = *src.get(5).ok_or(Errno::Einval)?;
        if (flags & !CANFD_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        let res0 = *src.get(6).ok_or(Errno::Einval)?;
        let res1 = *src.get(7).ok_or(Errno::Einval)?;
        let data_slice = src.get(8..CANFD_FRAME_LEN).ok_or(Errno::Einval)?;
        let mut data = [0u8; CANFD_MAX_DLEN];
        if let (Some(d), Some(s)) = (data.get_mut(..len_usize), data_slice.get(..len_usize)) {
            d.copy_from_slice(s);
        }
        Ok(Self {
            can_id,
            len,
            flags,
            res0,
            res1,
            data,
        })
    }

    /// Computes a deterministic FNV-1a digest of this CAN FD frame.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.can_id);
        hasher.write_bytes(&[self.len, self.flags, self.res0, self.res1]);
        hasher.write_bytes(&self.data);
        hasher.finish()
    }
}

/// SocketCAN acceptance filter (`struct can_filter`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct CanFilter {
    pub can_id: u32,
    pub can_mask: u32,
}

impl CanFilter {
    /// Evaluates the SocketCAN filter against `rx_id`, matching Linux `net/can/af_can.c`:
    /// - Error-frame filters (`can_mask & CAN_ERR_FLAG != 0`) match ONLY error frames
    ///   (`rx_id & CAN_ERR_FLAG != 0`) with `(rx_id & (can_mask & CAN_ERR_MASK)) != 0`.
    /// - Normal filters never match error frames.
    /// - Inverted filters (`can_id & CAN_INV_FILTER != 0`) negate the normal match result
    ///   with `CAN_INV_FILTER` stripped from the compared ID.
    #[must_use]
    pub const fn matches(&self, rx_id: u32) -> bool {
        if (self.can_mask & CAN_ERR_FLAG) != 0 {
            if (rx_id & CAN_ERR_FLAG) == 0 {
                return false;
            }
            return (rx_id & (self.can_mask & CAN_ERR_MASK)) != 0;
        }
        if (rx_id & CAN_ERR_FLAG) != 0 {
            return false;
        }
        let inv = (self.can_id & CAN_INV_FILTER) != 0;
        let mut mask = self.can_mask & !CAN_ERR_FLAG;
        if (mask & CAN_EFF_FLAG) != 0 && (self.can_id & CAN_EFF_FLAG) == 0 {
            mask &= CAN_SFF_MASK | CAN_EFF_FLAG | CAN_RTR_FLAG;
        }
        let filter_id = (self.can_id & !CAN_INV_FILTER) & mask;
        let matched = (rx_id & mask) == filter_id;
        if inv { !matched } else { matched }
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.can_id);
        hasher.write_u32(self.can_mask);
    }
}

/// Fixed-capacity set of SocketCAN acceptance filters.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CanFilterSet<const MAX_FILTERS: usize = DEFAULT_MAX_FILTERS> {
    filters: [Option<CanFilter>; MAX_FILTERS],
    count: usize,
}

impl<const MAX_FILTERS: usize> Default for CanFilterSet<MAX_FILTERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_FILTERS: usize> CanFilterSet<MAX_FILTERS> {
    /// Creates an empty filter set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            filters: [None; MAX_FILTERS],
            count: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_FILTERS
    }

    /// Adds a filter rule, returning [`Errno::Enospc`] when full.
    pub fn add(&mut self, filter: CanFilter) -> Result<(), Errno> {
        if self.count >= MAX_FILTERS {
            return Err(Errno::Enospc);
        }
        let slot = self.filters.get_mut(self.count).ok_or(Errno::Enospc)?;
        *slot = Some(filter);
        self.count = self.count.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    /// Returns `true` if any configured filter matches `rx_id`.
    #[must_use]
    pub fn matches(&self, rx_id: u32) -> bool {
        for idx in 0..self.count {
            if let Some(Some(filter)) = self.filters.get(idx)
                && filter.matches(rx_id)
            {
                return true;
            }
        }
        false
    }

    /// Computes a deterministic FNV-1a digest of the filter set.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.count as u64);
        for idx in 0..self.count {
            if let Some(Some(filter)) = self.filters.get(idx) {
                filter.hash_into(&mut hasher);
            }
        }
        hasher.finish()
    }
}
