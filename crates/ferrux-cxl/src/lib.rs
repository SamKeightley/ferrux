#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, zero-allocation CXL (Compute Express Link) HDM decoder table
//! and mailbox command framing model.
//!
//! Covers Host-managed Device Memory (HDM) decoder window validation
//! (alignment, power-of-two interleave ways `1/2/4/8/16`, granularity
//! `256B..=16KB`, non-overlap, overflow checks), 8-byte little-endian mailbox
//! command header framing, and a deterministic FNV-1a `hash_state()` helper.

use ferrux_types::{DeterministicHasher, Errno};

/// Minimum CXL HDM decoder alignment (256 MiB per CXL 3.x spec Section 8.2.4.19).
pub const CXL_HDM_ALIGNMENT: u64 = 256 * 1024 * 1024;

/// Wire size of a CXL mailbox command header in bytes (`opcode: u16`, `payload_len: u32`, `return_code: u16`).
pub const CXL_MBOX_HDR_LEN: usize = 8;

/// Validated CXL HDM interleave granularity values (256 B ..= 16 KiB).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum InterleaveGranularity {
    B256 = 256,
    B512 = 512,
    K1 = 1024,
    K2 = 2048,
    K4 = 4096,
    K8 = 8192,
    K16 = 16384,
}

impl InterleaveGranularity {
    /// Decodes a raw granularity value in bytes, rejecting unsupported values
    /// with `Errno::Einval`.
    pub const fn from_bytes(bytes: u32) -> Result<Self, Errno> {
        match bytes {
            256 => Ok(Self::B256),
            512 => Ok(Self::B512),
            1024 => Ok(Self::K1),
            2048 => Ok(Self::K2),
            4096 => Ok(Self::K4),
            8192 => Ok(Self::K8),
            16384 => Ok(Self::K16),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the granularity in bytes.
    #[must_use]
    pub const fn bytes(self) -> u32 {
        self as u32
    }
}

/// Validates CXL HDM interleave ways (`1`, `2`, `4`, `8`, or `16`).
pub const fn validate_interleave_ways(ways: u8) -> Result<(), Errno> {
    match ways {
        1 | 2 | 4 | 8 | 16 => Ok(()),
        _ => Err(Errno::Einval),
    }
}

/// Validated CXL HDM decoder address window.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct HdmWindow {
    pub base: u64,
    pub size: u64,
    pub interleave_ways: u8,
    pub interleave_granularity: InterleaveGranularity,
    pub target_id: u32,
}

impl HdmWindow {
    /// Constructs a validated HDM decoder window enforcing:
    /// - `size > 0`
    /// - `base` and `size` aligned to [`CXL_HDM_ALIGNMENT`] (256 MiB)
    /// - `base + size` does not overflow `u64`
    /// - `interleave_ways` is one of `1, 2, 4, 8, 16`
    pub const fn new(
        base: u64,
        size: u64,
        interleave_ways: u8,
        interleave_granularity: InterleaveGranularity,
        target_id: u32,
    ) -> Result<Self, Errno> {
        if size == 0 {
            return Err(Errno::Einval);
        }
        let mask = CXL_HDM_ALIGNMENT.saturating_sub(1);
        if (base & mask) != 0 || (size & mask) != 0 {
            return Err(Errno::Einval);
        }
        if base.checked_add(size).is_none() {
            return Err(Errno::Einval);
        }
        if let Err(e) = validate_interleave_ways(interleave_ways) {
            return Err(e);
        }
        Ok(Self {
            base,
            size,
            interleave_ways,
            interleave_granularity,
            target_id,
        })
    }

    /// Returns `true` if `self` and `other` overlap in HPA space.
    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        let self_end = match self.base.checked_add(self.size) {
            Some(v) => v,
            None => return true,
        };
        let other_end = match other.base.checked_add(other.size) {
            Some(v) => v,
            None => return true,
        };
        self.base < other_end && other.base < self_end
    }

    /// Returns `true` if `addr` lies within `[base, base + size)`.
    #[must_use]
    pub const fn contains(&self, addr: u64) -> bool {
        match self.base.checked_add(self.size) {
            Some(end) => addr >= self.base && addr < end,
            None => false,
        }
    }

    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u64(self.base);
        h.write_u64(self.size);
        h.write_u32(u32::from(self.interleave_ways));
        h.write_u32(self.interleave_granularity.bytes());
        h.write_u32(self.target_id);
    }
}

/// Deterministic, fixed-capacity table of CXL HDM decoder windows.
#[derive(Debug)]
pub struct HdmDecoderTable<const MAX_WINDOWS: usize = 16> {
    windows: [Option<HdmWindow>; MAX_WINDOWS],
    len: usize,
}

impl<const MAX_WINDOWS: usize> Default for HdmDecoderTable<MAX_WINDOWS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_WINDOWS: usize> HdmDecoderTable<MAX_WINDOWS> {
    /// Creates an empty fixed-capacity HDM decoder table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            windows: [const { None }; MAX_WINDOWS],
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_WINDOWS
    }

    /// Registers a validated, non-overlapping HDM decoder window.
    ///
    /// Rejects overlaps with `Errno::Eexist` and full tables with `Errno::Enospc`.
    pub fn insert(&mut self, window: HdmWindow) -> Result<(), Errno> {
        if self.windows.iter().flatten().any(|w| w.overlaps(&window)) {
            return Err(Errno::Eexist);
        }
        let free_idx = self
            .windows
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Enospc)?;
        if let Some(slot) = self.windows.get_mut(free_idx) {
            *slot = Some(window);
            self.len = self.len.saturating_add(1);
        }
        Ok(())
    }

    /// Removes the HDM decoder window starting at exact `base`.
    pub fn remove(&mut self, base: u64) -> Result<HdmWindow, Errno> {
        let idx = self
            .windows
            .iter()
            .position(|slot| matches!(slot, Some(w) if w.base == base))
            .ok_or(Errno::Enoent)?;
        let removed = self
            .windows
            .get_mut(idx)
            .and_then(Option::take)
            .ok_or(Errno::Enoent)?;
        self.len = self.len.saturating_sub(1);
        Ok(removed)
    }

    /// Looks up the HDM decoder window covering physical address `addr`.
    #[must_use]
    pub fn lookup(&self, addr: u64) -> Option<HdmWindow> {
        self.windows
            .iter()
            .flatten()
            .find(|w| w.contains(addr))
            .copied()
    }

    /// Computes a deterministic, insertion-order-independent FNV-1a 64-bit hash
    /// over all registered windows ordered strictly by ascending `base`.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(u64::try_from(self.len).unwrap_or(u64::MAX));

        let mut last_base: Option<u64> = None;
        loop {
            let mut next_win: Option<&HdmWindow> = None;
            for w in self.windows.iter().flatten() {
                let after = match last_base {
                    None => true,
                    Some(prev) => w.base > prev,
                };
                if after {
                    let take = match next_win {
                        None => true,
                        Some(best) => w.base < best.base,
                    };
                    if take {
                        next_win = Some(w);
                    }
                }
            }
            let Some(w) = next_win else {
                break;
            };
            w.write_hash(&mut h);
            last_base = Some(w.base);
        }
        h.finish()
    }
}

/// 8-byte little-endian CXL Mailbox command header:
/// `opcode: u16`, `payload_len: u32`, `return_code: u16`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct CxlMailboxHeader {
    pub opcode: u16,
    pub payload_len: u32,
    pub return_code: u16,
}

impl CxlMailboxHeader {
    /// Encodes the header into an 8-byte little-endian wire buffer.
    #[must_use]
    pub const fn encode(self) -> [u8; CXL_MBOX_HDR_LEN] {
        let op = self.opcode.to_le_bytes();
        let len = self.payload_len.to_le_bytes();
        let rc = self.return_code.to_le_bytes();
        [op[0], op[1], len[0], len[1], len[2], len[3], rc[0], rc[1]]
    }

    /// Decodes an 8-byte little-endian mailbox command header, rejecting
    /// buffers shorter than 8 bytes with `Errno::Einval`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        let op_bytes: [u8; 2] = buf
            .get(0..2)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let len_bytes: [u8; 4] = buf
            .get(2..6)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        let rc_bytes: [u8; 2] = buf
            .get(6..8)
            .ok_or(Errno::Einval)?
            .try_into()
            .map_err(|_| Errno::Einval)?;
        Ok(Self {
            opcode: u16::from_le_bytes(op_bytes),
            payload_len: u32::from_le_bytes(len_bytes),
            return_code: u16::from_le_bytes(rc_bytes),
        })
    }

    /// Validates that a complete frame buffer holds the 8-byte header plus at
    /// least `payload_len` bytes, returning the decoded header and payload slice.
    pub fn decode_frame(buf: &[u8]) -> Result<(Self, &[u8]), Errno> {
        let hdr = Self::decode(buf)?;
        let payload_len = usize::try_from(hdr.payload_len).map_err(|_| Errno::Einval)?;
        let total = CXL_MBOX_HDR_LEN
            .checked_add(payload_len)
            .ok_or(Errno::Einval)?;
        if buf.len() != total {
            return Err(Errno::Einval);
        }
        let payload = buf.get(CXL_MBOX_HDR_LEN..total).ok_or(Errno::Einval)?;
        Ok((hdr, payload))
    }
}
