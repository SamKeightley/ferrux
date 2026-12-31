//! Deterministic, zero-allocation VirtIO-mem request/response framing and
//! plugged-block bitmap tracker.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`VirtioMemReq`]: 24-byte little-endian request header codec (`PLUG`,
//!   `UNPLUG`, `UNPLUG_ALL`, `STATE`).
//! - [`VirtioMemResp`]: 16-byte little-endian response header codec (`ACK`,
//!   `NACK`, `BUSY`, `ERROR`, plus block state flags).
//! - [`VirtioMemTracker`]: fixed-capacity block-bitmap tracker enforcing
//!   alignment, bounds, checked overflow, and `requested_size` tracking.
//! - Deterministic [`VirtioMemTracker::hash_state`] helper.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of `struct virtio_mem_req`.
pub const VIRTIO_MEM_REQ_LEN: usize = 24;
/// Byte length of `struct virtio_mem_resp`.
pub const VIRTIO_MEM_RESP_LEN: usize = 16;

/// Request type: plug a contiguous block range.
pub const VIRTIO_MEM_REQ_PLUG: u16 = 0;
/// Request type: unplug a contiguous block range.
pub const VIRTIO_MEM_REQ_UNPLUG: u16 = 1;
/// Request type: unplug all currently plugged blocks.
pub const VIRTIO_MEM_REQ_UNPLUG_ALL: u16 = 2;
/// Request type: query the state of a contiguous block range.
pub const VIRTIO_MEM_REQ_STATE: u16 = 3;

/// Response type: request succeeded.
pub const VIRTIO_MEM_RESP_ACK: u16 = 0;
/// Response type: request rejected by device policy.
pub const VIRTIO_MEM_RESP_NACK: u16 = 1;
/// Response type: device busy, retry later.
pub const VIRTIO_MEM_RESP_BUSY: u16 = 2;
/// Response type: malformed or invalid request.
pub const VIRTIO_MEM_RESP_ERROR: u16 = 3;

/// Block range state: all blocks plugged.
pub const VIRTIO_MEM_STATE_PLUGGED: u16 = 0;
/// Block range state: all blocks unplugged.
pub const VIRTIO_MEM_STATE_UNPLUGGED: u16 = 1;
/// Block range state: mix of plugged and unplugged blocks.
pub const VIRTIO_MEM_STATE_MIXED: u16 = 2;

fn read_u16_le(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *slice.first().ok_or(Errno::Einval)?;
    let b1 = *slice.get(1).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_u64_le(src: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Eoverflow)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Ok(u64::from_le_bytes(bytes))
}

fn write_u16_le(dst: &mut [u8], offset: usize, val: u16) -> Result<(), Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u64_le(dst: &mut [u8], offset: usize, val: u64) -> Result<(), Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Eoverflow)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// 24-byte little-endian `struct virtio_mem_req`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct VirtioMemReq {
    pub req_type: u16,
    pub padding: [u8; 6],
    pub addr: u64,
    pub nb_blocks: u16,
    pub pad2: [u8; 6],
}

impl VirtioMemReq {
    /// Constructs a new request with zeroed padding fields.
    #[must_use]
    pub const fn new(req_type: u16, addr: u64, nb_blocks: u16) -> Self {
        Self {
            req_type,
            padding: [0u8; 6],
            addr,
            nb_blocks,
            pad2: [0u8; 6],
        }
    }

    /// Encodes the request into the first 24 bytes of `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < VIRTIO_MEM_REQ_LEN {
            return Err(Errno::Enospc);
        }
        write_u16_le(dst, 0, self.req_type)?;
        if let Some(p1) = dst.get_mut(2..8) {
            p1.copy_from_slice(&self.padding);
        }
        write_u64_le(dst, 8, self.addr)?;
        write_u16_le(dst, 16, self.nb_blocks)?;
        if let Some(p2) = dst.get_mut(18..24) {
            p2.copy_from_slice(&self.pad2);
        }
        Ok(VIRTIO_MEM_REQ_LEN)
    }

    /// Decodes a 24-byte little-endian request from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < VIRTIO_MEM_REQ_LEN {
            return Err(Errno::Einval);
        }
        let req_type = read_u16_le(src, 0)?;
        let mut padding = [0u8; 6];
        if let Some(p1) = src.get(2..8) {
            padding.copy_from_slice(p1);
        }
        let addr = read_u64_le(src, 8)?;
        let nb_blocks = read_u16_le(src, 16)?;
        let mut pad2 = [0u8; 6];
        if let Some(p2) = src.get(18..24) {
            pad2.copy_from_slice(p2);
        }
        Ok(Self {
            req_type,
            padding,
            addr,
            nb_blocks,
            pad2,
        })
    }
}

/// 16-byte little-endian `struct virtio_mem_resp`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct VirtioMemResp {
    pub resp_type: u16,
    pub padding: [u8; 6],
    pub state: u16,
    pub pad2: [u8; 6],
}

impl VirtioMemResp {
    /// Constructs a new response with zeroed padding fields.
    #[must_use]
    pub const fn new(resp_type: u16, state: u16) -> Self {
        Self {
            resp_type,
            padding: [0u8; 6],
            state,
            pad2: [0u8; 6],
        }
    }

    /// Encodes the response into the first 16 bytes of `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.len() < VIRTIO_MEM_RESP_LEN {
            return Err(Errno::Enospc);
        }
        write_u16_le(dst, 0, self.resp_type)?;
        if let Some(p1) = dst.get_mut(2..8) {
            p1.copy_from_slice(&self.padding);
        }
        write_u16_le(dst, 8, self.state)?;
        if let Some(p2) = dst.get_mut(10..16) {
            p2.copy_from_slice(&self.pad2);
        }
        Ok(VIRTIO_MEM_RESP_LEN)
    }

    /// Decodes a 16-byte little-endian response from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < VIRTIO_MEM_RESP_LEN {
            return Err(Errno::Einval);
        }
        let resp_type = read_u16_le(src, 0)?;
        let mut padding = [0u8; 6];
        if let Some(p1) = src.get(2..8) {
            padding.copy_from_slice(p1);
        }
        let state = read_u16_le(src, 8)?;
        let mut pad2 = [0u8; 6];
        if let Some(p2) = src.get(10..16) {
            pad2.copy_from_slice(p2);
        }
        Ok(Self {
            resp_type,
            padding,
            state,
            pad2,
        })
    }
}

/// Fixed-capacity VirtIO-mem plugged-block bitmap tracker over a block-aligned region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtioMemTracker<const MAX_BLOCKS: usize> {
    region_start: u64,
    block_size: u64,
    requested_size: u64,
    plugged: [bool; MAX_BLOCKS],
    plugged_blocks: usize,
}

impl<const MAX_BLOCKS: usize> VirtioMemTracker<MAX_BLOCKS> {
    /// Creates a new tracker for `[region_start, region_start + MAX_BLOCKS * block_size)`.
    ///
    /// Requires `block_size` to be a non-zero power of two and `region_start`
    /// to be aligned to `block_size`.
    pub fn new(region_start: u64, block_size: u64) -> Result<Self, Errno> {
        if block_size == 0 || !block_size.is_power_of_two() {
            return Err(Errno::Einval);
        }
        let rem = region_start.checked_rem(block_size).ok_or(Errno::Einval)?;
        if rem != 0 {
            return Err(Errno::Einval);
        }
        let max_bytes = u64::try_from(MAX_BLOCKS)
            .map_err(|_| Errno::Eoverflow)?
            .checked_mul(block_size)
            .ok_or(Errno::Eoverflow)?;
        let _end = region_start.checked_add(max_bytes).ok_or(Errno::Eoverflow)?;
        Ok(Self {
            region_start,
            block_size,
            requested_size: max_bytes,
            plugged: [false; MAX_BLOCKS],
            plugged_blocks: 0,
        })
    }

    #[must_use]
    pub const fn region_start(&self) -> u64 {
        self.region_start
    }

    #[must_use]
    pub const fn block_size(&self) -> u64 {
        self.block_size
    }

    #[must_use]
    pub const fn requested_size(&self) -> u64 {
        self.requested_size
    }

    #[must_use]
    pub const fn plugged_blocks(&self) -> usize {
        self.plugged_blocks
    }

    /// Total plugged memory size in bytes.
    pub fn plugged_size(&self) -> Result<u64, Errno> {
        u64::try_from(self.plugged_blocks)
            .map_err(|_| Errno::Eoverflow)?
            .checked_mul(self.block_size)
            .ok_or(Errno::Eoverflow)
    }

    /// Updates `requested_size`, enforcing block alignment and window bounds.
    pub fn set_requested_size(&mut self, size: u64) -> Result<(), Errno> {
        let rem = size.checked_rem(self.block_size).ok_or(Errno::Einval)?;
        if rem != 0 {
            return Err(Errno::Einval);
        }
        let max_bytes = u64::try_from(MAX_BLOCKS)
            .map_err(|_| Errno::Eoverflow)?
            .checked_mul(self.block_size)
            .ok_or(Errno::Eoverflow)?;
        if size > max_bytes {
            return Err(Errno::Einval);
        }
        self.requested_size = size;
        Ok(())
    }

    fn resolve_range(&self, addr: u64, nb_blocks: u16) -> Result<(usize, usize), Errno> {
        if nb_blocks == 0 {
            return Err(Errno::Einval);
        }
        let offset = addr.checked_sub(self.region_start).ok_or(Errno::Einval)?;
        let rem = offset.checked_rem(self.block_size).ok_or(Errno::Einval)?;
        if rem != 0 {
            return Err(Errno::Einval);
        }
        let start_u64 = offset.checked_div(self.block_size).ok_or(Errno::Einval)?;
        let start = usize::try_from(start_u64).map_err(|_| Errno::Eoverflow)?;
        let count = usize::from(nb_blocks);
        let end = start.checked_add(count).ok_or(Errno::Eoverflow)?;
        if end > MAX_BLOCKS {
            return Err(Errno::Einval);
        }
        Ok((start, end))
    }

    /// Processes a [`VirtioMemReq`] and returns the corresponding [`VirtioMemResp`].
    pub fn handle_req(&mut self, req: VirtioMemReq) -> Result<VirtioMemResp, Errno> {
        match req.req_type {
            VIRTIO_MEM_REQ_PLUG => {
                let (start, end) = self.resolve_range(req.addr, req.nb_blocks)?;
                let mut newly_plugged: usize = 0;
                for idx in start..end {
                    let slot = self.plugged.get(idx).ok_or(Errno::Einval)?;
                    if *slot {
                        return Ok(VirtioMemResp::new(
                            VIRTIO_MEM_RESP_NACK,
                            VIRTIO_MEM_STATE_PLUGGED,
                        ));
                    }
                    newly_plugged = newly_plugged.checked_add(1).ok_or(Errno::Eoverflow)?;
                }
                let next_total = self
                    .plugged_blocks
                    .checked_add(newly_plugged)
                    .ok_or(Errno::Eoverflow)?;
                let next_bytes = u64::try_from(next_total)
                    .map_err(|_| Errno::Eoverflow)?
                    .checked_mul(self.block_size)
                    .ok_or(Errno::Eoverflow)?;
                if next_bytes > self.requested_size {
                    return Ok(VirtioMemResp::new(
                        VIRTIO_MEM_RESP_NACK,
                        VIRTIO_MEM_STATE_UNPLUGGED,
                    ));
                }
                for idx in start..end {
                    let slot = self.plugged.get_mut(idx).ok_or(Errno::Einval)?;
                    *slot = true;
                }
                self.plugged_blocks = next_total;
                Ok(VirtioMemResp::new(
                    VIRTIO_MEM_RESP_ACK,
                    VIRTIO_MEM_STATE_PLUGGED,
                ))
            }
            VIRTIO_MEM_REQ_UNPLUG => {
                let (start, end) = self.resolve_range(req.addr, req.nb_blocks)?;
                let mut removed: usize = 0;
                for idx in start..end {
                    let slot = self.plugged.get_mut(idx).ok_or(Errno::Einval)?;
                    if *slot {
                        *slot = false;
                        removed = removed.checked_add(1).ok_or(Errno::Eoverflow)?;
                    }
                }
                self.plugged_blocks = self
                    .plugged_blocks
                    .checked_sub(removed)
                    .ok_or(Errno::Einval)?;
                Ok(VirtioMemResp::new(
                    VIRTIO_MEM_RESP_ACK,
                    VIRTIO_MEM_STATE_UNPLUGGED,
                ))
            }
            VIRTIO_MEM_REQ_UNPLUG_ALL => {
                self.plugged.fill(false);
                self.plugged_blocks = 0;
                Ok(VirtioMemResp::new(
                    VIRTIO_MEM_RESP_ACK,
                    VIRTIO_MEM_STATE_UNPLUGGED,
                ))
            }
            VIRTIO_MEM_REQ_STATE => {
                let (start, end) = self.resolve_range(req.addr, req.nb_blocks)?;
                let mut any_plugged = false;
                let mut any_unplugged = false;
                for idx in start..end {
                    let slot = self.plugged.get(idx).ok_or(Errno::Einval)?;
                    if *slot {
                        any_plugged = true;
                    } else {
                        any_unplugged = true;
                    }
                }
                let state = match (any_plugged, any_unplugged) {
                    (true, false) => VIRTIO_MEM_STATE_PLUGGED,
                    (false, true) => VIRTIO_MEM_STATE_UNPLUGGED,
                    _ => VIRTIO_MEM_STATE_MIXED,
                };
                Ok(VirtioMemResp::new(VIRTIO_MEM_RESP_ACK, state))
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Computes a deterministic FNV-1a digest of the tracker configuration and bitmap.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.region_start);
        hasher.write_u64(self.block_size);
        hasher.write_u64(self.requested_size);
        hasher.write_u64(self.plugged_blocks as u64);
        for &bit in &self.plugged {
            hasher.write_bytes(&[u8::from(bit)]);
        }
        hasher.finish()
    }
}
