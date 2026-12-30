//! Deterministic, zero-allocation VirtIO block device request/response framing
//! and simulated 512-byte sector store for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, fixed-capacity model of:
//! - 16-byte little-endian [`VirtioBlkReqHeader`] (`req_type`, `reserved`, `sector`)
//!   with request types `IN`, `OUT`, `FLUSH`, `GET_ID`, and `DISCARD`
//! - 1-byte response [`VirtioBlkStatus`] (`OK`, `IOERR`, `UNSUPP`)
//! - Fixed-capacity 512-byte sector store ([`VirtioBlkDevice`]) with strict overflow/OOB
//!   checks, read-only write/discard rejection, and unknown request rejection
//! - Deterministic [`VirtioBlkDevice::hash_state`] helper for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Architectural VirtIO block sector size in bytes.
pub const SECTOR_SIZE: usize = 512;
/// Encoded byte length of [`VirtioBlkReqHeader`].
pub const REQ_HEADER_SIZE: usize = 16;
/// Length of the device identifier string returned by `VIRTIO_BLK_T_GET_ID`.
pub const VIRTIO_BLK_ID_BYTES: usize = 20;

/// Read sectors from device into guest buffer (`VIRTIO_BLK_T_IN`).
pub const VIRTIO_BLK_T_IN: u32 = 0;
/// Write sectors from guest buffer to device (`VIRTIO_BLK_T_OUT`).
pub const VIRTIO_BLK_T_OUT: u32 = 1;
/// Flush volatile write cache (`VIRTIO_BLK_T_FLUSH`).
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
/// Retrieve 20-byte ASCII device identifier (`VIRTIO_BLK_T_GET_ID`).
pub const VIRTIO_BLK_T_GET_ID: u32 = 8;
/// Discard (zero) sector range (`VIRTIO_BLK_T_DISCARD`).
pub const VIRTIO_BLK_T_DISCARD: u32 = 11;

/// Request completed successfully (`VIRTIO_BLK_S_OK`).
pub const VIRTIO_BLK_S_OK: u8 = 0;
/// I/O error: bounds violation, overflow, unaligned buffer, or read-only target (`VIRTIO_BLK_S_IOERR`).
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
/// Unsupported request type (`VIRTIO_BLK_S_UNSUPP`).
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// 1-byte VirtIO block completion status.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VirtioBlkStatus {
    Ok = VIRTIO_BLK_S_OK,
    IoErr = VIRTIO_BLK_S_IOERR,
    Unsupp = VIRTIO_BLK_S_UNSUPP,
}

impl VirtioBlkStatus {
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Ok => VIRTIO_BLK_S_OK,
            Self::IoErr => VIRTIO_BLK_S_IOERR,
            Self::Unsupp => VIRTIO_BLK_S_UNSUPP,
        }
    }

    pub const fn from_byte(raw: u8) -> Result<Self, Errno> {
        match raw {
            VIRTIO_BLK_S_OK => Ok(Self::Ok),
            VIRTIO_BLK_S_IOERR => Ok(Self::IoErr),
            VIRTIO_BLK_S_UNSUPP => Ok(Self::Unsupp),
            _ => Err(Errno::Einval),
        }
    }
}

/// 16-byte little-endian VirtIO block request header (`struct virtio_blk_req` prefix).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct VirtioBlkReqHeader {
    pub req_type: u32,
    pub reserved: u32,
    pub sector: u64,
}

impl VirtioBlkReqHeader {
    /// Encodes the header as 16 little-endian bytes.
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; REQ_HEADER_SIZE] {
        let t = self.req_type.to_le_bytes();
        let r = self.reserved.to_le_bytes();
        let s = self.sector.to_le_bytes();
        [
            t[0], t[1], t[2], t[3], r[0], r[1], r[2], r[3], s[0], s[1], s[2], s[3], s[4], s[5],
            s[6], s[7],
        ]
    }

    /// Decodes a 16-byte little-endian request header from `bytes`.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, Errno> {
        let (head, _) = bytes
            .split_first_chunk::<REQ_HEADER_SIZE>()
            .ok_or(Errno::Einval)?;
        let (t, rest) = head.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (r, s) = rest.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (sec, _) = s.split_first_chunk::<8>().ok_or(Errno::Einval)?;
        Ok(Self {
            req_type: u32::from_le_bytes(*t),
            reserved: u32::from_le_bytes(*r),
            sector: u64::from_le_bytes(*sec),
        })
    }
}

fn check_sector_range(start: u64, count: u64, total_sectors: usize) -> Option<(usize, usize)> {
    let end = start.checked_add(count)?;
    if end > (total_sectors as u64) {
        return None;
    }
    let start_idx = usize::try_from(start).ok()?;
    let count_idx = usize::try_from(count).ok()?;
    let end_idx = start_idx.checked_add(count_idx)?;
    Some((start_idx, end_idx))
}

fn parse_discard_range(header_sector: u64, data: &[u8]) -> Option<(u64, u64)> {
    if data.is_empty() {
        return Some((header_sector, 1));
    }
    if data.len() == 16 {
        let (sec_bytes, rest) = data.split_first_chunk::<8>()?;
        let (cnt_bytes, _) = rest.split_first_chunk::<4>()?;
        return Some((
            u64::from_le_bytes(*sec_bytes),
            u64::from(u32::from_le_bytes(*cnt_bytes)),
        ));
    }
    None
}

/// Deterministic, fixed-capacity 512-byte sector-backed VirtIO block device.
#[derive(Debug)]
pub struct VirtioBlkDevice<const SECTORS: usize> {
    sectors: [[u8; SECTOR_SIZE]; SECTORS],
    device_id: [u8; VIRTIO_BLK_ID_BYTES],
    read_only: bool,
    dirty: bool,
    flush_count: u64,
    discard_count: u64,
}

impl<const SECTORS: usize> VirtioBlkDevice<SECTORS> {
    /// Creates a zero-initialized VirtIO block device.
    #[must_use]
    pub const fn new(read_only: bool) -> Self {
        Self::with_id(*b"ferrux-virtio-blk-00", read_only)
    }

    /// Creates a zero-initialized VirtIO block device with an explicit 20-byte ID.
    #[must_use]
    pub const fn with_id(device_id: [u8; VIRTIO_BLK_ID_BYTES], read_only: bool) -> Self {
        Self {
            sectors: [[0u8; SECTOR_SIZE]; SECTORS],
            device_id,
            read_only,
            dirty: false,
            flush_count: 0,
            discard_count: 0,
        }
    }

    #[must_use]
    pub const fn sector_count(&self) -> usize {
        SECTORS
    }

    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[must_use]
    pub const fn flush_count(&self) -> u64 {
        self.flush_count
    }

    #[must_use]
    pub const fn discard_count(&self) -> u64 {
        self.discard_count
    }

    /// Executes a VirtIO block request against the simulated sector store.
    pub fn execute(&mut self, header: &VirtioBlkReqHeader, data: &mut [u8]) -> VirtioBlkStatus {
        match header.req_type {
            VIRTIO_BLK_T_IN => {
                if data.len().checked_rem(SECTOR_SIZE) != Some(0) {
                    return VirtioBlkStatus::IoErr;
                }
                let count = data.len().checked_div(SECTOR_SIZE).unwrap_or(0) as u64;
                let Some((start, end)) = check_sector_range(header.sector, count, SECTORS) else {
                    return VirtioBlkStatus::IoErr;
                };
                let mut offset: usize = 0;
                if let Some(slice) = self.sectors.get(start..end) {
                    for sec in slice {
                        let next_off = offset.saturating_add(SECTOR_SIZE);
                        if let Some(dst) = data.get_mut(offset..next_off) {
                            for (d, s) in dst.iter_mut().zip(sec.iter()) {
                                *d = *s;
                            }
                        }
                        offset = next_off;
                    }
                }
                VirtioBlkStatus::Ok
            }
            VIRTIO_BLK_T_OUT => {
                if self.read_only {
                    return VirtioBlkStatus::IoErr;
                }
                if data.len().checked_rem(SECTOR_SIZE) != Some(0) {
                    return VirtioBlkStatus::IoErr;
                }
                let count = data.len().checked_div(SECTOR_SIZE).unwrap_or(0) as u64;
                let Some((start, end)) = check_sector_range(header.sector, count, SECTORS) else {
                    return VirtioBlkStatus::IoErr;
                };
                let mut offset: usize = 0;
                if let Some(slice) = self.sectors.get_mut(start..end) {
                    for sec in slice {
                        let next_off = offset.saturating_add(SECTOR_SIZE);
                        if let Some(src) = data.get(offset..next_off) {
                            for (d, s) in sec.iter_mut().zip(src.iter()) {
                                *d = *s;
                            }
                        }
                        offset = next_off;
                    }
                }
                self.dirty = true;
                VirtioBlkStatus::Ok
            }
            VIRTIO_BLK_T_FLUSH => {
                self.dirty = false;
                self.flush_count = self.flush_count.saturating_add(1);
                VirtioBlkStatus::Ok
            }
            VIRTIO_BLK_T_GET_ID => {
                let Some(dst) = data.get_mut(..VIRTIO_BLK_ID_BYTES) else {
                    return VirtioBlkStatus::IoErr;
                };
                for (d, s) in dst.iter_mut().zip(self.device_id.iter()) {
                    *d = *s;
                }
                VirtioBlkStatus::Ok
            }
            VIRTIO_BLK_T_DISCARD => {
                if self.read_only {
                    return VirtioBlkStatus::IoErr;
                }
                let Some((start_u64, count_u64)) = parse_discard_range(header.sector, data) else {
                    return VirtioBlkStatus::IoErr;
                };
                let Some((start, end)) = check_sector_range(start_u64, count_u64, SECTORS) else {
                    return VirtioBlkStatus::IoErr;
                };
                if let Some(slice) = self.sectors.get_mut(start..end) {
                    for sec in slice {
                        sec.fill(0);
                    }
                }
                self.dirty = true;
                self.discard_count = self.discard_count.saturating_add(1);
                VirtioBlkStatus::Ok
            }
            _ => VirtioBlkStatus::Unsupp,
        }
    }

    /// Computes a deterministic FNV-1a 64-bit hash of metadata and all sector contents.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(SECTORS as u64);
        h.write_bytes(&self.device_id);
        h.write_bytes(&[u8::from(self.read_only), u8::from(self.dirty)]);
        h.write_u64(self.flush_count);
        h.write_u64(self.discard_count);
        for sec in &self.sectors {
            h.write_bytes(sec);
        }
        h.finish()
    }
}
