#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Fixed byte length of the SCSI CDB field inside `VirtioScsiCmdReq`.
pub const VIRTIO_SCSI_CDB_SIZE: usize = 32;
/// Fixed byte length of the SCSI sense buffer inside `VirtioScsiCmdResp`.
pub const VIRTIO_SCSI_SENSE_SIZE: usize = 96;

/// Wire length in bytes of `struct virtio_scsi_cmd_req` (8+8+1+1+1+32).
pub const VIRTIO_SCSI_CMD_REQ_LEN: usize = 51;
/// Wire length in bytes of `struct virtio_scsi_cmd_resp` (4+4+2+1+1+96).
pub const VIRTIO_SCSI_CMD_RESP_LEN: usize = 108;

/// Standard VirtIO SCSI response codes (`include/uapi/linux/virtio_scsi.h`).
pub const VIRTIO_SCSI_S_OK: u8 = 0;
pub const VIRTIO_SCSI_S_OVERRUN: u8 = 1;
pub const VIRTIO_SCSI_S_ABORTED: u8 = 2;
pub const VIRTIO_SCSI_S_BAD_TARGET: u8 = 3;
pub const VIRTIO_SCSI_S_RESET: u8 = 4;
pub const VIRTIO_SCSI_S_BUSY: u8 = 5;
pub const VIRTIO_SCSI_S_TRANSPORT_FAILURE: u8 = 6;
pub const VIRTIO_SCSI_S_TARGET_FAILURE: u8 = 7;
pub const VIRTIO_SCSI_S_NEXUS_FAILURE: u8 = 8;
pub const VIRTIO_SCSI_S_FAILURE: u8 = 9;

/// Returns `true` if `response` is a defined `VIRTIO_SCSI_S_*` status code.
#[must_use]
pub const fn is_valid_response(response: u8) -> bool {
    response <= VIRTIO_SCSI_S_FAILURE
}

fn write_slice(dst: &mut [u8], start: usize, src: &[u8]) {
    let Some(end) = start.checked_add(src.len()) else {
        return;
    };
    if let Some(target) = dst.get_mut(start..end) {
        target.copy_from_slice(src);
    }
}

fn read_u16_le(src: &[u8], start: usize) -> Option<u16> {
    let end = start.checked_add(2)?;
    let bytes: [u8; 2] = src.get(start..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(src: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(4)?;
    let bytes: [u8; 4] = src.get(start..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(src: &[u8], start: usize) -> Option<u64> {
    let end = start.checked_add(8)?;
    let bytes: [u8; 8] = src.get(start..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// VirtIO SCSI command request header (51-byte little-endian framing).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioScsiCmdReq {
    pub lun: [u8; 8],
    pub tag: u64,
    pub task_attr: u8,
    pub prio: u8,
    pub crn: u8,
    pub cdb: [u8; VIRTIO_SCSI_CDB_SIZE],
}

impl Default for VirtioScsiCmdReq {
    fn default() -> Self {
        Self {
            lun: [0u8; 8],
            tag: 0,
            task_attr: 0,
            prio: 0,
            crn: 0,
            cdb: [0u8; VIRTIO_SCSI_CDB_SIZE],
        }
    }
}

impl VirtioScsiCmdReq {
    /// Encodes the command request into its 51-byte little-endian wire layout.
    #[must_use]
    pub fn encode_le(&self) -> [u8; VIRTIO_SCSI_CMD_REQ_LEN] {
        let mut out = [0u8; VIRTIO_SCSI_CMD_REQ_LEN];
        write_slice(&mut out, 0, &self.lun);
        write_slice(&mut out, 8, &self.tag.to_le_bytes());
        write_slice(&mut out, 16, &[self.task_attr]);
        write_slice(&mut out, 17, &[self.prio]);
        write_slice(&mut out, 18, &[self.crn]);
        write_slice(&mut out, 19, &self.cdb);
        out
    }

    /// Decodes a 51-byte little-endian command request, rejecting mismatched lengths.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != VIRTIO_SCSI_CMD_REQ_LEN {
            return Err(Errno::Einval);
        }
        let mut lun = [0u8; 8];
        lun.copy_from_slice(bytes.get(0..8).ok_or(Errno::Einval)?);
        let tag = read_u64_le(bytes, 8).ok_or(Errno::Einval)?;
        let task_attr = bytes.get(16).copied().ok_or(Errno::Einval)?;
        let prio = bytes.get(17).copied().ok_or(Errno::Einval)?;
        let crn = bytes.get(18).copied().ok_or(Errno::Einval)?;
        let mut cdb = [0u8; VIRTIO_SCSI_CDB_SIZE];
        cdb.copy_from_slice(bytes.get(19..51).ok_or(Errno::Einval)?);
        Ok(Self {
            lun,
            tag,
            task_attr,
            prio,
            crn,
            cdb,
        })
    }

    /// Deterministically hashes this request's 51-byte canonical encoding.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.encode_le());
    }
}

/// VirtIO SCSI command response header (108-byte little-endian framing).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioScsiCmdResp {
    pub sense_len: u32,
    pub resid: u32,
    pub status_qualifier: u16,
    pub status: u8,
    pub response: u8,
    pub sense: [u8; VIRTIO_SCSI_SENSE_SIZE],
}

impl Default for VirtioScsiCmdResp {
    fn default() -> Self {
        Self {
            sense_len: 0,
            resid: 0,
            status_qualifier: 0,
            status: 0,
            response: VIRTIO_SCSI_S_OK,
            sense: [0u8; VIRTIO_SCSI_SENSE_SIZE],
        }
    }
}

impl VirtioScsiCmdResp {
    /// Validates `sense_len <= VIRTIO_SCSI_SENSE_SIZE` and response code range.
    pub fn validate(&self) -> Result<(), Errno> {
        if (self.sense_len as usize) > VIRTIO_SCSI_SENSE_SIZE {
            return Err(Errno::Einval);
        }
        if !is_valid_response(self.response) {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Returns the active sense data slice up to `sense_len`.
    pub fn sense_bytes(&self) -> Result<&[u8], Errno> {
        self.validate()?;
        self.sense
            .get(..self.sense_len as usize)
            .ok_or(Errno::Einval)
    }

    /// Encodes the command response into its 108-byte little-endian wire layout.
    pub fn encode_le(&self) -> Result<[u8; VIRTIO_SCSI_CMD_RESP_LEN], Errno> {
        self.validate()?;
        let mut out = [0u8; VIRTIO_SCSI_CMD_RESP_LEN];
        write_slice(&mut out, 0, &self.sense_len.to_le_bytes());
        write_slice(&mut out, 4, &self.resid.to_le_bytes());
        write_slice(&mut out, 8, &self.status_qualifier.to_le_bytes());
        write_slice(&mut out, 10, &[self.status]);
        write_slice(&mut out, 11, &[self.response]);
        write_slice(&mut out, 12, &self.sense);
        Ok(out)
    }

    /// Decodes a 108-byte little-endian command response, rejecting wrong lengths,
    /// `sense_len > 96`, or undefined response codes.
    pub fn decode_le(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != VIRTIO_SCSI_CMD_RESP_LEN {
            return Err(Errno::Einval);
        }
        let sense_len = read_u32_le(bytes, 0).ok_or(Errno::Einval)?;
        let resid = read_u32_le(bytes, 4).ok_or(Errno::Einval)?;
        let status_qualifier = read_u16_le(bytes, 8).ok_or(Errno::Einval)?;
        let status = bytes.get(10).copied().ok_or(Errno::Einval)?;
        let response = bytes.get(11).copied().ok_or(Errno::Einval)?;
        let mut sense = [0u8; VIRTIO_SCSI_SENSE_SIZE];
        sense.copy_from_slice(bytes.get(12..108).ok_or(Errno::Einval)?);
        let resp = Self {
            sense_len,
            resid,
            status_qualifier,
            status,
            response,
            sense,
        };
        resp.validate()?;
        Ok(resp)
    }

    /// Deterministically hashes this response's canonical fields and active sense bytes.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.sense_len);
        hasher.write_u32(self.resid);
        hasher.write_bytes(&self.status_qualifier.to_le_bytes());
        hasher.write_bytes(&[self.status, self.response]);
        let active = self
            .sense
            .get(..self.sense_len as usize)
            .unwrap_or(&self.sense);
        hasher.write_bytes(active);
    }
}
