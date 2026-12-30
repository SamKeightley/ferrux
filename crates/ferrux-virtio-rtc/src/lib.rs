//! Deterministic, zero-allocation VirtIO-RTC request and response header codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Wire size in bytes of a [`VirtioRtcReqHead`].
pub const VIRTIO_RTC_REQ_HEAD_LEN: usize = 4;
/// Wire size in bytes of a [`VirtioRtcRespHead`].
pub const VIRTIO_RTC_RESP_HEAD_LEN: usize = 2;
/// Wire size in bytes of a [`VirtioRtcRespRead`].
pub const VIRTIO_RTC_RESP_READ_LEN: usize = 16;

/// Message type: read current RTC time.
pub const VIRTIO_RTC_REQ_READ: u16 = 0x0001;
/// Message type: read RTC time cross-timestamp.
pub const VIRTIO_RTC_REQ_READ_CROSS: u16 = 0x0002;
/// Message type: read RTC alarm time.
pub const VIRTIO_RTC_REQ_READ_ALARM: u16 = 0x1001;
/// Message type: set RTC alarm time.
pub const VIRTIO_RTC_REQ_SET_ALARM: u16 = 0x1002;
/// Message type: enable or disable RTC alarm.
pub const VIRTIO_RTC_REQ_SET_ALARM_ENABLED: u16 = 0x1003;

/// Status: success.
pub const VIRTIO_RTC_S_OK: u8 = 0;
/// Status: generic error.
pub const VIRTIO_RTC_S_ERR: u8 = 1;
/// Status: malformed message.
pub const VIRTIO_RTC_S_BAD_MSG: u8 = 2;
/// Status: operation not supported.
pub const VIRTIO_RTC_S_NOT_SUPP: u8 = 3;
/// Status: device not found.
pub const VIRTIO_RTC_S_NODEV: u8 = 4;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
const fn fnv1a_byte(mut hash: u64, byte: u8) -> u64 {
    hash ^= byte as u64;
    hash.wrapping_mul(FNV_PRIME)
}

#[inline]
fn fnv1a_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash = fnv1a_byte(hash, b);
    }
    hash
}

/// Returns `true` if `msg_type` is a defined VirtIO-RTC request type.
pub const fn is_valid_msg_type(msg_type: u16) -> bool {
    matches!(
        msg_type,
        VIRTIO_RTC_REQ_READ
            | VIRTIO_RTC_REQ_READ_CROSS
            | VIRTIO_RTC_REQ_READ_ALARM
            | VIRTIO_RTC_REQ_SET_ALARM
            | VIRTIO_RTC_REQ_SET_ALARM_ENABLED
    )
}

/// Returns `true` if `status` is a defined VirtIO-RTC response status.
pub const fn is_valid_status(status: u8) -> bool {
    matches!(
        status,
        VIRTIO_RTC_S_OK
            | VIRTIO_RTC_S_ERR
            | VIRTIO_RTC_S_BAD_MSG
            | VIRTIO_RTC_S_NOT_SUPP
            | VIRTIO_RTC_S_NODEV
    )
}

/// VirtIO-RTC request header (4 bytes, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VirtioRtcReqHead {
    /// Message type (`VIRTIO_RTC_REQ_*`).
    pub msg_type: u16,
    /// Reserved (must be `0`).
    pub reserved: u16,
}

impl VirtioRtcReqHead {
    /// Validates `msg_type` and reserved-zero field.
    pub const fn new(msg_type: u16, reserved: u16) -> Result<Self, Errno> {
        if reserved != 0 || !is_valid_msg_type(msg_type) {
            return Err(Errno::Einval);
        }
        Ok(Self { msg_type, reserved })
    }

    /// Encodes the request header into a 4-byte little-endian array.
    pub const fn encode(self) -> [u8; VIRTIO_RTC_REQ_HEAD_LEN] {
        let m = self.msg_type.to_le_bytes();
        let r = self.reserved.to_le_bytes();
        [m[0], m[1], r[0], r[1]]
    }

    /// Decodes and validates a request header from an exact 4-byte little-endian slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let raw: &[u8; VIRTIO_RTC_REQ_HEAD_LEN] = bytes.try_into().map_err(|_| Errno::Einval)?;
        let msg_type = u16::from_le_bytes([raw[0], raw[1]]);
        let reserved = u16::from_le_bytes([raw[2], raw[3]]);
        Self::new(msg_type, reserved)
    }
}

/// VirtIO-RTC response header (2 bytes, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VirtioRtcRespHead {
    /// Response status (`VIRTIO_RTC_S_*`).
    pub status: u8,
    /// Reserved (must be `0`).
    pub reserved: u8,
}

impl VirtioRtcRespHead {
    /// Validates `status` and reserved-zero field.
    pub const fn new(status: u8, reserved: u8) -> Result<Self, Errno> {
        if reserved != 0 || !is_valid_status(status) {
            return Err(Errno::Einval);
        }
        Ok(Self { status, reserved })
    }

    /// Encodes the response header into a 2-byte array.
    pub const fn encode(self) -> [u8; VIRTIO_RTC_RESP_HEAD_LEN] {
        [self.status, self.reserved]
    }

    /// Decodes and validates a response header from an exact 2-byte slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let raw: &[u8; VIRTIO_RTC_RESP_HEAD_LEN] = bytes.try_into().map_err(|_| Errno::Einval)?;
        Self::new(raw[0], raw[1])
    }
}

/// VirtIO-RTC `READ` response payload (16 bytes, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VirtioRtcRespRead {
    /// 2-byte response header.
    pub head: VirtioRtcRespHead,
    /// 6 reserved padding bytes (must all be `0`).
    pub reserved: [u8; 6],
    /// UTC timestamp in nanoseconds since the Unix epoch.
    pub utc_time_ns: u64,
}

impl VirtioRtcRespRead {
    /// Validates header fields and all 6 reserved bytes are zero.
    pub const fn new(
        head: VirtioRtcRespHead,
        reserved: [u8; 6],
        utc_time_ns: u64,
    ) -> Result<Self, Errno> {
        if head.reserved != 0 || !is_valid_status(head.status) {
            return Err(Errno::Einval);
        }
        if reserved[0] != 0
            || reserved[1] != 0
            || reserved[2] != 0
            || reserved[3] != 0
            || reserved[4] != 0
            || reserved[5] != 0
        {
            return Err(Errno::Einval);
        }
        Ok(Self {
            head,
            reserved,
            utc_time_ns,
        })
    }

    /// Encodes the read response into a 16-byte little-endian array.
    pub const fn encode(self) -> [u8; VIRTIO_RTC_RESP_READ_LEN] {
        let h = self.head.encode();
        let r = self.reserved;
        let t = self.utc_time_ns.to_le_bytes();
        [
            h[0], h[1], r[0], r[1], r[2], r[3], r[4], r[5],
            t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7],
        ]
    }

    /// Decodes and validates a read response from an exact 16-byte little-endian slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let raw: &[u8; VIRTIO_RTC_RESP_READ_LEN] = bytes.try_into().map_err(|_| Errno::Einval)?;
        let head = VirtioRtcRespHead::new(raw[0], raw[1])?;
        let reserved = [raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]];
        let utc_time_ns = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        Self::new(head, reserved, utc_time_ns)
    }
}

/// Computes a deterministic 64-bit FNV-1a digest over a request header and optional read response.
pub fn hash_state(req: &VirtioRtcReqHead, resp: Option<&VirtioRtcRespRead>) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    hash = fnv1a_bytes(hash, &req.encode());
    match resp {
        Some(r) => {
            hash = fnv1a_byte(hash, 1);
            hash = fnv1a_bytes(hash, &r.encode());
        }
        None => {
            hash = fnv1a_byte(hash, 0);
        }
    }
    hash
}
