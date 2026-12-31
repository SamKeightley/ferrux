//! Deterministic, zero-allocation VirtIO Sound (`virtio-snd`) header and PCM
//! transfer codec.
//!
//! Provides little-endian encode/decode routines for control headers, PCM
//! transfer requests, PCM completion statuses, and `PCM_SET_PARAMS`
//! configuration payloads, plus deterministic FNV-1a state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Query PCM stream metadata.
pub const VIRTIO_SND_R_PCM_INFO: u32 = 0x0100;
/// Configure PCM stream parameters.
pub const VIRTIO_SND_R_PCM_SET_PARAMS: u32 = 0x0101;
/// Prepare a PCM stream for playback or capture.
pub const VIRTIO_SND_R_PCM_PREPARE: u32 = 0x0102;
/// Release a previously prepared PCM stream.
pub const VIRTIO_SND_R_PCM_RELEASE: u32 = 0x0103;
/// Start a prepared PCM stream.
pub const VIRTIO_SND_R_PCM_START: u32 = 0x0104;
/// Stop a running PCM stream.
pub const VIRTIO_SND_R_PCM_STOP: u32 = 0x0105;

/// Control or transfer completed successfully.
pub const VIRTIO_SND_S_OK: u32 = 0x8000;
/// Malformed message or invalid parameter.
pub const VIRTIO_SND_S_BAD_MSG: u32 = 0x8001;
/// Requested operation or format is not supported.
pub const VIRTIO_SND_S_NOT_SUPP: u32 = 0x8002;
/// Device I/O error.
pub const VIRTIO_SND_S_IO_ERR: u32 = 0x8003;

/// Encoded byte size of [`VirtioSndHdr`].
pub const VIRTIO_SND_HDR_SIZE: usize = 4;
/// Encoded byte size of [`VirtioSndPcmXfer`].
pub const VIRTIO_SND_PCM_XFER_SIZE: usize = 8;
/// Encoded byte size of [`VirtioSndPcmStatus`].
pub const VIRTIO_SND_PCM_STATUS_SIZE: usize = 8;
/// Encoded byte size of [`VirtioSndPcmSetParams`].
pub const VIRTIO_SND_PCM_SET_PARAMS_SIZE: usize = 24;

/// Minimum supported PCM channel count.
pub const MIN_CHANNELS: u8 = 1;
/// Maximum supported PCM channel count.
pub const MAX_CHANNELS: u8 = 16;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

#[inline]
fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) -> Result<(), Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = dst.get_mut(offset..end).ok_or(Errno::Einval)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// 4-byte little-endian VirtIO Sound control/status header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioSndHdr {
    /// Request or status code (`VIRTIO_SND_R_*` or `VIRTIO_SND_S_*`).
    pub code: u32,
}

impl VirtioSndHdr {
    /// Query PCM stream metadata (`0x0100`).
    pub const PCM_INFO: u32 = VIRTIO_SND_R_PCM_INFO;
    /// Configure PCM stream parameters (`0x0101`).
    pub const PCM_SET_PARAMS: u32 = VIRTIO_SND_R_PCM_SET_PARAMS;
    /// Prepare a PCM stream (`0x0102`).
    pub const PCM_PREPARE: u32 = VIRTIO_SND_R_PCM_PREPARE;
    /// Release a PCM stream (`0x0103`).
    pub const PCM_RELEASE: u32 = VIRTIO_SND_R_PCM_RELEASE;
    /// Start a PCM stream (`0x0104`).
    pub const PCM_START: u32 = VIRTIO_SND_R_PCM_START;
    /// Stop a PCM stream (`0x0105`).
    pub const PCM_STOP: u32 = VIRTIO_SND_R_PCM_STOP;

    /// Success status (`0x8000`).
    pub const S_OK: u32 = VIRTIO_SND_S_OK;
    /// Bad message status (`0x8001`).
    pub const S_BAD_MSG: u32 = VIRTIO_SND_S_BAD_MSG;
    /// Unsupported operation status (`0x8002`).
    pub const S_NOT_SUPP: u32 = VIRTIO_SND_S_NOT_SUPP;
    /// I/O error status (`0x8003`).
    pub const S_IO_ERR: u32 = VIRTIO_SND_S_IO_ERR;

    /// Creates a new header with the given code.
    #[must_use]
    pub const fn new(code: u32) -> Self {
        Self { code }
    }

    /// Returns `true` if `code` is a known PCM control request code.
    #[must_use]
    pub const fn is_known_pcm_request(&self) -> bool {
        matches!(
            self.code,
            Self::PCM_INFO
                | Self::PCM_SET_PARAMS
                | Self::PCM_PREPARE
                | Self::PCM_RELEASE
                | Self::PCM_START
                | Self::PCM_STOP
        )
    }

    /// Returns `true` if `code` is a known response status code.
    #[must_use]
    pub const fn is_known_status(&self) -> bool {
        matches!(
            self.code,
            Self::S_OK | Self::S_BAD_MSG | Self::S_NOT_SUPP | Self::S_IO_ERR
        )
    }

    /// Encodes this header into a fixed 4-byte little-endian array.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; VIRTIO_SND_HDR_SIZE] {
        self.code.to_le_bytes()
    }

    /// Encodes this header into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        write_u32_le(out, 0, self.code)?;
        Ok(VIRTIO_SND_HDR_SIZE)
    }

    /// Decodes a 4-byte little-endian header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        Ok(Self {
            code: read_u32_le(src, 0)?,
        })
    }

    /// Deterministic 64-bit FNV-1a hash of the encoded header.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        fnv1a_update(FNV_OFFSET_BASIS, &self.to_le_bytes())
    }
}

/// 8-byte little-endian VirtIO Sound PCM transfer header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioSndPcmXfer {
    /// Target PCM stream identifier.
    pub stream_id: u32,
    /// Reserved padding word (zero on creation).
    pub reserved: u32,
}

impl VirtioSndPcmXfer {
    /// Creates a new PCM transfer header for `stream_id` with zero padding.
    #[must_use]
    pub const fn new(stream_id: u32) -> Self {
        Self {
            stream_id,
            reserved: 0,
        }
    }

    /// Encodes this transfer header into a fixed 8-byte little-endian array.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; VIRTIO_SND_PCM_XFER_SIZE] {
        let s = self.stream_id.to_le_bytes();
        let r = self.reserved.to_le_bytes();
        [s[0], s[1], s[2], s[3], r[0], r[1], r[2], r[3]]
    }

    /// Encodes this transfer header into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.len() < VIRTIO_SND_PCM_XFER_SIZE {
            return Err(Errno::Einval);
        }
        write_u32_le(out, 0, self.stream_id)?;
        write_u32_le(out, 4, self.reserved)?;
        Ok(VIRTIO_SND_PCM_XFER_SIZE)
    }

    /// Decodes an 8-byte little-endian PCM transfer header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < VIRTIO_SND_PCM_XFER_SIZE {
            return Err(Errno::Einval);
        }
        Ok(Self {
            stream_id: read_u32_le(src, 0)?,
            reserved: read_u32_le(src, 4)?,
        })
    }

    /// Deterministic 64-bit FNV-1a hash of the encoded transfer header.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        fnv1a_update(FNV_OFFSET_BASIS, &self.to_le_bytes())
    }
}

/// 8-byte little-endian VirtIO Sound PCM transfer completion status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioSndPcmStatus {
    /// Status code (`VIRTIO_SND_S_*`).
    pub status: u32,
    /// Estimated hardware latency in bytes.
    pub latency_bytes: u32,
}

impl VirtioSndPcmStatus {
    /// Creates a new PCM status response.
    #[must_use]
    pub const fn new(status: u32, latency_bytes: u32) -> Self {
        Self {
            status,
            latency_bytes,
        }
    }

    /// Encodes this status into a fixed 8-byte little-endian array.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; VIRTIO_SND_PCM_STATUS_SIZE] {
        let s = self.status.to_le_bytes();
        let l = self.latency_bytes.to_le_bytes();
        [s[0], s[1], s[2], s[3], l[0], l[1], l[2], l[3]]
    }

    /// Encodes this status into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.len() < VIRTIO_SND_PCM_STATUS_SIZE {
            return Err(Errno::Einval);
        }
        write_u32_le(out, 0, self.status)?;
        write_u32_le(out, 4, self.latency_bytes)?;
        Ok(VIRTIO_SND_PCM_STATUS_SIZE)
    }

    /// Decodes an 8-byte little-endian PCM status from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < VIRTIO_SND_PCM_STATUS_SIZE {
            return Err(Errno::Einval);
        }
        Ok(Self {
            status: read_u32_le(src, 0)?,
            latency_bytes: read_u32_le(src, 4)?,
        })
    }

    /// Deterministic 64-bit FNV-1a hash of the encoded PCM status.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        fnv1a_update(FNV_OFFSET_BASIS, &self.to_le_bytes())
    }
}

/// 24-byte little-endian VirtIO Sound `PCM_SET_PARAMS` request payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioSndPcmSetParams {
    /// Control header (typically [`VIRTIO_SND_R_PCM_SET_PARAMS`]).
    pub hdr: VirtioSndHdr,
    /// Target PCM stream identifier.
    pub stream_id: u32,
    /// Total ring buffer size in bytes (must be non-zero and `>= period_bytes`).
    pub buffer_bytes: u32,
    /// Period size in bytes (must be non-zero).
    pub period_bytes: u32,
    /// Bitmask of enabled `VIRTIO_SND_PCM_F_*` features.
    pub features: u32,
    /// Channel count (`1..=16`).
    pub channels: u8,
    /// Sample format identifier (`VIRTIO_SND_PCM_FMT_*`).
    pub format: u8,
    /// Frame rate identifier (`VIRTIO_SND_PCM_RATE_*`).
    pub rate: u8,
    /// Reserved padding byte (zero on creation).
    pub padding: u8,
}

impl VirtioSndPcmSetParams {
    /// Creates a new `PCM_SET_PARAMS` request with `hdr.code = PCM_SET_PARAMS`
    /// and validates its bounds.
    pub fn new(
        stream_id: u32,
        buffer_bytes: u32,
        period_bytes: u32,
        features: u32,
        channels: u8,
        format: u8,
        rate: u8,
    ) -> Result<Self, Errno> {
        let params = Self {
            hdr: VirtioSndHdr::new(VirtioSndHdr::PCM_SET_PARAMS),
            stream_id,
            buffer_bytes,
            period_bytes,
            features,
            channels,
            format,
            rate,
            padding: 0,
        };
        params.validate()?;
        Ok(params)
    }

    /// Validates parameter invariants:
    /// - `buffer_bytes > 0`
    /// - `period_bytes > 0`
    /// - `buffer_bytes >= period_bytes`
    /// - `channels` in `1..=16`
    pub fn validate(&self) -> Result<(), Errno> {
        if self.buffer_bytes == 0
            || self.period_bytes == 0
            || self.buffer_bytes < self.period_bytes
            || !(MIN_CHANNELS..=MAX_CHANNELS).contains(&self.channels)
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes this request into a fixed 24-byte little-endian array.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; VIRTIO_SND_PCM_SET_PARAMS_SIZE] {
        let h = self.hdr.to_le_bytes();
        let s = self.stream_id.to_le_bytes();
        let b = self.buffer_bytes.to_le_bytes();
        let p = self.period_bytes.to_le_bytes();
        let f = self.features.to_le_bytes();
        [
            h[0],
            h[1],
            h[2],
            h[3],
            s[0],
            s[1],
            s[2],
            s[3],
            b[0],
            b[1],
            b[2],
            b[3],
            p[0],
            p[1],
            p[2],
            p[3],
            f[0],
            f[1],
            f[2],
            f[3],
            self.channels,
            self.format,
            self.rate,
            self.padding,
        ]
    }

    /// Validates and encodes this request into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        self.validate()?;
        let dst = out
            .get_mut(..VIRTIO_SND_PCM_SET_PARAMS_SIZE)
            .ok_or(Errno::Einval)?;
        dst.copy_from_slice(&self.to_le_bytes());
        Ok(VIRTIO_SND_PCM_SET_PARAMS_SIZE)
    }

    /// Decodes a 24-byte little-endian `PCM_SET_PARAMS` request from `src` and
    /// validates its fields.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < VIRTIO_SND_PCM_SET_PARAMS_SIZE {
            return Err(Errno::Einval);
        }
        let channels = *src.get(20).ok_or(Errno::Einval)?;
        let format = *src.get(21).ok_or(Errno::Einval)?;
        let rate = *src.get(22).ok_or(Errno::Einval)?;
        let padding = *src.get(23).ok_or(Errno::Einval)?;
        let params = Self {
            hdr: VirtioSndHdr::decode(src)?,
            stream_id: read_u32_le(src, 4)?,
            buffer_bytes: read_u32_le(src, 8)?,
            period_bytes: read_u32_le(src, 12)?,
            features: read_u32_le(src, 16)?,
            channels,
            format,
            rate,
            padding,
        };
        params.validate()?;
        Ok(params)
    }

    /// Deterministic 64-bit FNV-1a hash of the encoded `PCM_SET_PARAMS` payload.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        fnv1a_update(FNV_OFFSET_BASIS, &self.to_le_bytes())
    }
}

/// Computes a deterministic 64-bit FNV-1a hash across a header, transfer
/// descriptor, completion status, and PCM parameter payload.
#[must_use]
pub fn hash_state(
    hdr: &VirtioSndHdr,
    xfer: &VirtioSndPcmXfer,
    status: &VirtioSndPcmStatus,
    params: &VirtioSndPcmSetParams,
) -> u64 {
    let h = fnv1a_update(FNV_OFFSET_BASIS, &hdr.to_le_bytes());
    let h = fnv1a_update(h, &xfer.to_le_bytes());
    let h = fnv1a_update(h, &status.to_le_bytes());
    fnv1a_update(h, &params.to_le_bytes())
}
