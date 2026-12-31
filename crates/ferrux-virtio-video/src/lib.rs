//! Deterministic, zero-allocation VirtIO Video command header codec and
//! fixed-capacity stream state machine.
//!
//! Covers 8-byte little-endian `VirtioVideoCmdHdr` encoding/decoding, standard
//! command and response codes, a fixed-capacity `VideoStreamTable` enforcing
//! lifecycle transitions and resource accounting, and deterministic FNV-1a
//! state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Query device capability metadata.
pub const VIRTIO_VIDEO_CMD_QUERY_CAPABILITY: u32 = 0x0100;
/// Create a new decoding or encoding stream.
pub const VIRTIO_VIDEO_CMD_STREAM_CREATE: u32 = 0x0101;
/// Destroy an existing stream.
pub const VIRTIO_VIDEO_CMD_STREAM_DESTROY: u32 = 0x0102;
/// Drain pending work from a stream.
pub const VIRTIO_VIDEO_CMD_STREAM_DRAIN: u32 = 0x0103;
/// Create a buffer resource attached to a stream.
pub const VIRTIO_VIDEO_CMD_RESOURCE_CREATE: u32 = 0x0104;
/// Queue a resource for processing on a stream.
pub const VIRTIO_VIDEO_CMD_RESOURCE_QUEUE: u32 = 0x0105;
/// Destroy all resources attached to a stream.
pub const VIRTIO_VIDEO_CMD_RESOURCE_DESTROY_ALL: u32 = 0x0106;
/// Retrieve stream parameters.
pub const VIRTIO_VIDEO_CMD_GET_PARAMS: u32 = 0x0107;
/// Configure stream parameters.
pub const VIRTIO_VIDEO_CMD_SET_PARAMS: u32 = 0x0108;

/// Command succeeded with no payload data.
pub const VIRTIO_VIDEO_RESP_OK_NODATA: u32 = 0x0200;
/// Command referenced an invalid or unknown stream ID.
pub const VIRTIO_VIDEO_RESP_ERR_INVALID_STREAM_ID: u32 = 0x0202;
/// Command contained an invalid parameter or illegal transition.
pub const VIRTIO_VIDEO_RESP_ERR_INVALID_PARAMETER: u32 = 0x0203;

/// Encoded byte size of [`VirtioVideoCmdHdr`].
pub const VIRTIO_VIDEO_CMD_HDR_SIZE: usize = 8;
/// Default maximum number of streams in [`VideoStreamTable`].
pub const MAX_VIDEO_STREAMS: usize = 16;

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

/// 8-byte little-endian VirtIO Video command/response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioVideoCmdHdr {
    /// Command or response type code.
    pub cmd_type: u32,
    /// Target stream identifier (`0` for device-wide commands).
    pub stream_id: u32,
}

impl VirtioVideoCmdHdr {
    /// Query device capability metadata (`0x0100`).
    pub const QUERY_CAPABILITY: u32 = VIRTIO_VIDEO_CMD_QUERY_CAPABILITY;
    /// Create a stream (`0x0101`).
    pub const STREAM_CREATE: u32 = VIRTIO_VIDEO_CMD_STREAM_CREATE;
    /// Destroy a stream (`0x0102`).
    pub const STREAM_DESTROY: u32 = VIRTIO_VIDEO_CMD_STREAM_DESTROY;
    /// Drain a stream (`0x0103`).
    pub const STREAM_DRAIN: u32 = VIRTIO_VIDEO_CMD_STREAM_DRAIN;
    /// Create a resource (`0x0104`).
    pub const RESOURCE_CREATE: u32 = VIRTIO_VIDEO_CMD_RESOURCE_CREATE;
    /// Queue a resource (`0x0105`).
    pub const RESOURCE_QUEUE: u32 = VIRTIO_VIDEO_CMD_RESOURCE_QUEUE;
    /// Destroy all resources on a stream (`0x0106`).
    pub const RESOURCE_DESTROY_ALL: u32 = VIRTIO_VIDEO_CMD_RESOURCE_DESTROY_ALL;
    /// Get stream parameters (`0x0107`).
    pub const GET_PARAMS: u32 = VIRTIO_VIDEO_CMD_GET_PARAMS;
    /// Set stream parameters (`0x0108`).
    pub const SET_PARAMS: u32 = VIRTIO_VIDEO_CMD_SET_PARAMS;

    /// Success response with no data (`0x0200`).
    pub const RESP_OK_NODATA: u32 = VIRTIO_VIDEO_RESP_OK_NODATA;
    /// Invalid stream ID error response (`0x0202`).
    pub const RESP_ERR_INVALID_STREAM_ID: u32 = VIRTIO_VIDEO_RESP_ERR_INVALID_STREAM_ID;
    /// Invalid parameter error response (`0x0203`).
    pub const RESP_ERR_INVALID_PARAMETER: u32 = VIRTIO_VIDEO_RESP_ERR_INVALID_PARAMETER;

    /// Creates a new header.
    #[must_use]
    pub const fn new(cmd_type: u32, stream_id: u32) -> Self {
        Self {
            cmd_type,
            stream_id,
        }
    }

    /// Returns `true` if `cmd_type` is a known command constant.
    #[must_use]
    pub const fn is_known_cmd(&self) -> bool {
        matches!(
            self.cmd_type,
            Self::QUERY_CAPABILITY
                | Self::STREAM_CREATE
                | Self::STREAM_DESTROY
                | Self::STREAM_DRAIN
                | Self::RESOURCE_CREATE
                | Self::RESOURCE_QUEUE
                | Self::RESOURCE_DESTROY_ALL
                | Self::GET_PARAMS
                | Self::SET_PARAMS
        )
    }

    /// Returns `true` if `cmd_type` is a known response constant.
    #[must_use]
    pub const fn is_known_resp(&self) -> bool {
        matches!(
            self.cmd_type,
            Self::RESP_OK_NODATA
                | Self::RESP_ERR_INVALID_STREAM_ID
                | Self::RESP_ERR_INVALID_PARAMETER
        )
    }

    /// Encodes this header into a fixed 8-byte little-endian array.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; VIRTIO_VIDEO_CMD_HDR_SIZE] {
        let c = self.cmd_type.to_le_bytes();
        let s = self.stream_id.to_le_bytes();
        [c[0], c[1], c[2], c[3], s[0], s[1], s[2], s[3]]
    }

    /// Encodes this header into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.len() < VIRTIO_VIDEO_CMD_HDR_SIZE {
            return Err(Errno::Einval);
        }
        write_u32_le(out, 0, self.cmd_type)?;
        write_u32_le(out, 4, self.stream_id)?;
        Ok(VIRTIO_VIDEO_CMD_HDR_SIZE)
    }

    /// Decodes an 8-byte little-endian header from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < VIRTIO_VIDEO_CMD_HDR_SIZE {
            return Err(Errno::Einval);
        }
        Ok(Self {
            cmd_type: read_u32_le(src, 0)?,
            stream_id: read_u32_le(src, 4)?,
        })
    }

    /// Deterministic 64-bit FNV-1a hash of the encoded header.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        fnv1a_update(FNV_OFFSET_BASIS, &self.to_le_bytes())
    }
}

/// Lifecycle state of a VirtIO Video stream slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamState {
    /// Slot has never been allocated.
    Idle = 0,
    /// Stream is active and accepts resource/parameter operations.
    Created = 1,
    /// Stream is draining queued work.
    Draining = 2,
    /// Stream has been destroyed.
    Destroyed = 3,
}

/// Per-stream record stored in [`VideoStreamTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoStreamEntry {
    /// Stream identifier.
    pub stream_id: u32,
    /// Current lifecycle state.
    pub state: StreamState,
    /// Number of live resources attached to this stream.
    pub resource_count: u32,
    /// Number of queued resource submissions on this stream.
    pub queued_count: u32,
}

impl VideoStreamEntry {
    const EMPTY: Self = Self {
        stream_id: 0,
        state: StreamState::Idle,
        resource_count: 0,
        queued_count: 0,
    };
}

/// Fixed-capacity table tracking VirtIO Video stream states and resource counts.
#[derive(Clone, Copy, Debug)]
pub struct VideoStreamTable<const N: usize = MAX_VIDEO_STREAMS> {
    slots: [VideoStreamEntry; N],
}

impl<const N: usize> Default for VideoStreamTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> VideoStreamTable<N> {
    /// Creates an empty stream table with all slots [`StreamState::Idle`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [VideoStreamEntry::EMPTY; N],
        }
    }

    fn find_slot_index(&self, stream_id: u32) -> Option<usize> {
        let mut idx = 0;
        let mut destroyed_match = None;
        for slot in &self.slots {
            if slot.stream_id == stream_id {
                match slot.state {
                    StreamState::Created | StreamState::Draining => return Some(idx),
                    StreamState::Destroyed => destroyed_match = Some(idx),
                    StreamState::Idle => {}
                }
            }
            idx = idx.saturating_add(1);
        }
        destroyed_match
    }

    /// Creates a new stream with `stream_id`.
    ///
    /// Returns `Errno::Eexist` if an active (`Created` or `Draining`) stream
    /// with `stream_id` already exists, or `Errno::Enospc` if no slot is free.
    pub fn create_stream(&mut self, stream_id: u32) -> Result<(), Errno> {
        if let Some(slot) = self.slots.iter().find(|s| {
            s.stream_id == stream_id
                && matches!(s.state, StreamState::Created | StreamState::Draining)
        }) {
            let _ = slot;
            return Err(Errno::Eexist);
        }

        // Prefer never-used Idle slots; otherwise reuse a Destroyed slot.
        let target = if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.state == StreamState::Idle)
        {
            slot
        } else {
            self.slots
                .iter_mut()
                .find(|s| s.state == StreamState::Destroyed)
                .ok_or(Errno::Enospc)?
        };

        *target = VideoStreamEntry {
            stream_id,
            state: StreamState::Created,
            resource_count: 0,
            queued_count: 0,
        };
        Ok(())
    }

    /// Attaches one resource to a `Created` stream.
    pub fn resource_create(&mut self, stream_id: u32) -> Result<u32, Errno> {
        let idx = self.find_slot_index(stream_id).ok_or(Errno::Enoent)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Enoent)?;
        if slot.state != StreamState::Created {
            return Err(Errno::Einval);
        }
        let next = slot.resource_count.checked_add(1).ok_or(Errno::Einval)?;
        slot.resource_count = next;
        Ok(next)
    }

    /// Queues one resource on a `Created` stream that has at least one resource.
    pub fn resource_queue(&mut self, stream_id: u32) -> Result<u32, Errno> {
        let idx = self.find_slot_index(stream_id).ok_or(Errno::Enoent)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Enoent)?;
        if slot.state != StreamState::Created || slot.resource_count == 0 {
            return Err(Errno::Einval);
        }
        let next = slot.queued_count.checked_add(1).ok_or(Errno::Einval)?;
        slot.queued_count = next;
        Ok(next)
    }

    /// Destroys all resources attached to a `Created` or `Draining` stream.
    pub fn resource_destroy_all(&mut self, stream_id: u32) -> Result<(), Errno> {
        let idx = self.find_slot_index(stream_id).ok_or(Errno::Enoent)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Enoent)?;
        if !matches!(slot.state, StreamState::Created | StreamState::Draining) {
            return Err(Errno::Einval);
        }
        slot.resource_count = 0;
        slot.queued_count = 0;
        Ok(())
    }

    /// Transitions a `Created` stream to [`StreamState::Draining`].
    pub fn drain_stream(&mut self, stream_id: u32) -> Result<(), Errno> {
        let idx = self.find_slot_index(stream_id).ok_or(Errno::Enoent)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Enoent)?;
        if slot.state != StreamState::Created {
            return Err(Errno::Einval);
        }
        slot.state = StreamState::Draining;
        Ok(())
    }

    /// Completes draining on a `Draining` stream, returning it to
    /// [`StreamState::Created`] with `queued_count = 0`.
    pub fn finish_drain(&mut self, stream_id: u32) -> Result<(), Errno> {
        let idx = self.find_slot_index(stream_id).ok_or(Errno::Enoent)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Enoent)?;
        if slot.state != StreamState::Draining {
            return Err(Errno::Einval);
        }
        slot.state = StreamState::Created;
        slot.queued_count = 0;
        Ok(())
    }

    /// Transitions a `Created` or `Draining` stream to [`StreamState::Destroyed`]
    /// and clears its resource and queued counts.
    pub fn destroy_stream(&mut self, stream_id: u32) -> Result<(), Errno> {
        let idx = self.find_slot_index(stream_id).ok_or(Errno::Enoent)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Enoent)?;
        if !matches!(slot.state, StreamState::Created | StreamState::Draining) {
            return Err(Errno::Einval);
        }
        slot.state = StreamState::Destroyed;
        slot.resource_count = 0;
        slot.queued_count = 0;
        Ok(())
    }

    /// Returns the entry for `stream_id`, if present.
    #[must_use]
    pub fn get(&self, stream_id: u32) -> Option<VideoStreamEntry> {
        let idx = self.find_slot_index(stream_id)?;
        self.slots.get(idx).copied()
    }

    /// Returns the number of active (`Created` or `Draining`) streams.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s.state, StreamState::Created | StreamState::Draining))
            .count()
    }

    /// Deterministic 64-bit FNV-1a hash of the entire stream table state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        for slot in &self.slots {
            h = fnv1a_update(h, &slot.stream_id.to_le_bytes());
            h = fnv1a_update(h, &[slot.state as u8]);
            h = fnv1a_update(h, &slot.resource_count.to_le_bytes());
            h = fnv1a_update(h, &slot.queued_count.to_le_bytes());
        }
        h
    }
}
