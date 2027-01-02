// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic zero-`unsafe` `AF_UNIX` stream/datagram socket pairs and
//! loopback packet ring (`net/unix/af_unix.c`, `drivers/net/loopback.c`).
//!
//! Built solely on [`ferrux_types`] with zero crates.io dependencies, fixed
//! bounded buffers, generational capability handles, POSIX-aligned
//! `EPIPE` / `EAGAIN` / EOF semantics, deterministic FNV-1a state hashing, and
//! invariant verification.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId};

/// Fixed per-socket stream receive ring buffer capacity in bytes (power of two).
pub const SOCKET_BUF_SIZE: usize = 256;

/// Bitmask for wrap-around byte ring indexing without modulo arithmetic.
const SOCKET_BUF_MASK: usize = SOCKET_BUF_SIZE.saturating_sub(1);

/// Maximum payload size in bytes for a single `AF_UNIX` datagram.
pub const DGRAM_MAX_LEN: usize = 64;

/// Fixed per-socket datagram queue capacity in packets (power of two).
pub const DGRAM_QUEUE_CAP: usize = 4;

/// Bitmask for wrap-around datagram queue indexing without modulo arithmetic.
const DGRAM_QUEUE_MASK: usize = DGRAM_QUEUE_CAP.saturating_sub(1);

/// Maximum payload size in bytes for a single loopback frame.
pub const LOOPBACK_MAX_FRAME: usize = 128;

/// Fixed capacity of the loopback packet ring (power of two).
pub const LOOPBACK_RING_CAP: usize = 16;

/// Bitmask for wrap-around loopback ring indexing without modulo arithmetic.
const LOOPBACK_RING_MASK: usize = LOOPBACK_RING_CAP.saturating_sub(1);

/// Default maximum number of concurrent sockets in a [`SocketArena`].
pub const MAX_SOCKETS: usize = 32;

const _: () = assert!(SOCKET_BUF_SIZE.is_power_of_two());
const _: () = assert!(DGRAM_QUEUE_CAP.is_power_of_two());
const _: () = assert!(LOOPBACK_RING_CAP.is_power_of_two());

/// Generational capability handle referencing a [`Socket`] in a [`SocketArena`].
pub type SocketId = GenId<Socket>;

/// `AF_UNIX` socket communication semantics.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SocketType {
    /// Reliable, ordered, connection-oriented byte stream (`SOCK_STREAM`).
    Stream = 1,
    /// Message-boundary-preserving datagram socket (`SOCK_DGRAM`).
    Datagram = 2,
}

impl SocketType {
    #[must_use]
    const fn tag(self) -> u32 {
        match self {
            Self::Stream => 1,
            Self::Datagram => 2,
        }
    }
}

/// Direction passed to [`SocketArena::shutdown`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ShutdownHow {
    /// Disallow further receives (`SHUT_RD`).
    Read = 0,
    /// Disallow further sends (`SHUT_WR`).
    Write = 1,
    /// Disallow both sends and receives (`SHUT_RDWR`).
    Both = 2,
}

/// Lifecycle state of an `AF_UNIX` socket endpoint.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SocketState {
    /// Full-duplex communication is permitted.
    Connected = 0,
    /// Local receive direction has been shut down (`SHUT_RD`).
    ShutdownRead = 1,
    /// Local send direction has been shut down (`SHUT_WR`).
    ShutdownWrite = 2,
    /// Both send and receive directions have been shut down (`SHUT_RDWR`).
    ShutdownBoth = 3,
    /// Socket endpoint has been closed and removed from the arena.
    Closed = 4,
}

impl SocketState {
    #[must_use]
    const fn tag(self) -> u32 {
        match self {
            Self::Connected => 0,
            Self::ShutdownRead => 1,
            Self::ShutdownWrite => 2,
            Self::ShutdownBoth => 3,
            Self::Closed => 4,
        }
    }

    /// Returns `true` if the local socket can still accept incoming data from its peer.
    #[must_use]
    pub const fn allows_read(self) -> bool {
        matches!(self, Self::Connected | Self::ShutdownWrite)
    }

    /// Returns `true` if the local socket is still permitted to transmit data to its peer.
    #[must_use]
    pub const fn allows_write(self) -> bool {
        matches!(self, Self::Connected | Self::ShutdownRead)
    }

    /// Returns `true` when the socket is in the closed state.
    #[must_use]
    pub const fn is_closed(self) -> bool {
        matches!(self, Self::Closed)
    }

    /// Monotonically transitions the socket state according to `how`.
    #[must_use]
    const fn apply_shutdown(self, how: ShutdownHow) -> Self {
        match (self, how) {
            (Self::Closed, _) => Self::Closed,
            (Self::ShutdownBoth, _) | (_, ShutdownHow::Both) => Self::ShutdownBoth,
            (Self::Connected, ShutdownHow::Read) => Self::ShutdownRead,
            (Self::Connected, ShutdownHow::Write) => Self::ShutdownWrite,
            (Self::ShutdownRead, ShutdownHow::Read) => Self::ShutdownRead,
            (Self::ShutdownWrite, ShutdownHow::Write) => Self::ShutdownWrite,
            (Self::ShutdownRead, ShutdownHow::Write) | (Self::ShutdownWrite, ShutdownHow::Read) => {
                Self::ShutdownBoth
            }
        }
    }
}

/// Fixed-capacity byte ring buffer backing `SOCK_STREAM` receive queues.
#[derive(Clone, Debug)]
struct ByteRing {
    data: [u8; SOCKET_BUF_SIZE],
    read_pos: usize,
    write_pos: usize,
    len: usize,
}

impl Default for ByteRing {
    fn default() -> Self {
        Self::new()
    }
}

impl ByteRing {
    #[must_use]
    const fn new() -> Self {
        Self {
            data: [0u8; SOCKET_BUF_SIZE],
            read_pos: 0,
            write_pos: 0,
            len: 0,
        }
    }

    #[must_use]
    const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    const fn available(&self) -> usize {
        SOCKET_BUF_SIZE.saturating_sub(self.len)
    }

    fn push(&mut self, src: &[u8]) -> Result<usize, Errno> {
        if src.is_empty() {
            return Ok(0);
        }
        let avail = self.available();
        if avail == 0 {
            return Err(Errno::Eagain);
        }
        let to_write = src.len().min(avail);
        let mut written = 0usize;
        while written < to_write {
            let Some(&byte) = src.get(written) else {
                break;
            };
            let idx = self.write_pos & SOCKET_BUF_MASK;
            let Some(slot) = self.data.get_mut(idx) else {
                break;
            };
            *slot = byte;
            self.write_pos = self.write_pos.wrapping_add(1) & SOCKET_BUF_MASK;
            self.len = self.len.saturating_add(1);
            written = written.saturating_add(1);
        }
        Ok(written)
    }

    fn pop(&mut self, dst: &mut [u8]) -> usize {
        let to_read = dst.len().min(self.len);
        let mut read = 0usize;
        while read < to_read {
            let idx = self.read_pos & SOCKET_BUF_MASK;
            let Some(&byte) = self.data.get(idx) else {
                break;
            };
            let Some(out) = dst.get_mut(read) else {
                break;
            };
            *out = byte;
            self.read_pos = self.read_pos.wrapping_add(1) & SOCKET_BUF_MASK;
            self.len = self.len.saturating_sub(1);
            read = read.saturating_add(1);
        }
        read
    }

    #[must_use]
    const fn verify_invariants(&self) -> bool {
        if self.len > SOCKET_BUF_SIZE {
            return false;
        }
        if self.read_pos >= SOCKET_BUF_SIZE || self.write_pos >= SOCKET_BUF_SIZE {
            return false;
        }
        let expected_write = self.read_pos.wrapping_add(self.len) & SOCKET_BUF_MASK;
        expected_write == self.write_pos
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        let mut offset = 0usize;
        while offset < self.len {
            let idx = self.read_pos.wrapping_add(offset) & SOCKET_BUF_MASK;
            if let Some(&byte) = self.data.get(idx) {
                hasher.write_bytes(&[byte]);
            }
            offset = offset.saturating_add(1);
        }
    }
}

/// One fixed-capacity datagram payload slot.
#[derive(Clone, Debug)]
struct DatagramSlot {
    data: [u8; DGRAM_MAX_LEN],
    len: usize,
}

impl DatagramSlot {
    #[must_use]
    const fn empty() -> Self {
        Self {
            data: [0u8; DGRAM_MAX_LEN],
            len: 0,
        }
    }
}

/// Fixed-capacity FIFO queue of discrete datagrams backing `SOCK_DGRAM` sockets.
#[derive(Clone, Debug)]
struct DatagramRing {
    slots: [DatagramSlot; DGRAM_QUEUE_CAP],
    read_pos: usize,
    write_pos: usize,
    len: usize,
}

impl Default for DatagramRing {
    fn default() -> Self {
        Self::new()
    }
}

impl DatagramRing {
    #[must_use]
    const fn new() -> Self {
        Self {
            slots: [const { DatagramSlot::empty() }; DGRAM_QUEUE_CAP],
            read_pos: 0,
            write_pos: 0,
            len: 0,
        }
    }

    #[must_use]
    const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn push(&mut self, src: &[u8]) -> Result<usize, Errno> {
        if src.len() > DGRAM_MAX_LEN {
            return Err(Errno::Einval);
        }
        if self.len >= DGRAM_QUEUE_CAP {
            return Err(Errno::Eagain);
        }
        let idx = self.write_pos & DGRAM_QUEUE_MASK;
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(Errno::Eio);
        };
        let mut i = 0usize;
        while i < src.len() {
            if let (Some(&byte), Some(dst)) = (src.get(i), slot.data.get_mut(i)) {
                *dst = byte;
            }
            i = i.saturating_add(1);
        }
        slot.len = src.len();
        self.write_pos = self.write_pos.wrapping_add(1) & DGRAM_QUEUE_MASK;
        self.len = self.len.saturating_add(1);
        Ok(src.len())
    }

    fn pop(&mut self, dst: &mut [u8]) -> usize {
        if self.len == 0 {
            return 0;
        }
        let idx = self.read_pos & DGRAM_QUEUE_MASK;
        let Some(slot) = self.slots.get_mut(idx) else {
            return 0;
        };
        let to_copy = slot.len.min(dst.len());
        let mut i = 0usize;
        while i < to_copy {
            if let (Some(&byte), Some(out)) = (slot.data.get(i), dst.get_mut(i)) {
                *out = byte;
            }
            i = i.saturating_add(1);
        }
        slot.len = 0;
        self.read_pos = self.read_pos.wrapping_add(1) & DGRAM_QUEUE_MASK;
        self.len = self.len.saturating_sub(1);
        to_copy
    }

    #[must_use]
    fn verify_invariants(&self) -> bool {
        if self.len > DGRAM_QUEUE_CAP {
            return false;
        }
        if self.read_pos >= DGRAM_QUEUE_CAP || self.write_pos >= DGRAM_QUEUE_CAP {
            return false;
        }
        let expected_write = self.read_pos.wrapping_add(self.len) & DGRAM_QUEUE_MASK;
        if expected_write != self.write_pos {
            return false;
        }
        for slot in &self.slots {
            if slot.len > DGRAM_MAX_LEN {
                return false;
            }
        }
        true
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        let mut offset = 0usize;
        while offset < self.len {
            let idx = self.read_pos.wrapping_add(offset) & DGRAM_QUEUE_MASK;
            if let Some(slot) = self.slots.get(idx) {
                hasher.write_u64(slot.len as u64);
                if let Some(bytes) = slot.data.get(..slot.len) {
                    hasher.write_bytes(bytes);
                }
            }
            offset = offset.saturating_add(1);
        }
    }
}

/// Receive buffer discriminated by [`SocketType`].
#[derive(Clone, Debug)]
enum RxBuffer {
    Stream(ByteRing),
    Datagram(DatagramRing),
}

impl RxBuffer {
    #[must_use]
    const fn new(sock_type: SocketType) -> Self {
        match sock_type {
            SocketType::Stream => Self::Stream(ByteRing::new()),
            SocketType::Datagram => Self::Datagram(DatagramRing::new()),
        }
    }

    #[must_use]
    const fn sock_type(&self) -> SocketType {
        match self {
            Self::Stream(_) => SocketType::Stream,
            Self::Datagram(_) => SocketType::Datagram,
        }
    }

    #[must_use]
    const fn is_empty(&self) -> bool {
        match self {
            Self::Stream(ring) => ring.is_empty(),
            Self::Datagram(ring) => ring.is_empty(),
        }
    }

    #[must_use]
    const fn len(&self) -> usize {
        match self {
            Self::Stream(ring) => ring.len(),
            Self::Datagram(ring) => ring.len(),
        }
    }

    fn push(&mut self, src: &[u8]) -> Result<usize, Errno> {
        match self {
            Self::Stream(ring) => ring.push(src),
            Self::Datagram(ring) => ring.push(src),
        }
    }

    fn pop(&mut self, dst: &mut [u8]) -> usize {
        match self {
            Self::Stream(ring) => ring.pop(dst),
            Self::Datagram(ring) => ring.pop(dst),
        }
    }

    #[must_use]
    fn verify_invariants(&self) -> bool {
        match self {
            Self::Stream(ring) => ring.verify_invariants(),
            Self::Datagram(ring) => ring.verify_invariants(),
        }
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        match self {
            Self::Stream(ring) => ring.hash_into(hasher),
            Self::Datagram(ring) => ring.hash_into(hasher),
        }
    }
}

/// An `AF_UNIX` socket endpoint stored inside a [`SocketArena`].
#[derive(Clone, Debug)]
pub struct Socket {
    sock_type: SocketType,
    state: SocketState,
    peer: Option<SocketId>,
    rx: RxBuffer,
}

impl Socket {
    #[must_use]
    const fn new(sock_type: SocketType) -> Self {
        Self {
            sock_type,
            state: SocketState::Connected,
            peer: None,
            rx: RxBuffer::new(sock_type),
        }
    }

    /// Communication type (`Stream` or `Datagram`).
    #[must_use]
    pub const fn sock_type(&self) -> SocketType {
        self.sock_type
    }

    /// Current lifecycle/shutdown state.
    #[must_use]
    pub const fn state(&self) -> SocketState {
        self.state
    }

    /// Connected peer handle, or `None` if the peer has been closed.
    #[must_use]
    pub const fn peer(&self) -> Option<SocketId> {
        self.peer
    }

    /// Buffered bytes (for `Stream`) or queued datagrams (for `Datagram`).
    #[must_use]
    pub const fn rx_len(&self) -> usize {
        self.rx.len()
    }

    /// Returns `true` when the receive buffer has no queued data.
    #[must_use]
    pub const fn rx_is_empty(&self) -> bool {
        self.rx.is_empty()
    }
}

/// A bounded packet queued in a [`LoopbackRing`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopbackPacket {
    pub src_port: u16,
    pub dst_port: u16,
    data: [u8; LOOPBACK_MAX_FRAME],
    len: usize,
}

impl LoopbackPacket {
    /// Returns the valid payload slice of this loopback frame.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.data.get(..self.len).unwrap_or(&[])
    }

    /// Payload length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when this packet carries a zero-byte payload.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Deterministic fixed-capacity loopback packet FIFO ring.
#[derive(Clone, Debug)]
pub struct LoopbackRing {
    slots: [Option<LoopbackPacket>; LOOPBACK_RING_CAP],
    read_pos: usize,
    write_pos: usize,
    len: usize,
    dropped: u64,
}

impl Default for LoopbackRing {
    fn default() -> Self {
        Self::new()
    }
}

impl LoopbackRing {
    /// Creates an empty loopback packet ring.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; LOOPBACK_RING_CAP],
            read_pos: 0,
            write_pos: 0,
            len: 0,
            dropped: 0,
        }
    }

    /// Number of packets currently queued.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no packets are queued.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` when the loopback ring is full.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == LOOPBACK_RING_CAP
    }

    /// Total number of packets rejected due to ring exhaustion.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Enqueues a packet onto the loopback ring.
    ///
    /// Returns `Err(Errno::Einval)` if `payload.len() > LOOPBACK_MAX_FRAME`,
    /// or `Err(Errno::Eagain)` (incrementing [`Self::dropped`]) if the ring is full.
    pub fn send(&mut self, src_port: u16, dst_port: u16, payload: &[u8]) -> Result<usize, Errno> {
        if payload.len() > LOOPBACK_MAX_FRAME {
            return Err(Errno::Einval);
        }
        if self.len >= LOOPBACK_RING_CAP {
            self.dropped = self.dropped.saturating_add(1);
            return Err(Errno::Eagain);
        }
        let mut data = [0u8; LOOPBACK_MAX_FRAME];
        let mut i = 0usize;
        while i < payload.len() {
            if let (Some(&byte), Some(dst)) = (payload.get(i), data.get_mut(i)) {
                *dst = byte;
            }
            i = i.saturating_add(1);
        }
        let idx = self.write_pos & LOOPBACK_RING_MASK;
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(Errno::Eio);
        };
        *slot = Some(LoopbackPacket {
            src_port,
            dst_port,
            data,
            len: payload.len(),
        });
        self.write_pos = self.write_pos.wrapping_add(1) & LOOPBACK_RING_MASK;
        self.len = self.len.saturating_add(1);
        Ok(payload.len())
    }

    /// Dequeues the oldest packet from the loopback ring.
    pub fn recv(&mut self) -> Option<LoopbackPacket> {
        if self.len == 0 {
            return None;
        }
        let idx = self.read_pos & LOOPBACK_RING_MASK;
        let slot = self.slots.get_mut(idx)?;
        let pkt = slot.take();
        if pkt.is_some() {
            self.read_pos = self.read_pos.wrapping_add(1) & LOOPBACK_RING_MASK;
            self.len = self.len.saturating_sub(1);
        }
        pkt
    }

    /// Verifies ring pointer, occupancy, and packet-length invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.len > LOOPBACK_RING_CAP {
            return false;
        }
        if self.read_pos >= LOOPBACK_RING_CAP || self.write_pos >= LOOPBACK_RING_CAP {
            return false;
        }
        let expected_write = self.read_pos.wrapping_add(self.len) & LOOPBACK_RING_MASK;
        if expected_write != self.write_pos {
            return false;
        }
        let mut occupied = 0usize;
        for pkt in self.slots.iter().flatten() {
            if pkt.len > LOOPBACK_MAX_FRAME {
                return false;
            }
            occupied = occupied.saturating_add(1);
        }
        occupied == self.len
    }

    /// Writes canonical loopback ring state into `hasher`.
    pub fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        hasher.write_u64(self.dropped);
        let mut offset = 0usize;
        while offset < self.len {
            let idx = self.read_pos.wrapping_add(offset) & LOOPBACK_RING_MASK;
            if let Some(Some(pkt)) = self.slots.get(idx) {
                hasher.write_u32(u32::from(pkt.src_port));
                hasher.write_u32(u32::from(pkt.dst_port));
                hasher.write_u64(pkt.len as u64);
                hasher.write_bytes(pkt.payload());
            }
            offset = offset.saturating_add(1);
        }
    }

    /// Computes a deterministic FNV-1a 64-bit hash of the loopback ring state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_into(&mut hasher);
        hasher.finish()
    }
}

/// Deterministic bounded arena managing `AF_UNIX` socket pairs and a loopback ring.
#[derive(Debug)]
pub struct SocketArena {
    sockets: Arena<Socket, MAX_SOCKETS>,
    loopback: LoopbackRing,
}

impl Default for SocketArena {
    fn default() -> Self {
        Self::new()
    }
}

impl SocketArena {
    /// Creates an empty [`SocketArena`] with an empty [`LoopbackRing`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sockets: Arena::new(),
            loopback: LoopbackRing::new(),
        }
    }

    /// Number of currently open sockets in the arena.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.sockets.len()
    }

    /// Returns `true` when no sockets are currently open.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.sockets.is_empty()
    }

    /// Looks up an open socket by its generational handle.
    #[must_use]
    pub fn get(&self, id: SocketId) -> Option<&Socket> {
        self.sockets.get(id)
    }

    /// Returns a shared reference to the embedded loopback packet ring.
    #[must_use]
    pub const fn loopback(&self) -> &LoopbackRing {
        &self.loopback
    }

    /// Returns a mutable reference to the embedded loopback packet ring.
    pub const fn loopback_mut(&mut self) -> &mut LoopbackRing {
        &mut self.loopback
    }

    /// Creates a connected bidirectional pair of `AF_UNIX` sockets.
    ///
    /// Returns `Err(Errno::Enomem)` without modifying the arena if fewer than
    /// two slots remain available.
    pub fn socketpair(&mut self, sock_type: SocketType) -> Result<(SocketId, SocketId), Errno> {
        if self.sockets.len().saturating_add(2) > MAX_SOCKETS {
            return Err(Errno::Enomem);
        }
        let a = self.sockets.insert(Socket::new(sock_type))?;
        let b = match self.sockets.insert(Socket::new(sock_type)) {
            Ok(id) => id,
            Err(err) => {
                let _ = self.sockets.remove(a);
                return Err(err);
            }
        };
        if let Some(sock_a) = self.sockets.get_mut(a) {
            sock_a.peer = Some(b);
        }
        if let Some(sock_b) = self.sockets.get_mut(b) {
            sock_b.peer = Some(a);
        }
        Ok((a, b))
    }

    /// Sends bytes (for `Stream`) or a discrete datagram (for `Datagram`) from `id` to its peer.
    ///
    /// # Errors
    /// - `Errno::Ebadf`: `id` is invalid, stale, or closed.
    /// - `Errno::Epipe`: local write direction is shut down, peer is closed, or
    ///   peer has shut down its read direction.
    /// - `Errno::Einval`: datagram payload exceeds [`DGRAM_MAX_LEN`].
    /// - `Errno::Eagain`: peer receive queue/ring is full.
    pub fn send(&mut self, id: SocketId, src: &[u8]) -> Result<usize, Errno> {
        let (state, peer_id, sock_type) = {
            let sock = self.sockets.get(id).ok_or(Errno::Ebadf)?;
            (sock.state, sock.peer, sock.sock_type)
        };
        if !state.allows_write() {
            return Err(Errno::Epipe);
        }
        let peer_id = peer_id.ok_or(Errno::Epipe)?;
        let peer = self.sockets.get_mut(peer_id).ok_or(Errno::Epipe)?;
        if !peer.state.allows_read() || peer.sock_type != sock_type {
            return Err(Errno::Epipe);
        }
        peer.rx.push(src)
    }

    /// Receives bytes (for `Stream`) or a discrete datagram (for `Datagram`) from `id`.
    ///
    /// Buffered data is drained before reporting EOF (`Ok(0)`). When the receive
    /// buffer is empty and either the local read end is shut down or the peer is
    /// closed / write-shut-down, returns `Ok(0)`. Otherwise returns `Err(Errno::Eagain)`.
    pub fn recv(&mut self, id: SocketId, dst: &mut [u8]) -> Result<usize, Errno> {
        let (state, peer_id, has_data) = {
            let sock = self.sockets.get(id).ok_or(Errno::Ebadf)?;
            (sock.state, sock.peer, !sock.rx.is_empty())
        };
        if has_data {
            let sock = self.sockets.get_mut(id).ok_or(Errno::Ebadf)?;
            return Ok(sock.rx.pop(dst));
        }
        if !state.allows_read() {
            return Ok(0);
        }
        let Some(peer_id) = peer_id else {
            return Ok(0);
        };
        let peer_can_write = self
            .sockets
            .get(peer_id)
            .is_some_and(|peer| peer.state.allows_write());
        if !peer_can_write {
            return Ok(0);
        }
        Err(Errno::Eagain)
    }

    /// Shuts down part or all of a full-duplex connection on `id`.
    pub fn shutdown(&mut self, id: SocketId, how: ShutdownHow) -> Result<(), Errno> {
        let sock = self.sockets.get_mut(id).ok_or(Errno::Ebadf)?;
        sock.state = sock.state.apply_shutdown(how);
        Ok(())
    }

    /// Closes `id`, unlinks it from its peer, and invalidates its generational handle.
    pub fn close(&mut self, id: SocketId) -> Result<(), Errno> {
        let removed = self.sockets.remove(id).ok_or(Errno::Ebadf)?;
        if let Some(peer_id) = removed.peer
            && let Some(peer) = self.sockets.get_mut(peer_id)
            && peer.peer == Some(id)
        {
            peer.peer = None;
        }
        Ok(())
    }

    /// Verifies all socket, peer-symmetry, buffer, and loopback ring invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        for (id, sock) in self.sockets.iter() {
            if sock.state.is_closed() {
                return false;
            }
            if sock.rx.sock_type() != sock.sock_type {
                return false;
            }
            if !sock.rx.verify_invariants() {
                return false;
            }
            if let Some(peer_id) = sock.peer {
                if peer_id == id {
                    return false;
                }
                let Some(peer) = self.sockets.get(peer_id) else {
                    return false;
                };
                if peer.peer != Some(id) || peer.sock_type != sock.sock_type {
                    return false;
                }
            }
        }
        self.loopback.verify_invariants()
    }

    /// Computes a deterministic FNV-1a 64-bit hash of the entire [`SocketArena`] state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.sockets.len() as u64);
        for (id, sock) in self.sockets.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            hasher.write_u32(sock.sock_type.tag());
            hasher.write_u32(sock.state.tag());
            match sock.peer {
                Some(peer) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_u32(peer.index());
                    hasher.write_u32(peer.generation());
                }
                None => {
                    hasher.write_bytes(&[0]);
                }
            }
            sock.rx.hash_into(&mut hasher);
        }
        self.loopback.hash_into(&mut hasher);
        hasher.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_socketpair_roundtrip_and_wraparound() -> Result<(), Errno> {
        let mut arena = SocketArena::new();
        let (a, b) = arena.socketpair(SocketType::Stream)?;
        assert!(arena.verify_invariants());

        let sent = arena.send(a, b"hello unix")?;
        assert_eq!(sent, 10);

        let mut buf = [0u8; 32];
        let got = arena.recv(b, &mut buf)?;
        assert_eq!(got, 10);
        assert_eq!(buf.get(..got), Some(&b"hello unix"[..]));

        // Empty open socket returns EAGAIN.
        assert_eq!(arena.recv(b, &mut buf), Err(Errno::Eagain));

        // Force wrap-around near SOCKET_BUF_SIZE.
        let chunk = [0x5Au8; 192];
        assert_eq!(arena.send(a, &chunk)?, 192);
        let mut sink = [0u8; 192];
        assert_eq!(arena.recv(b, &mut sink)?, 192);

        let full = [0xA5u8; SOCKET_BUF_SIZE];
        assert_eq!(arena.send(a, &full)?, SOCKET_BUF_SIZE);
        assert_eq!(arena.send(a, b"!"), Err(Errno::Eagain));
        assert!(arena.verify_invariants());

        let mut drain = [0u8; SOCKET_BUF_SIZE];
        assert_eq!(arena.recv(b, &mut drain)?, SOCKET_BUF_SIZE);
        assert_eq!(drain, full);
        assert!(arena.verify_invariants());
        Ok(())
    }

    #[test]
    fn datagram_socketpair_preserves_message_boundaries() -> Result<(), Errno> {
        let mut arena = SocketArena::new();
        let (a, b) = arena.socketpair(SocketType::Datagram)?;

        assert_eq!(arena.send(a, b"first")?, 5);
        assert_eq!(arena.send(a, b"second")?, 6);
        assert_eq!(arena.send(a, b"")?, 0);
        assert!(arena.verify_invariants());

        // Oversized datagram rejected.
        let too_big = [1u8; DGRAM_MAX_LEN.saturating_add(1)];
        assert_eq!(arena.send(a, &too_big), Err(Errno::Einval));

        let mut buf = [0u8; 32];
        let n1 = arena.recv(b, &mut buf)?;
        assert_eq!(buf.get(..n1), Some(&b"first"[..]));

        // Truncated receive still consumes the full datagram.
        let mut small = [0u8; 3];
        let n2 = arena.recv(b, &mut small)?;
        assert_eq!(small.get(..n2), Some(&b"sec"[..]));

        let n3 = arena.recv(b, &mut buf)?;
        assert_eq!(n3, 0);
        assert_eq!(arena.recv(b, &mut buf), Err(Errno::Eagain));
        assert!(arena.verify_invariants());
        Ok(())
    }

    #[test]
    fn datagram_queue_full_returns_eagain() -> Result<(), Errno> {
        let mut arena = SocketArena::new();
        let (a, b) = arena.socketpair(SocketType::Datagram)?;
        for i in 0..DGRAM_QUEUE_CAP {
            let byte = u8::try_from(i).unwrap_or(0);
            assert_eq!(arena.send(a, &[byte])?, 1);
        }
        assert_eq!(arena.send(a, b"x"), Err(Errno::Eagain));
        assert!(arena.verify_invariants());

        let mut buf = [0u8; 4];
        assert_eq!(arena.recv(b, &mut buf)?, 1);
        assert_eq!(arena.send(a, b"y")?, 1);
        assert!(arena.verify_invariants());
        Ok(())
    }

    #[test]
    fn shutdown_and_close_semantics() -> Result<(), Errno> {
        let mut arena = SocketArena::new();
        let (a, b) = arena.socketpair(SocketType::Stream)?;

        assert_eq!(arena.send(a, b"tail")?, 4);
        arena.shutdown(a, ShutdownHow::Write)?;
        assert_eq!(arena.send(a, b"more"), Err(Errno::Epipe));

        // Peer drains queued data first, then sees EOF.
        let mut buf = [0u8; 16];
        let n = arena.recv(b, &mut buf)?;
        assert_eq!(buf.get(..n), Some(&b"tail"[..]));
        assert_eq!(arena.recv(b, &mut buf)?, 0);

        // Shutting down read end causes peer send to return EPIPE.
        arena.shutdown(a, ShutdownHow::Read)?;
        assert_eq!(arena.send(b, b"nope"), Err(Errno::Epipe));
        assert_eq!(
            arena.get(a).map(Socket::state),
            Some(SocketState::ShutdownBoth)
        );

        // Close invalidates handle and unlinks peer.
        arena.close(a)?;
        assert_eq!(arena.close(a), Err(Errno::Ebadf));
        assert_eq!(arena.send(a, b"x"), Err(Errno::Ebadf));
        assert_eq!(arena.recv(a, &mut buf), Err(Errno::Ebadf));
        assert_eq!(arena.shutdown(a, ShutdownHow::Both), Err(Errno::Ebadf));
        assert_eq!(arena.get(b).and_then(Socket::peer), None);
        assert_eq!(arena.recv(b, &mut buf)?, 0);
        assert!(arena.verify_invariants());
        Ok(())
    }

    #[test]
    fn arena_capacity_is_atomic_for_socketpair() -> Result<(), Errno> {
        let mut arena = SocketArena::new();
        let pairs = MAX_SOCKETS / 2;
        for _ in 0..pairs {
            let _ = arena.socketpair(SocketType::Stream)?;
        }
        assert_eq!(arena.len(), MAX_SOCKETS);
        assert_eq!(arena.socketpair(SocketType::Stream), Err(Errno::Enomem));
        assert_eq!(arena.len(), MAX_SOCKETS);
        assert!(arena.verify_invariants());
        Ok(())
    }

    #[test]
    fn loopback_ring_fifo_drop_and_hash() -> Result<(), Errno> {
        let mut arena = SocketArena::new();
        let h0 = arena.hash_state();

        let lb = arena.loopback_mut();
        assert!(lb.is_empty());
        assert_eq!(lb.send(1000, 80, b"ping")?, 4);
        assert_eq!(lb.send(1001, 443, b"pong")?, 4);
        assert_eq!(lb.len(), 2);

        let too_big = [0u8; LOOPBACK_MAX_FRAME.saturating_add(1)];
        assert_eq!(lb.send(1, 2, &too_big), Err(Errno::Einval));

        let h1 = arena.hash_state();
        assert_ne!(h0, h1);
        assert!(arena.verify_invariants());

        let p1 = arena.loopback_mut().recv();
        assert!(p1.is_some());
        if let Some(pkt) = p1 {
            assert_eq!(pkt.src_port, 1000);
            assert_eq!(pkt.dst_port, 80);
            assert_eq!(pkt.payload(), b"ping");
        }
        let p2 = arena.loopback_mut().recv();
        assert!(p2.is_some());
        if let Some(pkt) = p2 {
            assert_eq!(pkt.src_port, 1001);
            assert_eq!(pkt.dst_port, 443);
            assert_eq!(pkt.payload(), b"pong");
        }
        assert!(arena.loopback_mut().recv().is_none());

        // Fill loopback ring and verify drop counter.
        for i in 0..LOOPBACK_RING_CAP {
            let port = u16::try_from(i).unwrap_or(0);
            assert_eq!(arena.loopback_mut().send(port, 9, b"p")?, 1);
        }
        assert!(arena.loopback().is_full());
        assert_eq!(arena.loopback_mut().send(99, 9, b"p"), Err(Errno::Eagain));
        assert_eq!(arena.loopback().dropped(), 1);
        assert!(arena.verify_invariants());
        Ok(())
    }

    #[test]
    fn deterministic_state_hash_matches_across_runs() -> Result<(), Errno> {
        let run = || -> Result<u64, Errno> {
            let mut arena = SocketArena::new();
            let (a, b) = arena.socketpair(SocketType::Stream)?;
            let (c, d) = arena.socketpair(SocketType::Datagram)?;
            let _ = arena.send(a, b"alpha")?;
            let _ = arena.send(b, b"beta")?;
            let _ = arena.send(c, b"msg")?;
            arena.shutdown(d, ShutdownHow::Write)?;
            let _ = arena.loopback_mut().send(8080, 80, b"loop")?;
            assert!(arena.verify_invariants());
            Ok(arena.hash_state())
        };

        assert_eq!(run()?, run()?);
        Ok(())
    }
}
