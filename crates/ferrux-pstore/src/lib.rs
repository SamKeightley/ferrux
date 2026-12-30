//! Deterministic, fixed-capacity persistent crash-dump store (`pstore` / `ramoops`) for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - Record kinds ([`RecordKind`]: `Dmesg`, `Panic`, `Oops`, `Console`), monotonic [`RecordId`]s,
//!   timestamps (ns), bounded payloads, and per-record FNV-1a checksums.
//! - Oldest-first ring eviction when capacity is reached.
//! - [`Pstore::read_record`] with integrity verification (rejecting corrupted records with
//!   [`Errno::Eio`]), [`Pstore::erase`], and [`Pstore::list_records`].
//! - Deterministic [`Pstore::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default maximum number of stored crash records.
pub const DEFAULT_MAX_RECORDS: usize = 16;
/// Default maximum payload length per crash record in bytes.
pub const DEFAULT_MAX_PAYLOAD: usize = 256;

/// Monotonic identifier assigned to each crash-dump record.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordId(pub u64);

/// Supported `pstore` / `ramoops` record categories.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordKind {
    Dmesg,
    Panic,
    Oops,
    Console,
}

impl RecordKind {
    const fn tag(self) -> u32 {
        match self {
            Self::Dmesg => 1,
            Self::Panic => 2,
            Self::Oops => 3,
            Self::Console => 4,
        }
    }
}

/// Metadata header returned by [`Pstore::list_records`] and [`Pstore::read_record`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct RecordHeader {
    pub id: RecordId,
    pub kind: RecordKind,
    pub timestamp_ns: u64,
    pub len: usize,
    pub checksum: u64,
}

/// Stored record containing header metadata and fixed-capacity payload storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PstoreRecord<const MAX_PAYLOAD: usize = DEFAULT_MAX_PAYLOAD> {
    pub id: RecordId,
    pub kind: RecordKind,
    pub timestamp_ns: u64,
    payload: [u8; MAX_PAYLOAD],
    len: usize,
    pub checksum: u64,
}

impl<const MAX_PAYLOAD: usize> PstoreRecord<MAX_PAYLOAD> {
    /// Returns this record's metadata header.
    #[must_use]
    pub const fn header(&self) -> RecordHeader {
        RecordHeader {
            id: self.id,
            kind: self.kind,
            timestamp_ns: self.timestamp_ns,
            len: self.len,
            checksum: self.checksum,
        }
    }

    /// Returns the valid payload slice for this record.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.payload.get(..self.len).unwrap_or(&[])
    }

    /// Returns a mutable reference to the raw payload buffer (e.g. for fault-injection tests).
    pub fn raw_payload_mut(&mut self) -> &mut [u8; MAX_PAYLOAD] {
        &mut self.payload
    }

    /// Verifies the stored FNV-1a checksum against the record metadata and payload bytes.
    #[must_use]
    pub fn verify_integrity(&self) -> bool {
        if self.len > MAX_PAYLOAD {
            return false;
        }
        let expected = compute_checksum(self.id, self.kind, self.timestamp_ns, self.payload());
        expected == self.checksum
    }
}

/// Sorted snapshot of live record headers returned by [`Pstore::list_records`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PstoreList<const MAX_RECORDS: usize = DEFAULT_MAX_RECORDS> {
    entries: [Option<RecordHeader>; MAX_RECORDS],
    len: usize,
}

impl<const MAX_RECORDS: usize> PstoreList<MAX_RECORDS> {
    /// Number of live records in the listing.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the store contains no records.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Iterates over record headers in ascending [`RecordId`] (oldest-first) order.
    pub fn iter(&self) -> impl Iterator<Item = &RecordHeader> {
        self.entries.iter().flatten()
    }
}

/// Fixed-capacity, deterministic persistent crash-dump ring store.
#[derive(Debug)]
pub struct Pstore<
    const MAX_RECORDS: usize = DEFAULT_MAX_RECORDS,
    const MAX_PAYLOAD: usize = DEFAULT_MAX_PAYLOAD,
> {
    slots: [Option<PstoreRecord<MAX_PAYLOAD>>; MAX_RECORDS],
    next_id: u64,
    evicted_count: u64,
}

impl<const MAX_RECORDS: usize, const MAX_PAYLOAD: usize> Default
    for Pstore<MAX_RECORDS, MAX_PAYLOAD>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_RECORDS: usize, const MAX_PAYLOAD: usize> Pstore<MAX_RECORDS, MAX_PAYLOAD> {
    /// Creates an empty `pstore` ring buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_RECORDS],
            next_id: 1,
            evicted_count: 0,
        }
    }

    /// Number of records currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no records are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total number of oldest records evicted due to capacity pressure.
    #[must_use]
    pub const fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    /// Appends a new crash record, evicting the oldest record when the store is full.
    ///
    /// Rejects payloads larger than `MAX_PAYLOAD` with [`Errno::E2big`], and zero-capacity stores
    /// with [`Errno::Enospc`].
    pub fn write(
        &mut self,
        kind: RecordKind,
        timestamp_ns: u64,
        data: &[u8],
    ) -> Result<RecordId, Errno> {
        if MAX_RECORDS == 0 {
            return Err(Errno::Enospc);
        }
        if data.len() > MAX_PAYLOAD {
            return Err(Errno::E2big);
        }

        let id = RecordId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);

        let mut payload = [0u8; MAX_PAYLOAD];
        if let Some(dst) = payload.get_mut(..data.len()) {
            dst.copy_from_slice(data);
        }
        let checksum = compute_checksum(id, kind, timestamp_ns, data);

        let record = PstoreRecord {
            id,
            kind,
            timestamp_ns,
            payload,
            len: data.len(),
            checksum,
        };

        // Prefer the lowest vacant slot.
        for slot in &mut self.slots {
            if slot.is_none() {
                *slot = Some(record);
                return Ok(id);
            }
        }

        // Store is full: evict the oldest record (lowest RecordId).
        let oldest_idx = self.find_oldest_slot().ok_or(Errno::Enospc)?;
        if let Some(slot) = self.slots.get_mut(oldest_idx) {
            *slot = Some(record);
            self.evicted_count = self.evicted_count.saturating_add(1);
            Ok(id)
        } else {
            Err(Errno::Enospc)
        }
    }

    /// Reads a record by `id` and verifies its FNV-1a checksum.
    ///
    /// Returns [`Errno::Enoent`] if missing, or [`Errno::Eio`] if integrity verification fails.
    pub fn read_record(&self, id: RecordId) -> Result<(RecordHeader, &[u8]), Errno> {
        let rec = self
            .slots
            .iter()
            .flatten()
            .find(|r| r.id == id)
            .ok_or(Errno::Enoent)?;
        if !rec.verify_integrity() {
            return Err(Errno::Eio);
        }
        Ok((rec.header(), rec.payload()))
    }

    /// Returns a mutable handle to a live record by `id` (used for fault-injection testing).
    pub fn record_mut(&mut self, id: RecordId) -> Option<&mut PstoreRecord<MAX_PAYLOAD>> {
        self.slots.iter_mut().flatten().find(|r| r.id == id)
    }

    /// Erases the record with identifier `id`, returning [`Errno::Enoent`] if not present.
    pub fn erase(&mut self, id: RecordId) -> Result<(), Errno> {
        for slot in &mut self.slots {
            if let Some(rec) = slot
                && rec.id == id
            {
                *slot = None;
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    /// Returns all live record headers sorted canonically by ascending [`RecordId`].
    #[must_use]
    pub fn list_records(&self) -> PstoreList<MAX_RECORDS> {
        let mut entries: [Option<RecordHeader>; MAX_RECORDS] = [None; MAX_RECORDS];
        let mut len: usize = 0;

        for rec in self.slots.iter().flatten() {
            if let Some(slot) = entries.get_mut(len) {
                *slot = Some(rec.header());
                len = len.saturating_add(1);
            }
        }

        // Insertion sort by ascending RecordId.
        let mut i: usize = 1;
        while i < len {
            let mut j = i;
            while j > 0 {
                let prev_idx = j.saturating_sub(1);
                let should_swap = match (entries.get(prev_idx), entries.get(j)) {
                    (Some(Some(a)), Some(Some(b))) => a.id > b.id,
                    _ => false,
                };
                if should_swap {
                    entries.swap(prev_idx, j);
                    j = prev_idx;
                } else {
                    break;
                }
            }
            i = i.saturating_add(1);
        }

        PstoreList { entries, len }
    }

    /// Hashes store metadata and all live records in canonical ascending `RecordId` order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.next_id);
        hasher.write_u64(self.evicted_count);

        let list = self.list_records();
        hasher.write_u64(list.len() as u64);
        for hdr in list.iter() {
            hasher.write_u64(hdr.id.0);
            hasher.write_u32(hdr.kind.tag());
            hasher.write_u64(hdr.timestamp_ns);
            hasher.write_u64(hdr.len as u64);
            hasher.write_u64(hdr.checksum);
            if let Some(rec) = self.slots.iter().flatten().find(|r| r.id == hdr.id) {
                hasher.write_bytes(rec.payload());
            }
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit deterministic hash of the current state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }

    fn find_oldest_slot(&self) -> Option<usize> {
        let mut best: Option<(usize, RecordId)> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(rec) = slot {
                let replace = match best {
                    None => true,
                    Some((_, best_id)) => rec.id < best_id,
                };
                if replace {
                    best = Some((idx, rec.id));
                }
            }
        }
        best.map(|(idx, _)| idx)
    }
}

/// Computes the FNV-1a 64-bit checksum over record metadata and payload bytes.
#[must_use]
pub fn compute_checksum(id: RecordId, kind: RecordKind, timestamp_ns: u64, payload: &[u8]) -> u64 {
    let mut hasher = DeterministicHasher::new();
    hasher.write_u64(id.0);
    hasher.write_u32(kind.tag());
    hasher.write_u64(timestamp_ns);
    hasher.write_u64(payload.len() as u64);
    hasher.write_bytes(payload);
    hasher.finish()
}
