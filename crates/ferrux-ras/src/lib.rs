#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default number of CPER error records retained in the ring buffer.
pub const DEFAULT_RING_CAP: usize = 32;
/// Default maximum payload byte length per CPER record.
pub const DEFAULT_PAYLOAD_CAP: usize = 64;

/// UEFI CPER error severity levels.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum RasSeverity {
    Recoverable = 0,
    Fatal = 1,
    Corrected = 2,
    Informational = 3,
}

impl RasSeverity {
    const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// CPER error section categories.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum SectionType {
    Processor = 0,
    Memory = 1,
    Pcie = 2,
    Firmware = 3,
    Platform = 4,
}

impl SectionType {
    const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Cumulative counters per CPER severity level.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct SeverityCounters {
    pub recoverable: u64,
    pub fatal: u64,
    pub corrected: u64,
    pub informational: u64,
}

impl SeverityCounters {
    fn increment(&mut self, severity: RasSeverity) {
        match severity {
            RasSeverity::Recoverable => self.recoverable = self.recoverable.saturating_add(1),
            RasSeverity::Fatal => self.fatal = self.fatal.saturating_add(1),
            RasSeverity::Corrected => self.corrected = self.corrected.saturating_add(1),
            RasSeverity::Informational => {
                self.informational = self.informational.saturating_add(1);
            }
        }
    }

    fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.recoverable);
        hasher.write_u64(self.fatal);
        hasher.write_u64(self.corrected);
        hasher.write_u64(self.informational);
    }
}

/// Fixed-capacity CPER-like error record with FNV-1a integrity checksum.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CperRecord<const PAYLOAD_CAP: usize = DEFAULT_PAYLOAD_CAP> {
    pub id: u64,
    pub timestamp_ns: u64,
    pub severity: RasSeverity,
    pub section: SectionType,
    pub payload_len: usize,
    pub payload: [u8; PAYLOAD_CAP],
    pub checksum: u64,
}

impl<const PAYLOAD_CAP: usize> CperRecord<PAYLOAD_CAP> {
    /// Constructs a signed CPER record from validated metadata and bounded payload.
    pub fn new(
        id: u64,
        timestamp_ns: u64,
        severity: RasSeverity,
        section: SectionType,
        payload_bytes: &[u8],
    ) -> Result<Self, Errno> {
        let mut record = Self {
            id,
            timestamp_ns,
            severity,
            section,
            payload_len: payload_bytes.len(),
            payload: [0u8; PAYLOAD_CAP],
            checksum: 0,
        };
        let dst = record
            .payload
            .get_mut(..payload_bytes.len())
            .ok_or(Errno::Einval)?;
        dst.copy_from_slice(payload_bytes);
        record.checksum = record.compute_checksum();
        Ok(record)
    }

    /// Returns the active payload slice.
    #[must_use]
    pub fn payload_bytes(&self) -> &[u8] {
        self.payload.get(..self.payload_len).unwrap_or(&[])
    }

    /// Computes the deterministic FNV-1a integrity checksum for this record.
    #[must_use]
    pub fn compute_checksum(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.id);
        hasher.write_u64(self.timestamp_ns);
        hasher.write_u32(self.severity.as_u32());
        hasher.write_u32(self.section.as_u32());
        hasher.write_u64(self.payload_len as u64);
        hasher.write_bytes(self.payload_bytes());
        hasher.finish()
    }

    /// Verifies the stored FNV-1a checksum, returning `Errno::Eio` on corruption.
    pub fn verify_integrity(&self) -> Result<(), Errno> {
        if self.payload_len > PAYLOAD_CAP {
            return Err(Errno::Eio);
        }
        if self.compute_checksum() != self.checksum {
            return Err(Errno::Eio);
        }
        Ok(())
    }

    fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.id);
        hasher.write_u64(self.timestamp_ns);
        hasher.write_u32(self.severity.as_u32());
        hasher.write_u32(self.section.as_u32());
        hasher.write_u64(self.payload_len as u64);
        hasher.write_bytes(self.payload_bytes());
        hasher.write_u64(self.checksum);
    }
}

/// Deterministic, zero-allocation RAS / CPER ring buffer and severity tracker.
#[derive(Debug)]
pub struct RasTracker<
    const RING_CAP: usize = DEFAULT_RING_CAP,
    const PAYLOAD_CAP: usize = DEFAULT_PAYLOAD_CAP,
> {
    records: [Option<CperRecord<PAYLOAD_CAP>>; RING_CAP],
    head: u32,
    tail: u32,
    next_id: u64,
    evicted_count: u64,
    counters: SeverityCounters,
}

impl<const RING_CAP: usize, const PAYLOAD_CAP: usize> Default for RasTracker<RING_CAP, PAYLOAD_CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const RING_CAP: usize, const PAYLOAD_CAP: usize> RasTracker<RING_CAP, PAYLOAD_CAP> {
    /// Creates an empty RAS tracker with zeroed severity counters.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            records: [const { None }; RING_CAP],
            head: 0,
            tail: 0,
            next_id: 1,
            evicted_count: 0,
            counters: SeverityCounters {
                recoverable: 0,
                fatal: 0,
                corrected: 0,
                informational: 0,
            },
        }
    }

    /// Returns the number of live records currently retained in the ring buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }

    /// Returns `true` if no records are currently retained.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the number of oldest records evicted due to ring capacity.
    #[must_use]
    pub const fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    /// Returns cumulative severity counters across all recorded errors (including evicted).
    #[must_use]
    pub const fn counters(&self) -> SeverityCounters {
        self.counters
    }

    /// Appends a new CPER error record, evicting the oldest entry if the ring is full.
    ///
    /// Returns the monotonic record ID assigned to the new record.
    pub fn push_record(
        &mut self,
        timestamp_ns: u64,
        severity: RasSeverity,
        section: SectionType,
        payload: &[u8],
    ) -> Result<u64, Errno> {
        if RING_CAP == 0 {
            return Err(Errno::Enospc);
        }
        let id = self.next_id;
        let record = CperRecord::new(id, timestamp_ns, severity, section, payload)?;
        let next_id = self.next_id.checked_add(1).ok_or(Errno::Eoverflow)?;

        if self.len() >= RING_CAP {
            if let Some(evict_idx) = (self.head as usize).checked_rem(RING_CAP)
                && let Some(evict_slot) = self.records.get_mut(evict_idx)
            {
                *evict_slot = None;
            }
            self.head = self.head.wrapping_add(1);
            self.evicted_count = self.evicted_count.saturating_add(1);
        }

        let tail_idx = (self.tail as usize)
            .checked_rem(RING_CAP)
            .ok_or(Errno::Enospc)?;
        let slot = self.records.get_mut(tail_idx).ok_or(Errno::Enospc)?;
        *slot = Some(record);
        self.tail = self.tail.wrapping_add(1);
        self.next_id = next_id;
        self.counters.increment(severity);
        Ok(id)
    }

    /// Pops and integrity-checks the oldest CPER record in FIFO order.
    ///
    /// Returns `Err(Errno::Eio)` if the record's FNV-1a checksum does not match.
    pub fn pop_record(&mut self) -> Result<Option<CperRecord<PAYLOAD_CAP>>, Errno> {
        if self.is_empty() || RING_CAP == 0 {
            return Ok(None);
        }
        let idx = (self.head as usize)
            .checked_rem(RING_CAP)
            .ok_or(Errno::Eio)?;
        let slot = self.records.get_mut(idx).ok_or(Errno::Eio)?;
        let record = slot.take();
        self.head = self.head.wrapping_add(1);
        match record {
            None => Ok(None),
            Some(rec) => {
                rec.verify_integrity()?;
                Ok(Some(rec))
            }
        }
    }

    /// Returns a mutable reference to the live record at FIFO `offset` from the head
    /// (for integrity-failure injection in tests and DST).
    pub fn record_mut(&mut self, offset: usize) -> Option<&mut CperRecord<PAYLOAD_CAP>> {
        if offset >= self.len() || RING_CAP == 0 {
            return None;
        }
        let cursor = self.head.wrapping_add(offset as u32);
        let idx = (cursor as usize).checked_rem(RING_CAP)?;
        self.records.get_mut(idx).and_then(Option::as_mut)
    }

    /// Deterministically hashes tracker metadata, counters, and all retained records in FIFO order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.next_id);
        hasher.write_u64(self.evicted_count);
        self.counters.hash_state(hasher);
        hasher.write_u32(self.head);
        hasher.write_u32(self.tail);
        let count = self.len();
        let mut cursor = self.head;
        let mut seen: usize = 0;
        while seen < count {
            if let Some(idx) = (cursor as usize).checked_rem(RING_CAP)
                && let Some(Some(rec)) = self.records.get(idx)
            {
                rec.hash_state(hasher);
            }
            cursor = cursor.wrapping_add(1);
            seen = seen.saturating_add(1);
        }
    }
}
