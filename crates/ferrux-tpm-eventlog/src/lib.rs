//! Deterministic, zero-allocation TCG Crypto Agile (`TCG_PCR_EVENT2`) event log parser for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap parser of:
//! - Standard TCG hash algorithm IDs: [`SHA1`], [`SHA256`], [`SHA384`], [`SHA512`], [`SM3_256`]
//!   with [`digest_size`] lookup (`Err(Errno::Einval)` on unknown `alg_id`)
//! - Zero-allocation [`parse_event2`] and [`EventLogIter`] over `TCG_PCR_EVENT2` entries
//!   (`pcr_index`, `event_type`, lazy [`DigestIter`], `event_data`), rejecting truncated headers,
//!   digests, or payloads with `Err(Errno::Einval)`
//! - Deterministic [`hash_state`] helper over parsed event summaries for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// TCG Algorithm ID for SHA-1 (`TPM2_ALG_SHA1`, 20-byte digest).
pub const SHA1: u16 = 0x0004;
/// TCG Algorithm ID for SHA-256 (`TPM2_ALG_SHA256`, 32-byte digest).
pub const SHA256: u16 = 0x000B;
/// TCG Algorithm ID for SHA-384 (`TPM2_ALG_SHA384`, 48-byte digest).
pub const SHA384: u16 = 0x000C;
/// TCG Algorithm ID for SHA-512 (`TPM2_ALG_SHA512`, 64-byte digest).
pub const SHA512: u16 = 0x000D;
/// TCG Algorithm ID for SM3-256 (`TPM2_ALG_SM3_256`, 32-byte digest).
pub const SM3_256: u16 = 0x0012;

/// Returns the digest byte length for a supported TCG algorithm ID.
///
/// Returns `Err(Errno::Einval)` for unknown algorithm identifiers.
pub const fn digest_size(alg_id: u16) -> Result<usize, Errno> {
    match alg_id {
        SHA1 => Ok(20),
        SHA256 | SM3_256 => Ok(32),
        SHA384 => Ok(48),
        SHA512 => Ok(64),
        _ => Err(Errno::Einval),
    }
}

fn read_u16_le(input: &[u8]) -> Result<(u16, &[u8]), Errno> {
    let (head, rest) = input.split_first_chunk::<2>().ok_or(Errno::Einval)?;
    Ok((u16::from_le_bytes(*head), rest))
}

fn read_u32_le(input: &[u8]) -> Result<(u32, &[u8]), Errno> {
    let (head, rest) = input.split_first_chunk::<4>().ok_or(Errno::Einval)?;
    Ok((u32::from_le_bytes(*head), rest))
}

fn take_bytes(input: &[u8], len: usize) -> Result<(&[u8], &[u8]), Errno> {
    if input.len() < len {
        return Err(Errno::Einval);
    }
    Ok(input.split_at(len))
}

/// Borrowed `(alg_id, digest)` entry within a `TCG_PCR_EVENT2` digest list.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DigestEntry<'a> {
    pub alg_id: u16,
    pub digest: &'a [u8],
}

/// Zero-allocation iterator over the digests of a parsed [`Event2`].
#[derive(Debug, Copy, Clone)]
pub struct DigestIter<'a> {
    remaining_bytes: &'a [u8],
    remaining_count: u32,
    failed: bool,
}

impl<'a> Iterator for DigestIter<'a> {
    type Item = Result<DigestEntry<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining_count == 0 {
            return None;
        }
        let step = (|| -> Result<DigestEntry<'a>, Errno> {
            let (alg_id, rest) = read_u16_le(self.remaining_bytes)?;
            let size = digest_size(alg_id)?;
            let (digest, next_rest) = take_bytes(rest, size)?;
            self.remaining_bytes = next_rest;
            self.remaining_count = self.remaining_count.saturating_sub(1);
            Ok(DigestEntry { alg_id, digest })
        })();
        if step.is_err() {
            self.failed = true;
        }
        Some(step)
    }
}

/// Zero-allocation parsed view of a single `TCG_PCR_EVENT2` entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Event2<'a> {
    pub pcr_index: u32,
    pub event_type: u32,
    pub digest_count: u32,
    digests_bytes: &'a [u8],
    pub event_data: &'a [u8],
}

impl<'a> Event2<'a> {
    /// Returns a zero-allocation iterator over `(alg_id, digest)` entries.
    #[must_use]
    pub const fn digests(&self) -> DigestIter<'a> {
        DigestIter {
            remaining_bytes: self.digests_bytes,
            remaining_count: self.digest_count,
            failed: false,
        }
    }

    /// Feeds this event's deterministic summary into `hasher`.
    pub fn hash_into(&self, hasher: &mut DeterministicHasher) -> Result<(), Errno> {
        hasher.write_u32(self.pcr_index);
        hasher.write_u32(self.event_type);
        hasher.write_u32(self.digest_count);
        for item in self.digests() {
            let d = item?;
            hasher.write_u32(u32::from(d.alg_id));
            hasher.write_u64(d.digest.len() as u64);
            hasher.write_bytes(d.digest);
        }
        hasher.write_u64(self.event_data.len() as u64);
        hasher.write_bytes(self.event_data);
        Ok(())
    }
}

/// Parses a single `TCG_PCR_EVENT2` entry from the front of `input`, returning
/// `(event, remaining_bytes)`.
///
/// Rejects truncated headers, unknown hash algorithms, truncated digests, or truncated event
/// payloads with `Err(Errno::Einval)`.
pub fn parse_event2(input: &[u8]) -> Result<(Event2<'_>, &[u8]), Errno> {
    let (pcr_index, rest) = read_u32_le(input)?;
    let (event_type, rest) = read_u32_le(rest)?;
    let (digest_count, digests_start) = read_u32_le(rest)?;

    let mut cursor = digests_start;
    let mut i: u32 = 0;
    while i < digest_count {
        let (alg_id, after_alg) = read_u16_le(cursor)?;
        let size = digest_size(alg_id)?;
        let (_, after_digest) = take_bytes(after_alg, size)?;
        cursor = after_digest;
        i = i.saturating_add(1);
    }

    let digests_len = digests_start.len().saturating_sub(cursor.len());
    let (digests_bytes, after_digests) = take_bytes(digests_start, digests_len)?;
    let (event_size_u32, data_start) = read_u32_le(after_digests)?;
    let event_size = usize::try_from(event_size_u32).map_err(|_| Errno::Einval)?;
    let (event_data, remaining) = take_bytes(data_start, event_size)?;

    Ok((
        Event2 {
            pcr_index,
            event_type,
            digest_count,
            digests_bytes,
            event_data,
        },
        remaining,
    ))
}

/// Zero-allocation iterator over a sequence of `TCG_PCR_EVENT2` entries.
#[derive(Debug, Copy, Clone)]
pub struct EventLogIter<'a> {
    remaining: &'a [u8],
    failed: bool,
}

impl<'a> EventLogIter<'a> {
    /// Creates an iterator starting at the beginning of `log`.
    #[must_use]
    pub const fn new(log: &'a [u8]) -> Self {
        Self {
            remaining: log,
            failed: false,
        }
    }

    /// Returns any unconsumed trailing bytes.
    #[must_use]
    pub const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }
}

impl<'a> Iterator for EventLogIter<'a> {
    type Item = Result<Event2<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining.is_empty() {
            return None;
        }
        match parse_event2(self.remaining) {
            Ok((event, rest)) => {
                self.remaining = rest;
                Some(Ok(event))
            }
            Err(err) => {
                self.failed = true;
                Some(Err(err))
            }
        }
    }
}

/// Parses an entire `TCG_PCR_EVENT2` event log and computes a deterministic FNV-1a 64-bit
/// state hash over all parsed event summaries.
pub fn hash_state(log: &[u8]) -> Result<u64, Errno> {
    let mut h = DeterministicHasher::new();
    let mut count: u64 = 0;
    for item in EventLogIter::new(log) {
        let ev = item?;
        ev.hash_into(&mut h)?;
        count = count.saturating_add(1);
    }
    h.write_u64(count);
    Ok(h.finish())
}
