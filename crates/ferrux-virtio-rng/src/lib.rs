// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, zero-allocation VirtIO entropy request and rate-limited
//! provider model for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! # Warning: Non-Cryptographic Mock Source
//! The internal `SplitMix64` generator exists **solely** for deterministic,
//! reproducible testing and simulation of VirtIO-RNG queue/rate-limit behavior.
//! It is **not** cryptographically secure and must never be used for keys,
//! nonces, or production entropy.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

/// Maximum number of bytes accepted in a single [`RngRequest`].
pub const RNG_MAX_REQ_BYTES: usize = 256;
/// Default fixed capacity of the pending request queue.
pub const RNG_MAX_QUEUE: usize = 16;

/// Non-cryptographic `SplitMix64` PRNG for reproducible VirtIO-RNG mock output.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut offset = 0usize;
        while offset < out.len() {
            let word = self.next_u64().to_le_bytes();
            let remain = out.len().saturating_sub(offset);
            let take = remain.min(word.len());
            if let (Some(dst), Some(src)) =
                (out.get_mut(offset..offset.saturating_add(take)), word.get(..take))
            {
                dst.copy_from_slice(src);
            }
            offset = offset.saturating_add(take);
        }
    }
}

/// Bounded VirtIO-RNG entropy fill request.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RngRequest {
    /// Caller-assigned request identifier.
    pub req_id: u64,
    /// Number of bytes requested (`1..=RNG_MAX_REQ_BYTES`).
    pub requested_bytes: usize,
}

impl RngRequest {
    /// Creates a validated [`RngRequest`], rejecting `0` or `> RNG_MAX_REQ_BYTES`.
    pub const fn new(req_id: u64, requested_bytes: usize) -> Result<Self, Errno> {
        if requested_bytes == 0 || requested_bytes > RNG_MAX_REQ_BYTES {
            return Err(Errno::Einval);
        }
        Ok(Self {
            req_id,
            requested_bytes,
        })
    }

    fn hash_into(self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.req_id);
        hasher.write_u64(self.requested_bytes as u64);
    }
}

/// Deterministic, fixed-capacity VirtIO-RNG request queue and rate-limited provider.
///
/// Uses a non-cryptographic `SplitMix64` mock entropy source strictly for
/// reproducible testing.
#[derive(Debug)]
pub struct VirtioRng<const Q: usize = RNG_MAX_QUEUE> {
    prng: SplitMix64,
    quota_per_window: u64,
    quota_remaining: u64,
    window_ns: u64,
    window_start_ns: u64,
    queue: [Option<RngRequest>; Q],
    q_head: usize,
    q_tail: usize,
    q_count: usize,
    total_bytes_served: u64,
    rate_limited_count: u64,
}

impl<const Q: usize> VirtioRng<Q> {
    /// Creates a new rate-limited mock VirtIO-RNG provider.
    pub const fn new(seed: u64, quota_per_window: u64, window_ns: u64) -> Result<Self, Errno> {
        if quota_per_window == 0 || window_ns == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            prng: SplitMix64::new(seed),
            quota_per_window,
            quota_remaining: quota_per_window,
            window_ns,
            window_start_ns: 0,
            queue: [const { None }; Q],
            q_head: 0,
            q_tail: 0,
            q_count: 0,
            total_bytes_served: 0,
            rate_limited_count: 0,
        })
    }

    /// Number of pending requests in the queue.
    #[must_use]
    pub const fn queued_count(&self) -> usize {
        self.q_count
    }

    /// Bytes remaining in the current rate-limit window.
    #[must_use]
    pub const fn quota_remaining(&self) -> u64 {
        self.quota_remaining
    }

    /// Cumulative bytes served across all completed requests.
    #[must_use]
    pub const fn total_bytes_served(&self) -> u64 {
        self.total_bytes_served
    }

    /// Cumulative count of requests deferred/rejected due to rate limiting.
    #[must_use]
    pub const fn rate_limited_count(&self) -> u64 {
        self.rate_limited_count
    }

    /// Refills the byte-rate quota if `window_ns` has elapsed since `window_start_ns`.
    pub const fn maybe_refill_window(&mut self, now: LogicalTick) {
        if now.0.saturating_sub(self.window_start_ns) >= self.window_ns {
            self.window_start_ns = now.0;
            self.quota_remaining = self.quota_per_window;
        }
    }

    /// Enqueues a validated [`RngRequest`] onto the bounded FIFO queue.
    pub fn enqueue(&mut self, req: RngRequest) -> Result<(), Errno> {
        if req.requested_bytes == 0 || req.requested_bytes > RNG_MAX_REQ_BYTES {
            return Err(Errno::Einval);
        }
        if Q == 0 || self.q_count >= Q {
            return Err(Errno::Enospc);
        }
        if let Some(slot) = self.queue.get_mut(self.q_head) {
            *slot = Some(req);
        }
        self.q_head = self
            .q_head
            .wrapping_add(1)
            .checked_rem(Q)
            .unwrap_or(0);
        self.q_count = self.q_count.saturating_add(1);
        Ok(())
    }

    /// Services the oldest queued request into `out`.
    ///
    /// - Returns `Ok(None)` when the queue is empty.
    /// - Returns `Err(Errno::Einval)` if `out.len() < req.requested_bytes`.
    /// - Returns `Err(Errno::Eagain)` (keeping the request queued) when the
    ///   per-window byte quota is insufficient.
    pub fn service_next(
        &mut self,
        now: LogicalTick,
        out: &mut [u8],
    ) -> Result<Option<(u64, usize)>, Errno> {
        self.maybe_refill_window(now);
        if self.q_count == 0 || Q == 0 {
            return Ok(None);
        }
        let req = self
            .queue
            .get(self.q_tail)
            .copied()
            .flatten()
            .ok_or(Errno::Einval)?;
        if out.len() < req.requested_bytes {
            return Err(Errno::Einval);
        }
        let req_u64 = req.requested_bytes as u64;
        if self.quota_remaining < req_u64 {
            self.rate_limited_count = self.rate_limited_count.saturating_add(1);
            return Err(Errno::Eagain);
        }

        let dst = out.get_mut(..req.requested_bytes).ok_or(Errno::Einval)?;
        self.prng.fill_bytes(dst);
        self.quota_remaining = self.quota_remaining.saturating_sub(req_u64);
        self.total_bytes_served = self.total_bytes_served.saturating_add(req_u64);

        if let Some(slot) = self.queue.get_mut(self.q_tail) {
            *slot = None;
        }
        self.q_tail = self
            .q_tail
            .wrapping_add(1)
            .checked_rem(Q)
            .unwrap_or(0);
        self.q_count = self.q_count.saturating_sub(1);

        Ok(Some((req.req_id, req.requested_bytes)))
    }

    /// Directly fills `out` using the mock source subject to size and quota limits.
    pub fn fill_direct(&mut self, now: LogicalTick, out: &mut [u8]) -> Result<usize, Errno> {
        if out.is_empty() || out.len() > RNG_MAX_REQ_BYTES {
            return Err(Errno::Einval);
        }
        self.maybe_refill_window(now);
        let req_u64 = out.len() as u64;
        if self.quota_remaining < req_u64 {
            self.rate_limited_count = self.rate_limited_count.saturating_add(1);
            return Err(Errno::Eagain);
        }
        self.prng.fill_bytes(out);
        self.quota_remaining = self.quota_remaining.saturating_sub(req_u64);
        self.total_bytes_served = self.total_bytes_served.saturating_add(req_u64);
        Ok(out.len())
    }

    /// Computes a deterministic 64-bit FNV-1a digest over the provider state and queue.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.prng.state);
        hasher.write_u64(self.quota_per_window);
        hasher.write_u64(self.quota_remaining);
        hasher.write_u64(self.window_ns);
        hasher.write_u64(self.window_start_ns);
        hasher.write_u64(self.total_bytes_served);
        hasher.write_u64(self.rate_limited_count);
        hasher.write_u64(self.q_count as u64);
        if Q > 0 {
            let mut i = 0usize;
            while i < self.q_count {
                let idx = self
                    .q_tail
                    .checked_add(i)
                    .and_then(|v| v.checked_rem(Q))
                    .unwrap_or(0);
                if let Some(req) = self.queue.get(idx).copied().flatten() {
                    req.hash_into(&mut hasher);
                }
                i = i.saturating_add(1);
            }
        }
        hasher.finish()
    }

    /// Verifies queue and quota invariants.
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        if self.q_count > Q {
            return Err("queue count exceeds capacity");
        }
        if self.quota_remaining > self.quota_per_window {
            return Err("quota_remaining exceeds quota_per_window");
        }
        if Q > 0 && (self.q_head >= Q || self.q_tail >= Q) {
            return Err("queue cursor out of bounds");
        }
        Ok(())
    }
}
