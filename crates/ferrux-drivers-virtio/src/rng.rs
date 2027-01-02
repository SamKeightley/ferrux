// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic `virtio-rng` entropy device state machine using XorShift64*.

use ferrux_types::{DeterministicHasher, Errno};

use crate::device::{
    FeatureSet, VIRTIO_F_VERSION_1, VirtioDevice, VirtioDeviceKind, VirtioLifecycle,
};
use crate::queue::Virtqueue;

/// Deterministic `virtio-rng` entropy device state machine using XorShift64*.
#[derive(Debug, Clone)]
pub struct VirtioRng<const Q: usize> {
    lifecycle: VirtioLifecycle,
    req_queue: Virtqueue<Q>,
    prng_state: u64,
    bytes_generated: u64,
}

impl<const Q: usize> VirtioRng<Q> {
    const NON_ZERO_FALLBACK_SEED: u64 = 0x9e37_79b9_7f4a_7c15;

    pub fn new(seed: u64) -> Result<Self, Errno> {
        Ok(Self {
            lifecycle: VirtioLifecycle::new(),
            req_queue: Virtqueue::new()?,
            prng_state: if seed == 0 {
                Self::NON_ZERO_FALLBACK_SEED
            } else {
                seed
            },
            bytes_generated: 0,
        })
    }

    #[must_use]
    pub const fn bytes_generated(&self) -> u64 {
        self.bytes_generated
    }

    #[must_use]
    pub const fn offered_features(&self) -> FeatureSet {
        FeatureSet(VIRTIO_F_VERSION_1)
    }

    pub fn init(&mut self, driver_want: FeatureSet) -> Result<FeatureSet, Errno> {
        let offered = self.offered_features();
        self.lifecycle.init_full(offered, driver_want)
    }

    pub fn reseed(&mut self, seed: u64) {
        self.prng_state = if seed == 0 {
            Self::NON_ZERO_FALLBACK_SEED
        } else {
            seed
        };
    }

    fn next_u8(&mut self) -> u8 {
        let mut x = self.prng_state;
        x ^= x.wrapping_shl(13);
        x ^= x.wrapping_shr(7);
        x ^= x.wrapping_shl(17);
        self.prng_state = x;
        u8::try_from(x.wrapping_mul(0x2545_f491_4f6c_dd1d) & 0xff).unwrap_or(0)
    }

    /// Fills `dst` deterministically with pseudo-random entropy bytes.
    pub fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if !self.lifecycle.is_ready() {
            return Err(Errno::Eagain);
        }
        if dst.is_empty() {
            return Err(Errno::Einval);
        }
        for slot in dst.iter_mut() {
            *slot = self.next_u8();
        }
        self.bytes_generated = self
            .bytes_generated
            .saturating_add(u64::try_from(dst.len()).unwrap_or(0));
        Ok(dst.len())
    }

    pub fn reset(&mut self) {
        self.lifecycle.reset();
        self.req_queue.reset();
    }
}

impl<const Q: usize> VirtioDevice for VirtioRng<Q> {
    fn kind(&self) -> VirtioDeviceKind {
        VirtioDeviceKind::Rng
    }

    fn lifecycle(&self) -> &VirtioLifecycle {
        &self.lifecycle
    }

    fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(VirtioDeviceKind::Rng.device_id());
        self.lifecycle.write_digest(&mut h);
        self.req_queue.write_digest(&mut h);
        h.write_u64(self.prng_state);
        h.write_u64(self.bytes_generated);
        h.finish()
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        self.lifecycle.verify_invariants()?;
        self.req_queue.verify_invariants()?;
        if self.prng_state == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}
