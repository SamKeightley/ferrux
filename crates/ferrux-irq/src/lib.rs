//! Deterministic, fixed-capacity IRQ domain and descriptor controller for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - [`IrqTrigger`] modes (`LevelHigh`, `LevelLow`, `EdgeRising`, `EdgeFalling`, `EdgeBoth`).
//! - Strict `virq` <-> `hwirq` bijection mapping with explicit double-map rejection.
//! - Nested disable-depth tracking (`disable`/`enable`) and explicit mask control.
//! - Interrupt lifecycle: `raise`, `ack_next_pending` (lowest `virq` priority), and `eoi`.
//! - Deterministic [`IrqDomain::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default maximum number of mapped interrupt descriptors per domain.
pub const DEFAULT_MAX_IRQS: usize = 64;

/// Virtual IRQ number exposed to kernel subsystems.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Virq(pub u32);

/// Hardware IRQ line number within an interrupt controller domain.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hwirq(pub u32);

/// Electrical trigger polarity/sensitivity for an interrupt line.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IrqTrigger {
    LevelHigh,
    LevelLow,
    EdgeRising,
    EdgeFalling,
    EdgeBoth,
}

impl IrqTrigger {
    const fn tag(self) -> u32 {
        match self {
            Self::LevelHigh => 1,
            Self::LevelLow => 2,
            Self::EdgeRising => 3,
            Self::EdgeFalling => 4,
            Self::EdgeBoth => 5,
        }
    }
}

/// Active interrupt descriptor entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct IrqDesc {
    pub virq: Virq,
    pub hwirq: Hwirq,
    pub trigger: IrqTrigger,
    pub disable_depth: u32,
    pub masked: bool,
    pub pending: bool,
    pub in_service: bool,
    pub count: u64,
}

/// Fixed-capacity, deterministic IRQ domain and controller state machine.
#[derive(Debug)]
pub struct IrqDomain<const MAX_IRQS: usize = DEFAULT_MAX_IRQS> {
    slots: [Option<IrqDesc>; MAX_IRQS],
    len: usize,
}

impl<const MAX_IRQS: usize> Default for IrqDomain<MAX_IRQS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_IRQS: usize> IrqDomain<MAX_IRQS> {
    /// Creates an empty IRQ domain.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_IRQS],
            len: 0,
        }
    }

    /// Number of currently mapped interrupts.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no interrupts are mapped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maps `virq` <-> `hwirq` as a strict bijection with the given `trigger`.
    ///
    /// Rejects duplicate `virq` or duplicate `hwirq` with [`Errno::Eexist`], and a full table
    /// with [`Errno::Enospc`].
    pub fn map(&mut self, virq: Virq, hwirq: Hwirq, trigger: IrqTrigger) -> Result<(), Errno> {
        for desc in self.slots.iter().flatten() {
            if desc.virq == virq || desc.hwirq == hwirq {
                return Err(Errno::Eexist);
            }
        }
        for slot in &mut self.slots {
            if slot.is_none() {
                *slot = Some(IrqDesc {
                    virq,
                    hwirq,
                    trigger,
                    disable_depth: 0,
                    masked: false,
                    pending: false,
                    in_service: false,
                    count: 0,
                });
                self.len = self.len.saturating_add(1);
                return Ok(());
            }
        }
        Err(Errno::Enospc)
    }

    /// Removes the mapping for `virq`, returning [`Errno::Enoent`] if not mapped.
    pub fn unmap(&mut self, virq: Virq) -> Result<(), Errno> {
        for slot in &mut self.slots {
            if let Some(desc) = slot
                && desc.virq == virq
            {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    /// Looks up the `virq` mapped to `hwirq`.
    #[must_use]
    pub fn lookup_virq(&self, hwirq: Hwirq) -> Option<Virq> {
        self.slots
            .iter()
            .flatten()
            .find(|d| d.hwirq == hwirq)
            .map(|d| d.virq)
    }

    /// Looks up the `hwirq` mapped to `virq`.
    #[must_use]
    pub fn lookup_hwirq(&self, virq: Virq) -> Option<Hwirq> {
        self.slots
            .iter()
            .flatten()
            .find(|d| d.virq == virq)
            .map(|d| d.hwirq)
    }

    /// Returns a read-only descriptor reference for `virq`.
    #[must_use]
    pub fn desc(&self, virq: Virq) -> Option<&IrqDesc> {
        self.slots.iter().flatten().find(|d| d.virq == virq)
    }

    /// Increments the nested disable depth for `virq` and returns the new depth.
    pub fn disable(&mut self, virq: Virq) -> Result<u32, Errno> {
        let desc = self.desc_mut(virq)?;
        desc.disable_depth = desc.disable_depth.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(desc.disable_depth)
    }

    /// Decrements the nested disable depth for `virq` and returns the new depth.
    ///
    /// Returns [`Errno::Einval`] on unbalanced enable (`disable_depth == 0`).
    pub fn enable(&mut self, virq: Virq) -> Result<u32, Errno> {
        let desc = self.desc_mut(virq)?;
        if desc.disable_depth == 0 {
            return Err(Errno::Einval);
        }
        desc.disable_depth = desc.disable_depth.saturating_sub(1);
        Ok(desc.disable_depth)
    }

    /// Masks `virq` so it will not be acknowledged by [`Self::ack_next_pending`].
    pub fn mask(&mut self, virq: Virq) -> Result<(), Errno> {
        self.desc_mut(virq)?.masked = true;
        Ok(())
    }

    /// Unmasks `virq`.
    pub fn unmask(&mut self, virq: Virq) -> Result<(), Errno> {
        self.desc_mut(virq)?.masked = false;
        Ok(())
    }

    /// Raises hardware interrupt `hwirq`, latching `pending` and incrementing its arrival count.
    pub fn raise(&mut self, hwirq: Hwirq) -> Result<(), Errno> {
        let desc = self
            .slots
            .iter_mut()
            .flatten()
            .find(|d| d.hwirq == hwirq)
            .ok_or(Errno::Enoent)?;
        desc.pending = true;
        desc.count = desc.count.saturating_add(1);
        Ok(())
    }

    /// Acknowledges the lowest-`virq` eligible pending interrupt.
    ///
    /// Skips descriptors that are masked, disabled (`disable_depth > 0`), or already in service.
    pub fn ack_next_pending(&mut self) -> Option<Virq> {
        let mut best: Option<(usize, Virq)> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(desc) = slot
                && desc.pending
                && !desc.masked
                && desc.disable_depth == 0
                && !desc.in_service
            {
                let replace = match best {
                    None => true,
                    Some((_, best_virq)) => desc.virq < best_virq,
                };
                if replace {
                    best = Some((idx, desc.virq));
                }
            }
        }

        let (idx, virq) = best?;
        if let Some(Some(desc)) = self.slots.get_mut(idx) {
            desc.pending = false;
            desc.in_service = true;
            Some(virq)
        } else {
            None
        }
    }

    /// Signals end-of-interrupt (EOI) for an in-service `virq`.
    pub fn eoi(&mut self, virq: Virq) -> Result<(), Errno> {
        let desc = self.desc_mut(virq)?;
        if !desc.in_service {
            return Err(Errno::Einval);
        }
        desc.in_service = false;
        Ok(())
    }

    /// Hashes all mapped descriptors deterministically in ascending `virq` order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        let mut sorted: [Option<IrqDesc>; MAX_IRQS] = [None; MAX_IRQS];
        let mut count: usize = 0;
        for desc in self.slots.iter().flatten() {
            if let Some(slot) = sorted.get_mut(count) {
                *slot = Some(*desc);
                count = count.saturating_add(1);
            }
        }

        let mut i: usize = 1;
        while i < count {
            let mut j = i;
            while j > 0 {
                let prev = j.saturating_sub(1);
                let swap = match (sorted.get(prev), sorted.get(j)) {
                    (Some(Some(a)), Some(Some(b))) => a.virq > b.virq,
                    _ => false,
                };
                if swap {
                    sorted.swap(prev, j);
                    j = prev;
                } else {
                    break;
                }
            }
            i = i.saturating_add(1);
        }

        hasher.write_u64(count as u64);
        for desc in sorted.iter().flatten() {
            hasher.write_u32(desc.virq.0);
            hasher.write_u32(desc.hwirq.0);
            hasher.write_u32(desc.trigger.tag());
            hasher.write_u32(desc.disable_depth);
            hasher.write_u32(u32::from(desc.masked));
            hasher.write_u32(u32::from(desc.pending));
            hasher.write_u32(u32::from(desc.in_service));
            hasher.write_u64(desc.count);
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit deterministic hash of the current state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }

    fn desc_mut(&mut self, virq: Virq) -> Result<&mut IrqDesc, Errno> {
        self.slots
            .iter_mut()
            .flatten()
            .find(|d| d.virq == virq)
            .ok_or(Errno::Enoent)
    }
}
