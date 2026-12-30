//! Deterministic, fixed-capacity voltage/current regulator framework for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap model of:
//! - Regulators with `min_uv..=max_uv` voltage bounds, optional current limits,
//!   `always_on` protection, refcounted enable state, and fixed-capacity consumer tracking
//! - Operations: [`RegulatorRegistry::enable`], [`RegulatorRegistry::disable`]
//!   (rejects disabling `always_on` with `EPERM` and underflow with `EINVAL`),
//!   [`RegulatorRegistry::set_voltage`], [`RegulatorRegistry::get_voltage`],
//!   and [`RegulatorRegistry::is_enabled`]
//! - Deterministic [`RegulatorRegistry::hash_state`] helper for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Arena, DeterministicHasher, Errno, GenId};

/// Maximum UTF-8 byte length of a regulator name.
pub const MAX_NAME_LEN: usize = 32;
/// Default fixed maximum number of regulators in a [`RegulatorRegistry`].
pub const DEFAULT_MAX_REGULATORS: usize = 16;
/// Default fixed maximum number of tracked consumers per regulator.
pub const DEFAULT_MAX_CONSUMERS: usize = 16;

/// Opaque identifier for a consumer attached to a regulator.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsumerId(pub u32);

impl ConsumerId {
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Configuration constraints for registering a regulator.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RegulatorConfig {
    pub min_uv: u32,
    pub max_uv: u32,
    pub initial_uv: u32,
    pub always_on: bool,
    pub min_ua: u32,
    pub max_ua: u32,
}

impl RegulatorConfig {
    /// Creates a voltage-only regulator configuration with unbounded current limit.
    #[must_use]
    pub const fn voltage(min_uv: u32, max_uv: u32, initial_uv: u32, always_on: bool) -> Self {
        Self {
            min_uv,
            max_uv,
            initial_uv,
            always_on,
            min_ua: 0,
            max_ua: 0,
        }
    }

    /// Validates voltage and optional current bounds.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.min_uv > self.max_uv {
            return Err(Errno::Einval);
        }
        if self.initial_uv < self.min_uv || self.initial_uv > self.max_uv {
            return Err(Errno::Einval);
        }
        if self.max_ua > 0 && self.min_ua > self.max_ua {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// State of a single voltage/current regulator.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Regulator<const CONSUMERS: usize = DEFAULT_MAX_CONSUMERS> {
    name: [u8; MAX_NAME_LEN],
    name_len: usize,
    min_uv: u32,
    max_uv: u32,
    voltage_uv: u32,
    min_ua: u32,
    max_ua: u32,
    current_limit_ua: u32,
    always_on: bool,
    enable_count: u32,
    consumers: [Option<ConsumerId>; CONSUMERS],
    consumer_count: usize,
}

impl<const CONSUMERS: usize> Regulator<CONSUMERS> {
    fn name_bytes(&self) -> &[u8] {
        self.name.get(..self.name_len).unwrap_or(&[])
    }

    #[must_use]
    pub const fn min_uv(&self) -> u32 {
        self.min_uv
    }

    #[must_use]
    pub const fn max_uv(&self) -> u32 {
        self.max_uv
    }

    #[must_use]
    pub const fn voltage_uv(&self) -> u32 {
        self.voltage_uv
    }

    #[must_use]
    pub const fn always_on(&self) -> bool {
        self.always_on
    }

    #[must_use]
    pub const fn enable_count(&self) -> u32 {
        self.enable_count
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.always_on || self.enable_count > 0
    }

    #[must_use]
    pub const fn consumer_count(&self) -> usize {
        self.consumer_count
    }
}

/// Generational handle referencing a regulator inside [`RegulatorRegistry`].
pub type RegulatorId<const CONSUMERS: usize = DEFAULT_MAX_CONSUMERS> = GenId<Regulator<CONSUMERS>>;

fn copy_name(src: &str) -> Result<([u8; MAX_NAME_LEN], usize), Errno> {
    let bytes = src.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
        return Err(Errno::Einval);
    }
    let mut buf = [0u8; MAX_NAME_LEN];
    for (d, s) in buf.iter_mut().zip(bytes.iter()) {
        *d = *s;
    }
    Ok((buf, bytes.len()))
}

/// Deterministic, fixed-capacity regulator registry.
#[derive(Debug)]
pub struct RegulatorRegistry<
    const N: usize = DEFAULT_MAX_REGULATORS,
    const CONSUMERS: usize = DEFAULT_MAX_CONSUMERS,
> {
    arena: Arena<Regulator<CONSUMERS>, N>,
}

impl<const N: usize, const CONSUMERS: usize> Default for RegulatorRegistry<N, CONSUMERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const CONSUMERS: usize> RegulatorRegistry<N, CONSUMERS> {
    /// Creates an empty regulator registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            arena: Arena::new(),
        }
    }

    /// Returns the number of registered regulators.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.arena.len()
    }

    /// Returns `true` if no regulators are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.arena.is_empty()
    }

    /// Returns the fixed maximum capacity of this registry.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.arena.capacity()
    }

    /// Registers a new regulator with validated name and configuration bounds.
    pub fn register(
        &mut self,
        name: &str,
        cfg: RegulatorConfig,
    ) -> Result<RegulatorId<CONSUMERS>, Errno> {
        cfg.validate()?;
        let (name_buf, name_len) = copy_name(name)?;
        let reg = Regulator {
            name: name_buf,
            name_len,
            min_uv: cfg.min_uv,
            max_uv: cfg.max_uv,
            voltage_uv: cfg.initial_uv,
            min_ua: cfg.min_ua,
            max_ua: cfg.max_ua,
            current_limit_ua: cfg.max_ua,
            always_on: cfg.always_on,
            enable_count: u32::from(cfg.always_on),
            consumers: [None; CONSUMERS],
            consumer_count: 0,
        };
        self.arena.insert(reg)
    }

    /// Attaches a consumer to a regulator (idempotent if already attached).
    pub fn attach_consumer(
        &mut self,
        id: RegulatorId<CONSUMERS>,
        consumer: ConsumerId,
    ) -> Result<(), Errno> {
        let reg = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        if reg.consumers.contains(&Some(consumer)) {
            return Ok(());
        }
        for slot in &mut reg.consumers {
            if slot.is_none() {
                *slot = Some(consumer);
                reg.consumer_count = reg.consumer_count.saturating_add(1);
                return Ok(());
            }
        }
        Err(Errno::Enospc)
    }

    /// Detaches a consumer from a regulator.
    pub fn detach_consumer(
        &mut self,
        id: RegulatorId<CONSUMERS>,
        consumer: ConsumerId,
    ) -> Result<(), Errno> {
        let reg = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        for slot in &mut reg.consumers {
            if *slot == Some(consumer) {
                *slot = None;
                reg.consumer_count = reg.consumer_count.saturating_sub(1);
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    /// Increments the regulator enable reference count and returns the new count.
    pub fn enable(&mut self, id: RegulatorId<CONSUMERS>) -> Result<u32, Errno> {
        let reg = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        let next = reg.enable_count.checked_add(1).ok_or(Errno::Eoverflow)?;
        reg.enable_count = next;
        Ok(next)
    }

    /// Decrements the regulator enable reference count and returns the new count.
    ///
    /// Returns `Err(Errno::Einval)` on underflow (`enable_count == 0`) and
    /// `Err(Errno::Eperm)` when attempting to drop the final reference of an `always_on` regulator.
    pub fn disable(&mut self, id: RegulatorId<CONSUMERS>) -> Result<u32, Errno> {
        let reg = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        if reg.enable_count == 0 {
            return Err(Errno::Einval);
        }
        if reg.always_on && reg.enable_count <= 1 {
            return Err(Errno::Eperm);
        }
        let next = reg.enable_count.saturating_sub(1);
        reg.enable_count = next;
        Ok(next)
    }

    /// Sets the regulator output voltage in microvolts, enforcing `min_uv..=max_uv`.
    pub fn set_voltage(
        &mut self,
        id: RegulatorId<CONSUMERS>,
        target_uv: u32,
    ) -> Result<(), Errno> {
        let reg = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        if target_uv < reg.min_uv || target_uv > reg.max_uv {
            return Err(Errno::Einval);
        }
        reg.voltage_uv = target_uv;
        Ok(())
    }

    /// Returns the current regulator output voltage in microvolts.
    pub fn get_voltage(&self, id: RegulatorId<CONSUMERS>) -> Result<u32, Errno> {
        self.arena
            .get(id)
            .map(Regulator::voltage_uv)
            .ok_or(Errno::Enoent)
    }

    /// Sets the regulator current limit in microamps, enforcing `min_ua..=max_ua` when configured.
    pub fn set_current_limit(
        &mut self,
        id: RegulatorId<CONSUMERS>,
        target_ua: u32,
    ) -> Result<(), Errno> {
        let reg = self.arena.get_mut(id).ok_or(Errno::Enoent)?;
        if reg.max_ua > 0 && (target_ua < reg.min_ua || target_ua > reg.max_ua) {
            return Err(Errno::Einval);
        }
        reg.current_limit_ua = target_ua;
        Ok(())
    }

    /// Returns the current regulator current limit in microamps.
    pub fn get_current_limit(&self, id: RegulatorId<CONSUMERS>) -> Result<u32, Errno> {
        self.arena
            .get(id)
            .map(|r| r.current_limit_ua)
            .ok_or(Errno::Enoent)
    }

    /// Returns whether the regulator is currently enabled.
    pub fn is_enabled(&self, id: RegulatorId<CONSUMERS>) -> Result<bool, Errno> {
        self.arena
            .get(id)
            .map(Regulator::is_enabled)
            .ok_or(Errno::Enoent)
    }

    /// Returns the regulator's current enable reference count.
    pub fn enable_count(&self, id: RegulatorId<CONSUMERS>) -> Result<u32, Errno> {
        self.arena
            .get(id)
            .map(Regulator::enable_count)
            .ok_or(Errno::Enoent)
    }

    /// Returns the number of consumers currently attached to the regulator.
    pub fn consumer_count(&self, id: RegulatorId<CONSUMERS>) -> Result<usize, Errno> {
        self.arena
            .get(id)
            .map(Regulator::consumer_count)
            .ok_or(Errno::Enoent)
    }

    /// Computes a deterministic FNV-1a 64-bit hash of the entire registry state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(self.arena.len() as u64);
        for (id, reg) in self.arena.iter() {
            h.write_u32(id.index());
            h.write_u32(id.generation());
            h.write_u64(reg.name_len as u64);
            h.write_bytes(reg.name_bytes());
            h.write_u32(reg.min_uv);
            h.write_u32(reg.max_uv);
            h.write_u32(reg.voltage_uv);
            h.write_u32(reg.min_ua);
            h.write_u32(reg.max_ua);
            h.write_u32(reg.current_limit_ua);
            h.write_bytes(&[u8::from(reg.always_on)]);
            h.write_u32(reg.enable_count);
            h.write_u64(reg.consumer_count as u64);
            for consumer in reg.consumers.iter().flatten() {
                h.write_u32(consumer.raw());
            }
        }
        h.finish()
    }
}
