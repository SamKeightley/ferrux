// SPDX-License-Identifier: GPL-2.0-only
//! CPU masks matching Linux `include/linux/cpumask.h`.
//!
//! A cpumask is a bitmap with one bit per CPU number `< nr_cpu_ids`.

use crate::bitmap::{Bitmap, BitmapMut};
use crate::bits::Word;
use crate::errno::Errno;

/// Borrowed Linux `struct cpumask`.
#[derive(Clone, Copy, Debug)]
pub struct CpuMask<'a> {
    bits: Bitmap<'a>,
}

/// Mutable Linux `struct cpumask`.
#[derive(Debug)]
pub struct CpuMaskMut<'a> {
    bits: BitmapMut<'a>,
}

fn check_cpu(cpu: usize, nr_cpu_ids: usize) -> Result<(), Errno> {
    if cpu >= nr_cpu_ids {
        Err(Errno::Inval)
    } else {
        Ok(())
    }
}

impl<'a> CpuMask<'a> {
    /// Wrap bitmap words as a cpumask of `nr_cpu_ids` CPUs.
    pub fn new(words: &'a [Word], nr_cpu_ids: usize) -> Result<Self, Errno> {
        Ok(Self {
            bits: Bitmap::new(words, nr_cpu_ids)?,
        })
    }

    /// Linux `nr_cpu_ids` for this mask.
    #[must_use]
    pub const fn nr_cpu_ids(&self) -> usize {
        self.bits.nbits()
    }

    /// Linux `cpumask_test_cpu`.
    pub fn test_cpu(&self, cpu: usize) -> Result<bool, Errno> {
        check_cpu(cpu, self.nr_cpu_ids())?;
        Ok(self.bits.test_bit(cpu))
    }

    /// Linux `cpumask_weight` / `num_online_cpus`-style popcount.
    #[must_use]
    pub fn weight(&self) -> u32 {
        self.bits.weight()
    }

    /// Linux `cpumask_empty`.
    #[must_use]
    pub fn empty(&self) -> bool {
        self.bits.empty()
    }

    /// Linux `cpumask_full`.
    #[must_use]
    pub fn full(&self) -> bool {
        self.bits.full()
    }

    /// Linux `cpumask_first`. Returns `nr_cpu_ids` when no CPU is set.
    #[must_use]
    pub fn first(&self) -> usize {
        self.bits.find_first_bit()
    }

    /// Linux `cpumask_first_zero`. Returns `nr_cpu_ids` when every CPU is set.
    #[must_use]
    pub fn first_zero(&self) -> usize {
        self.bits.find_first_zero_bit()
    }

    /// Linux `cpumask_last`. Returns `nr_cpu_ids` when no CPU is set.
    #[must_use]
    pub fn last(&self) -> usize {
        let found = self.bits.find_last_bit();
        if found == self.nr_cpu_ids() {
            self.nr_cpu_ids()
        } else {
            found
        }
    }

    /// Linux `cpumask_next`. `n == None` starts before CPU 0, matching `n == -1`.
    #[must_use]
    pub fn next(&self, n: Option<usize>) -> usize {
        let start = match n {
            None => 0,
            Some(cpu) => cpu.saturating_add(1),
        };
        self.bits.find_next_bit(start)
    }

    /// Linux `cpumask_equal`.
    pub fn equal(&self, other: &CpuMask<'_>) -> Result<bool, Errno> {
        self.bits.equal(&other.bits)
    }

    /// Linux `cpumask_intersects`.
    pub fn intersects(&self, other: &CpuMask<'_>) -> Result<bool, Errno> {
        self.bits.intersects(&other.bits)
    }

    /// Linux `cpumask_subset`.
    pub fn subset(&self, other: &CpuMask<'_>) -> Result<bool, Errno> {
        self.bits.subset(&other.bits)
    }

    /// Linux `for_each_cpu` helper: next set CPU `>= start`.
    #[must_use]
    pub fn next_from(&self, start: usize) -> usize {
        self.bits.find_next_bit(start)
    }
}

impl<'a> CpuMaskMut<'a> {
    /// Wrap mutable bitmap words as a cpumask of `nr_cpu_ids` CPUs.
    pub fn new(words: &'a mut [Word], nr_cpu_ids: usize) -> Result<Self, Errno> {
        Ok(Self {
            bits: BitmapMut::new(words, nr_cpu_ids)?,
        })
    }

    /// Linux `nr_cpu_ids` for this mask.
    #[must_use]
    pub const fn nr_cpu_ids(&self) -> usize {
        self.bits.nbits()
    }

    /// Immutable view of the same mask.
    #[must_use]
    pub fn as_cpumask(&self) -> CpuMask<'_> {
        CpuMask {
            bits: self.bits.as_bitmap(),
        }
    }

    /// Linux `cpumask_set_cpu`.
    pub fn set_cpu(&mut self, cpu: usize) -> Result<(), Errno> {
        check_cpu(cpu, self.nr_cpu_ids())?;
        self.bits.set_bit(cpu)
    }

    /// Linux `cpumask_clear_cpu`.
    pub fn clear_cpu(&mut self, cpu: usize) -> Result<(), Errno> {
        check_cpu(cpu, self.nr_cpu_ids())?;
        self.bits.clear_bit(cpu)
    }

    /// Linux `cpumask_clear`.
    pub fn clear(&mut self) {
        self.bits.zero();
    }

    /// Linux `cpumask_setall`. Sets every CPU `< nr_cpu_ids`.
    pub fn setall(&mut self) {
        self.bits.zero();
        let n = self.nr_cpu_ids();
        if n > 0 {
            let _ = self.bits.set(0, n);
        }
    }

    /// Linux `cpumask_and`. Returns whether any CPU remains set.
    pub fn and(&mut self, left: &CpuMask<'_>, right: &CpuMask<'_>) -> Result<bool, Errno> {
        self.bits.and(&left.bits, &right.bits)
    }

    /// Linux `cpumask_or`.
    pub fn or(&mut self, left: &CpuMask<'_>, right: &CpuMask<'_>) -> Result<(), Errno> {
        self.bits.or(&left.bits, &right.bits)
    }

    /// Linux `cpumask_xor`.
    pub fn xor(&mut self, left: &CpuMask<'_>, right: &CpuMask<'_>) -> Result<(), Errno> {
        self.bits.xor(&left.bits, &right.bits)
    }

    /// Linux `cpumask_andnot`. Returns whether any CPU remains set.
    pub fn andnot(&mut self, left: &CpuMask<'_>, right: &CpuMask<'_>) -> Result<bool, Errno> {
        self.bits.andnot(&left.bits, &right.bits)
    }

    /// Linux `cpumask_copy`.
    pub fn copy_from(&mut self, src: &CpuMask<'_>) -> Result<(), Errno> {
        self.bits.copy_from(&src.bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_clear_first_next_match_linux() {
        let mut words = [0u64; 2];
        let mut mask = CpuMaskMut::new(&mut words, 70).unwrap();
        mask.set_cpu(0).unwrap();
        mask.set_cpu(63).unwrap();
        mask.set_cpu(69).unwrap();
        let view = mask.as_cpumask();
        assert_eq!(view.weight(), 3);
        assert_eq!(view.first(), 0);
        assert_eq!(view.next(Some(0)), 63);
        assert_eq!(view.next(Some(63)), 69);
        assert_eq!(view.next(Some(69)), 70);
        assert_eq!(view.last(), 69);
        assert!(view.test_cpu(63).unwrap());
        assert_eq!(view.test_cpu(70).unwrap_err(), Errno::Inval);
        mask.clear_cpu(0).unwrap();
        assert_eq!(mask.as_cpumask().first(), 63);
        assert_eq!(mask.set_cpu(70).unwrap_err(), Errno::Inval);
    }

    #[test]
    fn setall_and_boolean_ops() {
        let mut left_words = [0u64; 1];
        let mut right_words = [0u64; 1];
        let mut out_words = [0u64; 1];
        {
            let mut left = CpuMaskMut::new(&mut left_words, 8).unwrap();
            left.setall();
            assert!(left.as_cpumask().full());
            left.clear_cpu(1).unwrap();
            left.clear_cpu(3).unwrap();
        }
        {
            let mut right = CpuMaskMut::new(&mut right_words, 8).unwrap();
            right.set_cpu(1).unwrap();
            right.set_cpu(2).unwrap();
            right.set_cpu(3).unwrap();
        }
        let left = CpuMask::new(&left_words, 8).unwrap();
        let right = CpuMask::new(&right_words, 8).unwrap();
        {
            let mut out = CpuMaskMut::new(&mut out_words, 8).unwrap();
            assert!(out.and(&left, &right).unwrap());
        }
        let out = CpuMask::new(&out_words, 8).unwrap();
        assert!(out.test_cpu(2).unwrap());
        assert!(!out.test_cpu(1).unwrap());
        assert_eq!(out.weight(), 1);
        assert!(left.subset(&CpuMask::new(&[0xff], 8).unwrap()).unwrap());
        assert!(left.intersects(&right).unwrap());
    }

    #[test]
    fn empty_mask_reports_nr_cpu_ids() {
        let words = [0u64; 1];
        let mask = CpuMask::new(&words, 4).unwrap();
        assert!(mask.empty());
        assert_eq!(mask.first(), 4);
        assert_eq!(mask.last(), 4);
        assert_eq!(mask.first_zero(), 0);
        assert_eq!(mask.next(None), 4);
    }
}
