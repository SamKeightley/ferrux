// SPDX-License-Identifier: GPL-2.0-only
//! Scalable bitmaps matching Linux `lib/sbitmap.c`.
//!
//! Words live in caller-owned storage. This port is single-threaded, so the
//! per-CPU allocation hint is a single counter and deferred clears are applied
//! when a word has no free bit left.

use crate::bits::BITS_PER_LONG;
use crate::errno::Errno;

/// One sbitmap word plus its deferred-clear mask.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SbitmapWord {
    /// Allocated bits.
    pub word: u64,
    /// Bits freed but not yet folded back into `word`.
    pub cleared: u64,
}

/// Scalable bitmap over a caller-owned word array.
#[derive(Debug)]
pub struct Sbitmap<'a> {
    depth: u32,
    shift: u32,
    map_nr: u32,
    round_robin: bool,
    alloc_hint: u32,
    map: &'a mut [SbitmapWord],
}

/// Linux `sbitmap_calculate_shift`.
#[must_use]
pub fn sbitmap_calculate_shift(depth: u32) -> u32 {
    let mut shift = BITS_PER_LONG.trailing_zeros();
    if depth >= 4 {
        while (4u32 << shift) > depth {
            shift -= 1;
        }
    }
    shift
}

fn map_depth(depth: u32, shift: u32, map_nr: u32, index: u32) -> u32 {
    if index + 1 == map_nr {
        depth.saturating_sub(index << shift)
    } else {
        1u32 << shift
    }
}

fn find_next_zero(word: u64, depth: u32, start: u32) -> u32 {
    let limit = depth.min(64);
    let mut bit = start;
    while bit < limit {
        if word & (1u64 << bit) == 0 {
            return bit;
        }
        bit += 1;
    }
    depth
}

fn weight_word(word: u64, depth: u32) -> u32 {
    let mask = if depth >= 64 {
        u64::MAX
    } else {
        (1u64 << depth) - 1
    };
    (word & mask).count_ones()
}

impl<'a> Sbitmap<'a> {
    /// Linux `sbitmap_init_node` over caller-owned words. `shift < 0` selects
    /// the default shift. A short map returns [`Errno::Inval`].
    pub fn init(
        map: &'a mut [SbitmapWord],
        depth: u32,
        shift: i32,
        round_robin: bool,
    ) -> Result<Self, Errno> {
        let shift = if shift < 0 {
            sbitmap_calculate_shift(depth)
        } else {
            shift as u32
        };
        if shift > BITS_PER_LONG.trailing_zeros() {
            return Err(Errno::Inval);
        }
        let bits_per_word = 1u32 << shift;
        let map_nr = if depth == 0 {
            0
        } else {
            depth.div_ceil(bits_per_word)
        };
        if map.len() < map_nr as usize {
            return Err(Errno::Inval);
        }
        for word in map.iter_mut().take(map_nr as usize) {
            *word = SbitmapWord::default();
        }
        Ok(Self {
            depth,
            shift,
            map_nr,
            round_robin,
            alloc_hint: 0,
            map,
        })
    }

    /// Current depth.
    #[must_use]
    pub const fn depth(&self) -> u32 {
        self.depth
    }

    /// Bits-per-word shift.
    #[must_use]
    pub const fn shift(&self) -> u32 {
        self.shift
    }

    /// Number of words in use.
    #[must_use]
    pub const fn map_nr(&self) -> u32 {
        self.map_nr
    }

    /// Whether allocation is strict round-robin.
    #[must_use]
    pub const fn round_robin(&self) -> bool {
        self.round_robin
    }

    fn deferred_clear(&mut self, index: usize, depth: u32, alloc_hint: u32, wrap: bool) -> bool {
        let word = &mut self.map[index];
        if word.cleared == 0 {
            if depth == 0 {
                return false;
            }
            let mut word_mask = if depth >= 64 {
                u64::MAX
            } else {
                (1u64 << depth) - 1
            };
            if !wrap && alloc_hint != 0 {
                if alloc_hint >= 64 {
                    word_mask = 0;
                } else {
                    word_mask &= !((1u64 << alloc_hint) - 1);
                }
            }
            return (word.word & word_mask) != word_mask;
        }
        let mask = word.cleared;
        word.cleared = 0;
        word.word &= !mask;
        true
    }

    fn get_word(&mut self, index: usize, depth: u32, mut hint: u32, wrap: bool) -> Option<u32> {
        let wrap = wrap && hint != 0;
        loop {
            let nr = find_next_zero(self.map[index].word, depth, hint);
            if nr >= depth {
                if hint != 0 && wrap {
                    hint = 0;
                    continue;
                }
                return None;
            }
            let bit = 1u64 << nr;
            if self.map[index].word & bit == 0 {
                self.map[index].word |= bit;
                return Some(nr);
            }
            hint = nr + 1;
            if hint >= depth.saturating_sub(1) {
                hint = 0;
            }
        }
    }

    fn find_bit_in_word(
        &mut self,
        index: usize,
        depth: u32,
        alloc_hint: u32,
        wrap: bool,
    ) -> Option<u32> {
        loop {
            if let Some(nr) = self.get_word(index, depth, alloc_hint, wrap) {
                return Some(nr);
            }
            if !self.deferred_clear(index, depth, alloc_hint, wrap) {
                return None;
            }
        }
    }

    fn find_bit(
        &mut self,
        shallow_depth: u32,
        mut index: u32,
        mut alloc_hint: u32,
        wrap: bool,
    ) -> Option<u32> {
        for _ in 0..self.map_nr {
            let depth = self.shallow_depth(index, shallow_depth);
            let nr = if depth == 0 {
                None
            } else {
                self.find_bit_in_word(index as usize, depth, alloc_hint, wrap)
            };
            if let Some(nr) = nr {
                return Some(nr + (index << self.shift));
            }
            alloc_hint = 0;
            index += 1;
            if index >= self.map_nr {
                index = 0;
            }
        }
        None
    }

    fn shallow_depth(&self, index: u32, shallow_depth: u32) -> u32 {
        let word_depth = map_depth(self.depth, self.shift, self.map_nr, index);
        if shallow_depth >= self.depth {
            return word_depth;
        }
        let mut shallow_word = u64::from(word_depth) * u64::from(shallow_depth);
        let reminder = (shallow_word % u64::from(self.depth)) as u32;
        shallow_word /= u64::from(self.depth);
        if u64::from(reminder) >= u64::from(index.saturating_add(1)) * u64::from(word_depth) {
            shallow_word += 1;
        }
        shallow_word as u32
    }

    /// Linux `sbitmap_get`. Returns `None` when the map is full.
    pub fn get(&mut self) -> Option<u32> {
        if self.depth == 0 {
            return None;
        }
        let mut hint = self.alloc_hint;
        if hint >= self.depth {
            hint = 0;
            self.alloc_hint = 0;
        }
        let index = hint >> self.shift;
        let bit_hint = if self.round_robin {
            hint & ((1u32 << self.shift) - 1)
        } else {
            0
        };
        let nr = self.find_bit(u32::MAX, index, bit_hint, !self.round_robin);
        match nr {
            None => self.alloc_hint = 0,
            Some(bit) if bit == hint || self.round_robin => {
                let mut next = bit.saturating_add(1);
                if next >= self.depth.saturating_sub(1) {
                    next = 0;
                }
                self.alloc_hint = next;
            }
            Some(_) => {}
        }
        nr
    }

    /// Linux `sbitmap_put`.
    pub fn put(&mut self, bitnr: u32) -> Result<(), Errno> {
        if bitnr >= self.depth {
            return Err(Errno::Inval);
        }
        let index = (bitnr >> self.shift) as usize;
        let bit = bitnr & ((1u32 << self.shift) - 1);
        let mask = 1u64 << bit;
        if self.map[index].word & mask != 0 {
            self.map[index].cleared |= mask;
        }
        if !self.round_robin {
            self.alloc_hint = bitnr;
        }
        Ok(())
    }

    /// Linux `sbitmap_set_bit`.
    pub fn set_bit(&mut self, bitnr: u32) -> Result<(), Errno> {
        if bitnr >= self.depth {
            return Err(Errno::Inval);
        }
        let index = (bitnr >> self.shift) as usize;
        let bit = bitnr & ((1u32 << self.shift) - 1);
        let mask = 1u64 << bit;
        self.map[index].word |= mask;
        self.map[index].cleared &= !mask;
        Ok(())
    }

    /// Linux `sbitmap_clear_bit`.
    pub fn clear_bit(&mut self, bitnr: u32) -> Result<(), Errno> {
        if bitnr >= self.depth {
            return Err(Errno::Inval);
        }
        let index = (bitnr >> self.shift) as usize;
        let bit = bitnr & ((1u32 << self.shift) - 1);
        let mask = 1u64 << bit;
        self.map[index].word &= !mask;
        self.map[index].cleared &= !mask;
        Ok(())
    }

    /// Linux `sbitmap_test_bit`.
    #[must_use]
    pub fn test_bit(&self, bitnr: u32) -> bool {
        if bitnr >= self.depth {
            return false;
        }
        let index = (bitnr >> self.shift) as usize;
        let bit = bitnr & ((1u32 << self.shift) - 1);
        self.map[index].word & (1u64 << bit) != 0
    }

    /// Linux `sbitmap_any_bit_set`.
    #[must_use]
    pub fn any_bit_set(&self) -> bool {
        self.map
            .iter()
            .take(self.map_nr as usize)
            .any(|word| word.word & !word.cleared != 0)
    }

    /// Linux `sbitmap_weight`.
    #[must_use]
    pub fn weight(&self) -> u32 {
        let mut total = 0u32;
        for index in 0..self.map_nr {
            let depth = map_depth(self.depth, self.shift, self.map_nr, index);
            let w = &self.map[index as usize];
            total += weight_word(w.word & !w.cleared, depth);
        }
        total
    }

    /// Linux `sbitmap_resize`. The new depth must fit in the original map.
    pub fn resize(&mut self, depth: u32) -> Result<(), Errno> {
        for index in 0..self.map_nr {
            let _ = self.deferred_clear(index as usize, 0, 0, false);
        }
        let bits_per_word = 1u32 << self.shift;
        let map_nr = if depth == 0 {
            0
        } else {
            depth.div_ceil(bits_per_word)
        };
        if map_nr as usize > self.map.len() {
            return Err(Errno::Inval);
        }
        self.depth = depth;
        self.map_nr = map_nr;
        Ok(())
    }

    /// Linux `sbitmap_for_each_set`. The callback returns `false` to stop.
    pub fn for_each_set<F>(&self, mut f: F)
    where
        F: FnMut(u32) -> bool,
    {
        for index in 0..self.map_nr {
            let depth = map_depth(self.depth, self.shift, self.map_nr, index);
            let word = self.map[index as usize].word & !self.map[index as usize].cleared;
            let mut bit = 0;
            while bit < depth {
                if word & (1u64 << bit) != 0 && !f((index << self.shift) + bit) {
                    return;
                }
                bit += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEPTH: u32 = 3 * 64 + 5;

    fn words() -> [SbitmapWord; 16] {
        [SbitmapWord::default(); 16]
    }

    #[test]
    fn init_matches_linux_kunit() {
        let mut map = words();
        let sb = Sbitmap::init(&mut map, 97, -1, false).unwrap();
        assert_eq!(sb.depth(), 97);
        assert_eq!(sb.shift(), sbitmap_calculate_shift(97));
        assert_eq!(sb.map_nr(), 97u32.div_ceil(1 << sb.shift()));
        assert!(!sb.round_robin());
        assert!(!sb.any_bit_set());
        assert_eq!(sb.weight(), 0);

        let mut map = words();
        let sb = Sbitmap::init(&mut map, 97, 3, false).unwrap();
        assert_eq!(sb.shift(), 3);
        assert_eq!(sb.map_nr(), 97u32.div_ceil(8));

        let mut map = words();
        let sb = Sbitmap::init(&mut map, 97, 6, false).unwrap();
        assert_eq!(sb.shift(), 6);
        assert_eq!(sb.map_nr(), 97u32.div_ceil(64));

        let mut map = words();
        assert!(matches!(
            Sbitmap::init(&mut map, 97, 7, false),
            Err(Errno::Inval)
        ));
    }

    #[test]
    fn zero_depth_and_shift() {
        let mut map = words();
        let sb = Sbitmap::init(&mut map, 0, -1, false).unwrap();
        assert_eq!(sb.map_nr(), 0);
        assert_eq!(sbitmap_calculate_shift(0), 6);
        assert_eq!(sbitmap_calculate_shift(1), 6);
        assert_eq!(sbitmap_calculate_shift(3), 6);
        assert_eq!(sbitmap_calculate_shift(4), 0);
        assert_eq!(sbitmap_calculate_shift(4 * 64 - 1), 5);
        assert_eq!(sbitmap_calculate_shift(4 * 64), 6);
    }

    #[test]
    fn get_exhaust_matches_linux_kunit() {
        let mut map = words();
        let mut sb = Sbitmap::init(&mut map, DEPTH, -1, false).unwrap();
        let mut seen = [false; DEPTH as usize];
        for _ in 0..DEPTH {
            let bit = sb.get().unwrap();
            assert!(bit < DEPTH);
            assert!(!seen[bit as usize]);
            seen[bit as usize] = true;
        }
        assert!(sb.any_bit_set());
        assert_eq!(sb.weight(), DEPTH);
        assert_eq!(sb.get(), None);
    }

    #[test]
    fn put_reuse_matches_linux_kunit() {
        let mut map = words();
        let mut sb = Sbitmap::init(&mut map, 64, -1, true).unwrap();
        for _ in 0..64 {
            assert!(sb.get().is_some());
        }
        assert_eq!(sb.weight(), 64);
        assert_eq!(sb.get(), None);
        for i in 0..64 {
            sb.put(i).unwrap();
            assert_eq!(sb.weight(), 63);
            assert_eq!(sb.get(), Some(i));
            assert_eq!(sb.weight(), 64);
            assert_eq!(sb.get(), None);
        }
    }

    #[test]
    fn round_robin_matches_linux_kunit() {
        let mut map = words();
        let mut sb = Sbitmap::init(&mut map, DEPTH, -1, true).unwrap();
        let mut prev = None;
        for _ in 0..DEPTH {
            let bit = sb.get().unwrap();
            if let Some(prev) = prev {
                assert!(bit > prev);
            }
            prev = Some(bit);
        }
        assert_eq!(sb.weight(), DEPTH);
        assert_eq!(sb.get(), None);
    }

    #[test]
    fn resize_matches_linux_kunit() {
        let depth = 4 * 64;
        let mut map = words();
        let mut sb = Sbitmap::init(&mut map, depth, -1, true).unwrap();
        for _ in 0..depth {
            assert!(sb.get().is_some());
        }
        sb.resize(depth / 2).unwrap();
        assert_eq!(sb.depth(), depth / 2);
        assert_eq!(sb.weight(), depth / 2);
        assert_eq!(sb.get(), None);
        sb.resize(depth).unwrap();
        assert_eq!(sb.weight(), depth);
        assert_eq!(sb.get(), None);
    }

    #[test]
    fn set_clear_and_iterate_match_linux_kunit() {
        let bits = [0, 1, 63, 64, 2 * 64 + 3, DEPTH - 1];
        let mut map = words();
        let mut sb = Sbitmap::init(&mut map, DEPTH, -1, false).unwrap();
        for bit in bits {
            sb.set_bit(bit).unwrap();
            assert!(sb.test_bit(bit));
        }
        assert_eq!(sb.weight(), bits.len() as u32);
        let mut visited = [false; DEPTH as usize];
        let mut count = 0;
        sb.for_each_set(|bit| {
            visited[bit as usize] = true;
            count += 1;
            true
        });
        assert_eq!(count, bits.len());
        for bit in bits {
            assert!(visited[bit as usize]);
            sb.clear_bit(bit).unwrap();
            assert!(!sb.test_bit(bit));
        }
        assert_eq!(sb.weight(), 0);
        assert!(!sb.any_bit_set());
    }

    #[test]
    fn weight_does_not_underflow_on_double_put() {
        let mut map = words();
        let mut sb = Sbitmap::init(&mut map, 16, -1, false).unwrap();
        // Putting an already-clear bit must not underflow weight().
        sb.put(0).unwrap();
        assert_eq!(sb.weight(), 0);
        let bit = sb.get().unwrap();
        assert_eq!(sb.weight(), 1);
        sb.put(bit).unwrap();
        sb.put(bit).unwrap();
        assert_eq!(sb.weight(), 0);
    }
}
