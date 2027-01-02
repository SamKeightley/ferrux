// SPDX-License-Identifier: GPL-2.0-only
//! Bitmap and find-bit operations matching Linux `lib/bitmap.c` and `lib/find_bit.c`.
//!
//! Unused bits past `nbits` in the last word are don't-care: Boolean and weight
//! results ignore them, matching `BITMAP_LAST_WORD_MASK`.

use crate::bits::{
    BITS_PER_LONG, Word, align_mask, bit_mask, bit_word, bits_to_longs, first_word_mask,
    last_word_mask,
};
use crate::errno::Errno;

/// Borrowed Linux-style bitmap over 64-bit words.
#[derive(Clone, Copy, Debug)]
pub struct Bitmap<'a> {
    words: &'a [Word],
    nbits: usize,
}

/// Mutable Linux-style bitmap over 64-bit words.
#[derive(Debug)]
pub struct BitmapMut<'a> {
    words: &'a mut [Word],
    nbits: usize,
}

/// Linux `bitmap_parselist`.
pub fn bitmap_parselist(buf: &[u8], mask: &mut [Word], nbits: usize) -> Result<(), Errno> {
    let mut map = BitmapMut::new(mask, nbits)?;
    map.zero();
    let nbits_u32 = u32::try_from(nbits).map_err(|_| Errno::Inval)?;
    let mut i = 0usize;
    loop {
        i = match find_region(buf, i) {
            Some(next) => next,
            None => return Ok(()),
        };
        let (region, next) = parse_region(buf, i, nbits_u32)?;
        check_region(&region)?;
        set_region(&mut map, &region)?;
        let term = byte_at(buf, next);
        if term == 0 || term == b'\n' {
            return Ok(());
        }
        i = next;
    }
}

struct Region {
    start: u32,
    off: u32,
    group_len: u32,
    end: u32,
    nbits: u32,
}

/// Linux `bitmap_parse`. Hex chunks are comma-separated and fill 32 bits each,
/// least-significant chunk last.
pub fn bitmap_parse(buf: &[u8], mask: &mut [Word], nbits: usize) -> Result<(), Errno> {
    let mut map = BitmapMut::new(mask, nbits)?;
    let end = parse_limit(buf);
    let mut chunks = nbits.div_ceil(32);
    let mut chunk = 0usize;
    let mut pos = end;
    while let Some(region_end) = find_region_reverse(buf, pos) {
        if chunks == 0 {
            return Err(Errno::Overflow);
        }
        chunks -= 1;
        let (value, next) = get_x32_reverse(buf, region_end)?;
        write_u32_chunk(map.words, chunk, value);
        chunk += 1;
        pos = next;
    }
    let unset_bit = (nbits.div_ceil(32) - chunks) * 32;
    if unset_bit < nbits {
        map.clear(unset_bit, nbits - unset_bit)?;
        return Ok(());
    }
    if find_next_bit(map.words, unset_bit, nbits) != unset_bit {
        return Err(Errno::Overflow);
    }
    Ok(())
}

fn parse_limit(buf: &[u8]) -> usize {
    let mut i = 0usize;
    while i < buf.len() && buf[i] != 0 && buf[i] != b'\n' {
        i += 1;
    }
    i
}

fn find_region_reverse(buf: &[u8], end: usize) -> Option<usize> {
    if end == 0 {
        return None;
    }
    let mut i = end - 1;
    loop {
        if !is_region_sep(byte_at(buf, i)) && byte_at(buf, i) != 0 && byte_at(buf, i) != b'\n' {
            return Some(i);
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

fn get_x32_reverse(buf: &[u8], mut end: usize) -> Result<(u32, usize), Errno> {
    let mut ret = 0u32;
    let mut i = 0u32;
    while i < 32 {
        let digit = crate::hex::hex_to_bin(byte_at(buf, end)).map_err(|_| Errno::Inval)?;
        ret |= u32::from(digit) << i;
        if end == 0 {
            return Ok((ret, 0));
        }
        end -= 1;
        if is_region_sep(byte_at(buf, end)) {
            return Ok((ret, end + 1));
        }
        i += 4;
    }
    if crate::hex::hex_to_bin(byte_at(buf, end)).is_ok() {
        Err(Errno::Overflow)
    } else {
        Err(Errno::Inval)
    }
}

fn write_u32_chunk(words: &mut [Word], chunk: usize, value: u32) {
    let bit = chunk * 32;
    let index = bit / 64;
    if index >= words.len() {
        return;
    }
    if bit.is_multiple_of(64) {
        words[index] = (words[index] & !0xffff_ffff) | u64::from(value);
    } else {
        words[index] = (words[index] & 0xffff_ffff) | (u64::from(value) << 32);
    }
}

fn find_region(buf: &[u8], mut i: usize) -> Option<usize> {
    while i < buf.len() && is_region_sep(buf[i]) && buf[i] != b'\n' {
        i += 1;
    }
    if i >= buf.len() || buf[i] == 0 || buf[i] == b'\n' {
        None
    } else {
        Some(i)
    }
}

fn parse_region(buf: &[u8], mut i: usize, nbits: u32) -> Result<(Region, usize), Errno> {
    let lastbit = nbits.wrapping_sub(1);
    let mut region = Region {
        start: 0,
        off: 0,
        group_len: 0,
        end: 0,
        nbits,
    };
    if starts_with_all(buf, i) {
        region.start = 0;
        region.end = lastbit;
        i += 3;
    } else {
        let (start, next) = getnum(buf, i, lastbit)?;
        region.start = start;
        i = next;
        if is_end_of_region(byte_at(buf, i)) {
            region.end = region.start;
            region.off = region.end.wrapping_add(1);
            region.group_len = region.end.wrapping_add(1);
            return Ok((region, i));
        }
        if byte_at(buf, i) != b'-' {
            return Err(Errno::Inval);
        }
        let (end, next) = getnum(buf, i + 1, lastbit)?;
        region.end = end;
        i = next;
    }
    if is_end_of_region(byte_at(buf, i)) {
        region.off = region.end.wrapping_add(1);
        region.group_len = region.end.wrapping_add(1);
        return Ok((region, i));
    }
    if byte_at(buf, i) != b':' {
        return Err(Errno::Inval);
    }
    let (off, next) = getnum(buf, i + 1, lastbit)?;
    region.off = off;
    i = next;
    if byte_at(buf, i) != b'/' {
        return Err(Errno::Inval);
    }
    let (group_len, next) = getnum(buf, i + 1, lastbit)?;
    region.group_len = group_len;
    i = next;
    if !is_end_of_region(byte_at(buf, i)) {
        return Err(Errno::Inval);
    }
    Ok((region, i))
}

fn check_region(region: &Region) -> Result<(), Errno> {
    if region.start > region.end || region.group_len == 0 || region.off > region.group_len {
        return Err(Errno::Inval);
    }
    if region.end >= region.nbits {
        return Err(Errno::Range);
    }
    Ok(())
}

fn set_region(map: &mut BitmapMut<'_>, region: &Region) -> Result<(), Errno> {
    let mut start = region.start;
    loop {
        let span = region.end - start + 1;
        let len = core::cmp::min(span, region.off);
        if len != 0 {
            map.set(start as usize, len as usize)?;
        }
        match start.checked_add(region.group_len) {
            Some(next) if next <= region.end => start = next,
            _ => break,
        }
    }
    Ok(())
}

fn getnum(buf: &[u8], i: usize, lastbit: u32) -> Result<(u32, usize), Errno> {
    if byte_at(buf, i) == b'N' {
        return Ok((lastbit, i + 1));
    }
    let mut n = 0u64;
    let mut digits = 0usize;
    let mut pos = i;
    while pos < buf.len() && buf[pos] != 0 {
        let c = buf[pos];
        if !c.is_ascii_digit() {
            break;
        }
        n = n
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(c - b'0')))
            .ok_or(Errno::Overflow)?;
        pos += 1;
        digits += 1;
    }
    if digits == 0 {
        return Err(Errno::Inval);
    }
    if n > u64::from(u32::MAX) {
        return Err(Errno::Overflow);
    }
    Ok((n as u32, pos))
}

fn starts_with_all(buf: &[u8], i: usize) -> bool {
    let a = byte_at(buf, i);
    let b = byte_at(buf, i + 1);
    let c = byte_at(buf, i + 2);
    a.eq_ignore_ascii_case(&b'a') && b.eq_ignore_ascii_case(&b'l') && c.eq_ignore_ascii_case(&b'l')
}

fn is_region_sep(c: u8) -> bool {
    crate::string::isspace(c) || c == b','
}

fn is_end_of_region(c: u8) -> bool {
    is_region_sep(c) || c == 0 || c == b'\n'
}

fn byte_at(buf: &[u8], i: usize) -> u8 {
    buf.get(i).copied().unwrap_or(0)
}

fn require_words(len: usize, nbits: usize) -> Result<(), Errno> {
    if len < bits_to_longs(nbits) {
        Err(Errno::Inval)
    } else {
        Ok(())
    }
}

fn word_count(nbits: usize) -> usize {
    bits_to_longs(nbits)
}

fn masked_word(words: &[Word], nbits: usize, index: usize) -> Word {
    let value = words[index];
    if index + 1 == word_count(nbits) {
        value & last_word_mask(nbits)
    } else {
        value
    }
}

impl<'a> Bitmap<'a> {
    /// Wrap `words` as a bitmap of `nbits` bits.
    pub fn new(words: &'a [Word], nbits: usize) -> Result<Self, Errno> {
        require_words(words.len(), nbits)?;
        Ok(Self { words, nbits })
    }

    /// Number of valid bits.
    #[must_use]
    pub const fn nbits(&self) -> usize {
        self.nbits
    }

    /// Linux `test_bit`. Out-of-range bits are unset.
    #[must_use]
    pub fn test_bit(&self, bit: usize) -> bool {
        if bit >= self.nbits {
            return false;
        }
        (self.words[bit_word(bit)] & bit_mask(bit)) != 0
    }

    /// Linux `bitmap_weight`.
    #[must_use]
    pub fn weight(&self) -> u32 {
        let mut total = 0u32;
        for index in 0..word_count(self.nbits) {
            total += masked_word(self.words, self.nbits, index).count_ones();
        }
        total
    }

    /// Linux `bitmap_empty`.
    #[must_use]
    pub fn empty(&self) -> bool {
        self.find_first_bit() == self.nbits
    }

    /// Linux `bitmap_full`.
    #[must_use]
    pub fn full(&self) -> bool {
        self.find_first_zero_bit() == self.nbits
    }

    /// Linux `bitmap_equal`.
    pub fn equal(&self, other: &Bitmap<'_>) -> Result<bool, Errno> {
        if self.nbits != other.nbits {
            return Err(Errno::Inval);
        }
        for index in 0..word_count(self.nbits) {
            let left = masked_word(self.words, self.nbits, index);
            let right = masked_word(other.words, other.nbits, index);
            if left != right {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Linux `bitmap_intersects`.
    pub fn intersects(&self, other: &Bitmap<'_>) -> Result<bool, Errno> {
        if self.nbits != other.nbits {
            return Err(Errno::Inval);
        }
        for index in 0..word_count(self.nbits) {
            let left = masked_word(self.words, self.nbits, index);
            let right = masked_word(other.words, other.nbits, index);
            if left & right != 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Linux `bitmap_subset`: true when every set bit in `self` is set in `other`.
    pub fn subset(&self, other: &Bitmap<'_>) -> Result<bool, Errno> {
        if self.nbits != other.nbits {
            return Err(Errno::Inval);
        }
        for index in 0..word_count(self.nbits) {
            let left = masked_word(self.words, self.nbits, index);
            let right = masked_word(other.words, other.nbits, index);
            if left & !right != 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Linux `find_first_bit`. Returns `nbits` when no set bit exists.
    #[must_use]
    pub fn find_first_bit(&self) -> usize {
        find_next_bit(self.words, self.nbits, 0)
    }

    /// Linux `find_next_bit`. Returns `nbits` when no set bit `>= start` exists.
    #[must_use]
    pub fn find_next_bit(&self, start: usize) -> usize {
        find_next_bit(self.words, self.nbits, start)
    }

    /// Linux `find_first_zero_bit`. Returns `nbits` when no zero bit exists.
    #[must_use]
    pub fn find_first_zero_bit(&self) -> usize {
        find_next_zero_bit(self.words, self.nbits, 0)
    }

    /// Linux `find_next_zero_bit`. Returns `nbits` when no zero bit `>= start` exists.
    #[must_use]
    pub fn find_next_zero_bit(&self, start: usize) -> usize {
        find_next_zero_bit(self.words, self.nbits, start)
    }

    /// Linux `find_last_bit`. Returns `nbits` when no set bit exists.
    #[must_use]
    pub fn find_last_bit(&self) -> usize {
        find_last_bit(self.words, self.nbits)
    }
}

impl<'a> BitmapMut<'a> {
    /// Wrap `words` as a mutable bitmap of `nbits` bits.
    pub fn new(words: &'a mut [Word], nbits: usize) -> Result<Self, Errno> {
        require_words(words.len(), nbits)?;
        Ok(Self { words, nbits })
    }

    /// Number of valid bits.
    #[must_use]
    pub const fn nbits(&self) -> usize {
        self.nbits
    }

    /// Immutable view of the same bitmap.
    #[must_use]
    pub fn as_bitmap(&self) -> Bitmap<'_> {
        Bitmap {
            words: self.words,
            nbits: self.nbits,
        }
    }

    /// Linux `bitmap_zero`. Clears whole words, including don't-care tail bits.
    pub fn zero(&mut self) {
        for word in self.words.iter_mut().take(word_count(self.nbits)) {
            *word = 0;
        }
    }

    /// Linux `bitmap_fill`. Sets whole words, including don't-care tail bits.
    pub fn fill(&mut self) {
        for word in self.words.iter_mut().take(word_count(self.nbits)) {
            *word = !0;
        }
    }

    /// Linux `bitmap_copy`.
    pub fn copy_from(&mut self, src: &Bitmap<'_>) -> Result<(), Errno> {
        if self.nbits != src.nbits {
            return Err(Errno::Inval);
        }
        let n = word_count(self.nbits);
        self.words[..n].copy_from_slice(&src.words[..n]);
        Ok(())
    }

    /// Linux `__set_bit`.
    pub fn set_bit(&mut self, bit: usize) -> Result<(), Errno> {
        if bit >= self.nbits {
            return Err(Errno::Inval);
        }
        self.words[bit_word(bit)] |= bit_mask(bit);
        Ok(())
    }

    /// Linux `__clear_bit`.
    pub fn clear_bit(&mut self, bit: usize) -> Result<(), Errno> {
        if bit >= self.nbits {
            return Err(Errno::Inval);
        }
        self.words[bit_word(bit)] &= !bit_mask(bit);
        Ok(())
    }

    /// Linux `bitmap_set`.
    pub fn set(&mut self, start: usize, len: usize) -> Result<(), Errno> {
        apply_bit_range(self.words, self.nbits, start, len, true)
    }

    /// Linux `bitmap_clear`.
    pub fn clear(&mut self, start: usize, len: usize) -> Result<(), Errno> {
        apply_bit_range(self.words, self.nbits, start, len, false)
    }

    /// Linux `bitmap_parselist`.
    pub fn parselist(&mut self, buf: &[u8]) -> Result<(), Errno> {
        bitmap_parselist(buf, self.words, self.nbits)
    }

    /// Linux `bitmap_parse`.
    pub fn parse(&mut self, buf: &[u8]) -> Result<(), Errno> {
        bitmap_parse(buf, self.words, self.nbits)
    }

    /// Linux `bitmap_and`. Returns whether any bit remains set.
    pub fn and(&mut self, left: &Bitmap<'_>, right: &Bitmap<'_>) -> Result<bool, Errno> {
        self.combine(left, right, |a, b| a & b, true)
    }

    /// Linux `bitmap_or`.
    pub fn or(&mut self, left: &Bitmap<'_>, right: &Bitmap<'_>) -> Result<(), Errno> {
        self.combine(left, right, |a, b| a | b, false).map(|_| ())
    }

    /// Linux `bitmap_xor`.
    pub fn xor(&mut self, left: &Bitmap<'_>, right: &Bitmap<'_>) -> Result<(), Errno> {
        self.combine(left, right, |a, b| a ^ b, false).map(|_| ())
    }

    /// Linux `bitmap_andnot`. Returns whether any bit remains set.
    pub fn andnot(&mut self, left: &Bitmap<'_>, right: &Bitmap<'_>) -> Result<bool, Errno> {
        self.combine(left, right, |a, b| a & !b, true)
    }

    /// Linux `bitmap_complement`. Complements whole words, including don't-care tails.
    pub fn complement(&mut self, src: &Bitmap<'_>) -> Result<(), Errno> {
        if self.nbits != src.nbits {
            return Err(Errno::Inval);
        }
        for index in 0..word_count(self.nbits) {
            self.words[index] = !src.words[index];
        }
        Ok(())
    }

    /// Linux `bitmap_shift_left`.
    pub fn shift_left(&mut self, src: &Bitmap<'_>, shift: usize) -> Result<(), Errno> {
        shift_left(self, src, shift)
    }

    /// Linux `bitmap_shift_right`.
    pub fn shift_right(&mut self, src: &Bitmap<'_>, shift: usize) -> Result<(), Errno> {
        shift_right(self, src, shift)
    }

    /// Linux `bitmap_find_next_zero_area`. Returns `>= nbits` when none is found.
    #[must_use]
    pub fn find_next_zero_area(&self, start: usize, nr: usize, align_mask_bits: usize) -> usize {
        find_next_zero_area_off(self.words, self.nbits, start, nr, align_mask_bits, 0)
    }

    fn combine(
        &mut self,
        left: &Bitmap<'_>,
        right: &Bitmap<'_>,
        op: fn(Word, Word) -> Word,
        mask_last: bool,
    ) -> Result<bool, Errno> {
        if self.nbits != left.nbits || self.nbits != right.nbits {
            return Err(Errno::Inval);
        }
        let nwords = word_count(self.nbits);
        let mut any = false;
        for index in 0..nwords {
            let mut value = op(left.words[index], right.words[index]);
            if mask_last && index + 1 == nwords {
                value &= last_word_mask(self.nbits);
            }
            self.words[index] = value;
            any |= masked_word(self.words, self.nbits, index) != 0;
        }
        Ok(any)
    }
}

fn apply_bit_range(
    words: &mut [Word],
    nbits: usize,
    start: usize,
    len: usize,
    set: bool,
) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    let end = start.checked_add(len).ok_or(Errno::Inval)?;
    if end > nbits {
        return Err(Errno::Inval);
    }
    let mut remaining = len;
    let mut index = bit_word(start);
    let mut bits_this_word = BITS_PER_LONG - (start % BITS_PER_LONG);
    let mut mask = first_word_mask(start);
    while remaining >= bits_this_word {
        if set {
            words[index] |= mask;
        } else {
            words[index] &= !mask;
        }
        remaining -= bits_this_word;
        bits_this_word = BITS_PER_LONG;
        mask = !0;
        index += 1;
    }
    if remaining > 0 {
        mask &= last_word_mask(end);
        if set {
            words[index] |= mask;
        } else {
            words[index] &= !mask;
        }
    }
    Ok(())
}

fn find_next_bit(words: &[Word], nbits: usize, start: usize) -> usize {
    find_next(words, nbits, start, false)
}

fn find_next_zero_bit(words: &[Word], nbits: usize, start: usize) -> usize {
    find_next(words, nbits, start, true)
}

fn find_next(words: &[Word], nbits: usize, start: usize, invert: bool) -> usize {
    if start >= nbits {
        return nbits;
    }
    let mut index = bit_word(start);
    let mut mask = first_word_mask(start);
    loop {
        let mut value = words[index];
        if invert {
            value = !value;
        }
        if index + 1 == word_count(nbits) {
            value &= last_word_mask(nbits);
        }
        let tmp = value & mask;
        if tmp != 0 {
            let bit = index * BITS_PER_LONG + tmp.trailing_zeros() as usize;
            return bit.min(nbits);
        }
        index += 1;
        if index * BITS_PER_LONG >= nbits {
            return nbits;
        }
        mask = !0;
    }
}

fn find_last_bit(words: &[Word], nbits: usize) -> usize {
    if nbits == 0 {
        return 0;
    }
    let mut index = word_count(nbits);
    while index > 0 {
        index -= 1;
        let value = masked_word(words, nbits, index);
        if value != 0 {
            let bit = index * BITS_PER_LONG + (BITS_PER_LONG - 1 - value.leading_zeros() as usize);
            return bit.min(nbits.saturating_sub(1));
        }
    }
    nbits
}

fn shift_left(dst: &mut BitmapMut<'_>, src: &Bitmap<'_>, shift: usize) -> Result<(), Errno> {
    if dst.nbits != src.nbits {
        return Err(Errno::Inval);
    }
    let nbits = dst.nbits;
    let nwords = word_count(nbits);
    if shift >= nbits {
        dst.zero();
        return Ok(());
    }
    let off = shift / BITS_PER_LONG;
    let rem = shift % BITS_PER_LONG;
    let mut k = nwords as isize - off as isize - 1;
    while k >= 0 {
        let src_index = k as usize;
        let lower = if rem != 0 && src_index > 0 {
            src.words[src_index - 1] >> (BITS_PER_LONG - rem)
        } else {
            0
        };
        let upper = src.words[src_index] << rem;
        dst.words[src_index + off] = lower | upper;
        k -= 1;
    }
    for word in dst.words.iter_mut().take(off) {
        *word = 0;
    }
    Ok(())
}

fn shift_right(dst: &mut BitmapMut<'_>, src: &Bitmap<'_>, shift: usize) -> Result<(), Errno> {
    if dst.nbits != src.nbits {
        return Err(Errno::Inval);
    }
    let nbits = dst.nbits;
    let nwords = word_count(nbits);
    if shift >= nbits {
        dst.zero();
        return Ok(());
    }
    let off = shift / BITS_PER_LONG;
    let rem = shift % BITS_PER_LONG;
    let mask = last_word_mask(nbits);
    for k in 0..nwords.saturating_sub(off) {
        let mut upper = 0;
        if rem != 0 && off + k + 1 < nwords {
            upper = src.words[off + k + 1];
            if off + k + 1 == nwords - 1 {
                upper &= mask;
            }
            upper <<= BITS_PER_LONG - rem;
        }
        let mut lower = src.words[off + k];
        if off + k == nwords - 1 {
            lower &= mask;
        }
        lower >>= rem;
        dst.words[k] = lower | upper;
    }
    if off > 0 {
        for word in dst.words.iter_mut().skip(nwords - off).take(off) {
            *word = 0;
        }
    }
    Ok(())
}

fn find_next_zero_area_off(
    words: &[Word],
    nbits: usize,
    mut start: usize,
    nr: usize,
    align_mask_bits: usize,
    align_offset: usize,
) -> usize {
    if nr == 0 {
        return start.min(nbits);
    }
    while start < nbits {
        start = find_next_zero_bit(words, nbits, start);
        if start >= nbits {
            break;
        }
        start = align_mask(start + align_offset, align_mask_bits).saturating_sub(align_offset);
        let end = start.saturating_add(nr);
        if end > nbits {
            break;
        }
        let off = start & !(BITS_PER_LONG - 1);
        let last = find_last_bit_in_range(words, off, end);
        if last >= end || last < start {
            return start;
        }
        start = last;
    }
    nbits
}

fn find_last_bit_in_range(words: &[Word], off: usize, end: usize) -> usize {
    if end <= off {
        return end;
    }
    let span = end - off;
    let slice_start = bit_word(off);
    let found = find_last_bit(&words[slice_start..], span);
    if found == span { end } else { found + off }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits(words: &mut [Word], nbits: usize) -> BitmapMut<'_> {
        BitmapMut::new(words, nbits).expect("slice covers nbits")
    }

    #[test]
    fn short_slice_is_einval() {
        let words = [0u64; 1];
        assert_eq!(Bitmap::new(&words, 65).unwrap_err(), Errno::Inval);
    }

    #[test]
    fn set_clear_weight_and_tail_dont_care() {
        let mut words = [!0u64, !0u64];
        {
            let mut map = bits(&mut words, 70);
            map.zero();
            map.set(0, 3).unwrap();
            map.set_bit(69).unwrap();
            assert_eq!(map.as_bitmap().weight(), 4);
        }
        // Bit 74 is past nbits=70, so it must not change weight.
        words[1] |= 1u64 << 10;
        assert_eq!(Bitmap::new(&words, 70).unwrap().weight(), 4);
        {
            let mut map = bits(&mut words, 70);
            map.clear(0, 3).unwrap();
            assert_eq!(map.as_bitmap().weight(), 1);
            assert!(map.as_bitmap().test_bit(69));
        }
        words[1] |= 1u64 << 11;
        assert_eq!(Bitmap::new(&words, 70).unwrap().weight(), 1);
    }

    #[test]
    fn equal_ignores_last_word_garbage() {
        let left = [0b101u64, 0b11 | (1u64 << 20)];
        let right = [0b101u64, 0b11 | (1u64 << 40)];
        let a = Bitmap::new(&left, 66).unwrap();
        let b = Bitmap::new(&right, 66).unwrap();
        assert!(a.equal(&b).unwrap());
        assert!(a.subset(&b).unwrap());
        assert!(a.intersects(&b).unwrap());
    }

    #[test]
    fn and_or_xor_andnot() {
        let left_words = [0b1100u64];
        let right_words = [0b1010u64];
        let left = Bitmap::new(&left_words, 4).unwrap();
        let right = Bitmap::new(&right_words, 4).unwrap();
        let mut out = [0u64; 1];
        {
            let mut dst = bits(&mut out, 4);
            assert!(dst.and(&left, &right).unwrap());
        }
        assert_eq!(out[0] & 0b1111, 0b1000);
        {
            let mut dst = bits(&mut out, 4);
            dst.or(&left, &right).unwrap();
        }
        assert_eq!(out[0] & 0b1111, 0b1110);
        {
            let mut dst = bits(&mut out, 4);
            dst.xor(&left, &right).unwrap();
        }
        assert_eq!(out[0] & 0b1111, 0b0110);
        {
            let mut dst = bits(&mut out, 4);
            assert!(dst.andnot(&left, &right).unwrap());
        }
        assert_eq!(out[0] & 0b1111, 0b0100);
    }

    #[test]
    fn find_bits_cross_word_boundary() {
        let mut words = [0u64, 0u64];
        let mut map = bits(&mut words, 80);
        map.set_bit(63).unwrap();
        map.set_bit(64).unwrap();
        map.set_bit(79).unwrap();
        let view = map.as_bitmap();
        assert_eq!(view.find_first_bit(), 63);
        assert_eq!(view.find_next_bit(64), 64);
        assert_eq!(view.find_next_bit(65), 79);
        assert_eq!(view.find_last_bit(), 79);
        assert_eq!(view.find_first_zero_bit(), 0);
        assert_eq!(view.find_next_zero_bit(63), 65);
        assert!(!view.empty());
        assert!(!view.full());
    }

    #[test]
    fn shift_left_and_right() {
        let mut src_words = [0u64, 0u64];
        {
            let mut src = bits(&mut src_words, 80);
            src.set_bit(0).unwrap();
            src.set_bit(63).unwrap();
            src.set_bit(64).unwrap();
        }
        let src = Bitmap::new(&src_words, 80).unwrap();
        let mut left_words = [0u64, 0u64];
        bits(&mut left_words, 80).shift_left(&src, 1).unwrap();
        let left = Bitmap::new(&left_words, 80).unwrap();
        assert!(left.test_bit(1));
        assert!(left.test_bit(64));
        assert!(left.test_bit(65));
        assert!(!left.test_bit(0));

        let mut right_words = [0u64, 0u64];
        bits(&mut right_words, 80).shift_right(&src, 1).unwrap();
        let right = Bitmap::new(&right_words, 80).unwrap();
        assert!(right.test_bit(62));
        assert!(right.test_bit(63));
        assert!(!right.test_bit(64));
        assert!(!right.test_bit(0));
    }

    #[test]
    fn find_next_zero_area_aligns() {
        let mut words = [0u64; 2];
        let mut map = bits(&mut words, 128);
        map.set_bit(0).unwrap();
        map.set_bit(3).unwrap();
        // First aligned 2-bit hole at offset 4 when align_mask is 3 (align 4).
        assert_eq!(map.find_next_zero_area(0, 2, 3), 4);
        map.fill();
        map.clear(10, 5).unwrap();
        assert_eq!(map.find_next_zero_area(0, 4, 0), 10);
        assert_eq!(map.find_next_zero_area(0, 6, 0), 128);
    }

    #[test]
    fn empty_and_full() {
        let mut words = [0u64; 1];
        {
            let mut map = bits(&mut words, 7);
            assert!(map.as_bitmap().empty());
            map.fill();
            assert!(map.as_bitmap().full());
            map.clear_bit(6).unwrap();
            assert!(!map.as_bitmap().full());
            map.fill();
        }
        // Don't-care high bits must not make a 7-bit map look non-full.
        words[0] |= !last_word_mask(7);
        assert!(Bitmap::new(&words, 7).unwrap().full());
    }

    #[test]
    fn parselist_sets_ranges_and_patterns() {
        let mut words = [0u64; 2];
        {
            let mut map = bits(&mut words, 32);
            map.parselist(b"0-15\0").unwrap();
            assert!(map.as_bitmap().test_bit(0));
            assert!(map.as_bitmap().test_bit(15));
            assert!(!map.as_bitmap().test_bit(16));
        }
        {
            let mut map = bits(&mut words, 32);
            map.parselist(b"0-31:1/2\0").unwrap();
            assert!(map.as_bitmap().test_bit(0));
            assert!(!map.as_bitmap().test_bit(1));
            assert!(map.as_bitmap().test_bit(2));
        }
        {
            let mut map = bits(&mut words, 32);
            map.parselist(b"all\0").unwrap();
            assert!(map.as_bitmap().full());
        }
        {
            let mut map = bits(&mut words, 32);
            map.parselist(b"N-N\0").unwrap();
            assert!(map.as_bitmap().test_bit(31));
            assert!(!map.as_bitmap().test_bit(30));
        }
        {
            let mut map = bits(&mut words, 8);
            map.parselist(b"\n").unwrap();
            assert!(map.as_bitmap().empty());
            map.parselist(b"0-3\n5\0").unwrap();
            assert_eq!(map.as_bitmap().weight(), 4);
            assert!(map.as_bitmap().test_bit(3));
            assert!(!map.as_bitmap().test_bit(5));
            map.parselist(b"1,2\ngarbage\0").unwrap();
            assert_eq!(map.as_bitmap().weight(), 2);
            assert!(map.as_bitmap().test_bit(1));
            assert!(map.as_bitmap().test_bit(2));
            map.parselist(b" , \n7\0").unwrap();
            assert!(map.as_bitmap().empty());
            assert_eq!(map.parselist(b"8-8\0").unwrap_err(), Errno::Range);
            assert_eq!(map.parselist(b"10-1\0").unwrap_err(), Errno::Inval);
            assert_eq!(map.parselist(b"alll\0").unwrap_err(), Errno::Inval);
            assert_eq!(
                map.parselist(b"0-98765432123456789:10/1\0").unwrap_err(),
                Errno::Overflow
            );
        }
    }

    #[test]
    fn parse_reads_hex_chunks_from_the_right() {
        let mut words = [0xffff_ffff_ffff_ffffu64; 2];
        {
            let mut map = bits(&mut words, 32);
            map.parse(b"deadbeef\0").unwrap();
            assert_eq!(words[0] & 0xffff_ffff, 0xdead_beef);
        }
        {
            let mut map = bits(&mut words, 33);
            map.parse(b"1,0\0").unwrap();
            assert!(map.as_bitmap().test_bit(32));
            assert!(!map.as_bitmap().test_bit(0));
            assert_eq!(map.parse(b"3,0\0").unwrap_err(), Errno::Overflow);
        }
        {
            let mut map = bits(&mut words, 96);
            map.parse(b"deadbeef,1,0\0").unwrap();
            assert_eq!(words[0], 0x0000_0001_0000_0000);
            assert_eq!(words[1] & 0xffff_ffff, 0xdead_beef);
        }
        {
            let mut map = bits(&mut words, 32);
            map.parse(b"\0").unwrap();
            assert!(map.as_bitmap().empty());
            assert_eq!(map.parse(b"0x1\0").unwrap_err(), Errno::Inval);
            assert_eq!(map.parse(b"123badf00d\0").unwrap_err(), Errno::Overflow);
        }
    }
}
