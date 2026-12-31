//! Deterministic, zero-allocation Linux `auxdisplay` (HD44780 / character LCD)
//! cursor and framebuffer model.
//!
//! Provides a fixed-size `CharLcd<ROWS, COLS>` supporting `clear`, `home`,
//! bounds-checked `set_cursor`, newline/carriage-return and wraparound
//! `write_byte`/`write_str`, cell/row inspection, and deterministic FNV-1a
//! state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Fixed-size character LCD (HD44780-style) cursor and framebuffer model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CharLcd<const ROWS: usize, const COLS: usize> {
    buf: [[u8; COLS]; ROWS],
    row: usize,
    col: usize,
}

impl<const ROWS: usize, const COLS: usize> Default for CharLcd<ROWS, COLS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const ROWS: usize, const COLS: usize> CharLcd<ROWS, COLS> {
    /// Creates a space-filled LCD framebuffer with the cursor at `(0, 0)`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [[b' '; COLS]; ROWS],
            row: 0,
            col: 0,
        }
    }

    /// Clears all cells to ASCII space (`0x20`) and moves the cursor to `(0, 0)`.
    pub fn clear(&mut self) {
        for r in &mut self.buf {
            r.fill(b' ');
        }
        self.home();
    }

    /// Moves the cursor to `(0, 0)` without modifying display contents.
    pub const fn home(&mut self) {
        self.row = 0;
        self.col = 0;
    }

    /// Returns the current cursor position `(row, col)`.
    #[must_use]
    pub const fn cursor(&self) -> (usize, usize) {
        (self.row, self.col)
    }

    /// Sets the cursor position, returning `Errno::Erange` if out of bounds.
    pub fn set_cursor(&mut self, row: usize, col: usize) -> Result<(), Errno> {
        if row >= ROWS || col >= COLS {
            return Err(Errno::Erange);
        }
        self.row = row;
        self.col = col;
        Ok(())
    }

    fn advance_row(&mut self) {
        if ROWS == 0 {
            self.row = 0;
            return;
        }
        self.row = match self.row.checked_add(1) {
            Some(next) if next < ROWS => next,
            _ => 0,
        };
    }

    /// Writes a single byte at the cursor, handling `\r`, `\n`, and wrapping
    /// across columns and rows.
    pub fn write_byte(&mut self, b: u8) {
        if ROWS == 0 || COLS == 0 {
            return;
        }
        match b {
            b'\r' => {
                self.col = 0;
            }
            b'\n' => {
                self.col = 0;
                self.advance_row();
            }
            ch => {
                if let Some(cell) = self.buf.get_mut(self.row).and_then(|r| r.get_mut(self.col)) {
                    *cell = ch;
                }
                match self.col.checked_add(1) {
                    Some(next) if next < COLS => {
                        self.col = next;
                    }
                    _ => {
                        self.col = 0;
                        self.advance_row();
                    }
                }
            }
        }
    }

    /// Writes all bytes of `s` sequentially via [`Self::write_byte`].
    pub fn write_str(&mut self, s: &str) {
        for b in s.bytes() {
            self.write_byte(b);
        }
    }

    /// Returns the byte stored at `(row, col)`, or `Errno::Erange` if out of bounds.
    pub fn cell(&self, row: usize, col: usize) -> Result<u8, Errno> {
        self.buf
            .get(row)
            .and_then(|r| r.get(col))
            .copied()
            .ok_or(Errno::Erange)
    }

    /// Returns the slice of bytes for `row`, or `Errno::Erange` if out of bounds.
    pub fn row_bytes(&self, row: usize) -> Result<&[u8], Errno> {
        self.buf
            .get(row)
            .map(|r| r.as_slice())
            .ok_or(Errno::Erange)
    }

    /// Deterministic 64-bit FNV-1a hash of cursor coordinates and display contents.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &(self.row as u64).to_le_bytes());
        h = fnv1a_update(h, &(self.col as u64).to_le_bytes());
        for r in &self.buf {
            h = fnv1a_update(h, r);
        }
        h
    }
}
