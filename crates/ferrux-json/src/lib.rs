//! Deterministic, zero-allocation RFC 8259 JSON tokenizer and structural validator.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// FNV-1a 64-bit offset basis.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a 64-bit prime.
const FNV_PRIME: u64 = 0x0100_0000_01b3;

/// Maximum container nesting depth supported by the fixed-size stack in [`validate_json`].
pub const MAX_SUPPORTED_DEPTH: usize = 1024;

/// A single zero-copy JSON token yielded by [`JsonLexer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonToken<'a> {
    /// `{`
    LBrace,
    /// `}`
    RBrace,
    /// `[`
    LBracket,
    /// `]`
    RBracket,
    /// `:`
    Colon,
    /// `,`
    Comma,
    /// Raw unescaped slice inside double quotes (excluding delimiters), with escapes validated.
    String(&'a [u8]),
    /// Raw slice matching the RFC 8259 number grammar.
    Number(&'a [u8]),
    /// Boolean literal (`true` or `false`).
    Bool(bool),
    /// `null` literal.
    Null,
}

impl JsonToken<'_> {
    /// Computes a deterministic 64-bit FNV-1a hash of this token.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        match *self {
            Self::LBrace => fnv_byte(&mut h, 0x01),
            Self::RBrace => fnv_byte(&mut h, 0x02),
            Self::LBracket => fnv_byte(&mut h, 0x03),
            Self::RBracket => fnv_byte(&mut h, 0x04),
            Self::Colon => fnv_byte(&mut h, 0x05),
            Self::Comma => fnv_byte(&mut h, 0x06),
            Self::String(bytes) => {
                fnv_byte(&mut h, 0x07);
                fnv_bytes(&mut h, &(bytes.len() as u64).to_le_bytes());
                fnv_bytes(&mut h, bytes);
            }
            Self::Number(bytes) => {
                fnv_byte(&mut h, 0x08);
                fnv_bytes(&mut h, &(bytes.len() as u64).to_le_bytes());
                fnv_bytes(&mut h, bytes);
            }
            Self::Bool(v) => {
                fnv_byte(&mut h, 0x09);
                fnv_byte(&mut h, u8::from(v));
            }
            Self::Null => fnv_byte(&mut h, 0x0a),
        }
        h
    }
}

/// Zero-copy RFC 8259 JSON lexer over a byte slice.
#[derive(Debug, Clone, Copy)]
pub struct JsonLexer<'a> {
    input: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> JsonLexer<'a> {
    /// Creates a new lexer starting at the beginning of `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            done: false,
        }
    }

    /// Returns the current byte offset within the input slice.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Computes a deterministic 64-bit FNV-1a hash of the lexer state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        fnv_bytes(&mut h, &(self.pos as u64).to_le_bytes());
        fnv_byte(&mut h, u8::from(self.done));
        let remaining = self.input.get(self.pos..).unwrap_or(&[]);
        fnv_bytes(&mut h, &(remaining.len() as u64).to_le_bytes());
        fnv_bytes(&mut h, remaining);
        h
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_whitespace(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn fail(&mut self) -> Result<JsonToken<'a>, Errno> {
        self.done = true;
        Err(Errno::Einval)
    }

    fn scan_string(&mut self) -> Result<JsonToken<'a>, Errno> {
        let start = self.pos;
        while let Some(b) = self.bump() {
            match b {
                b'"' => {
                    let end = self.pos.saturating_sub(1);
                    let Some(slice) = self.input.get(start..end) else {
                        return self.fail();
                    };
                    return Ok(JsonToken::String(slice));
                }
                b'\\' => {
                    let Some(esc) = self.bump() else {
                        return self.fail();
                    };
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            for _ in 0..4 {
                                let Some(hex) = self.bump() else {
                                    return self.fail();
                                };
                                if !hex.is_ascii_hexdigit() {
                                    return self.fail();
                                }
                            }
                        }
                        _ => return self.fail(),
                    }
                }
                0x00..=0x1f => return self.fail(),
                _ => {}
            }
        }
        self.fail()
    }

    fn scan_number(&mut self, first: u8) -> Result<JsonToken<'a>, Errno> {
        let start = self.pos.saturating_sub(1);

        let lead = if first == b'-' {
            let Some(next) = self.bump() else {
                return self.fail();
            };
            if !next.is_ascii_digit() {
                return self.fail();
            }
            next
        } else {
            first
        };

        if lead == b'0' {
            if let Some(next) = self.peek()
                && next.is_ascii_digit()
            {
                return self.fail();
            }
        } else {
            while let Some(next) = self.peek() {
                if next.is_ascii_digit() {
                    self.pos = self.pos.saturating_add(1);
                } else {
                    break;
                }
            }
        }

        if self.peek() == Some(b'.') {
            self.pos = self.pos.saturating_add(1);
            let mut frac_digits: usize = 0;
            while let Some(next) = self.peek() {
                if next.is_ascii_digit() {
                    self.pos = self.pos.saturating_add(1);
                    frac_digits = frac_digits.saturating_add(1);
                } else {
                    break;
                }
            }
            if frac_digits == 0 {
                return self.fail();
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos = self.pos.saturating_add(1);
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos = self.pos.saturating_add(1);
            }
            let mut exp_digits: usize = 0;
            while let Some(next) = self.peek() {
                if next.is_ascii_digit() {
                    self.pos = self.pos.saturating_add(1);
                    exp_digits = exp_digits.saturating_add(1);
                } else {
                    break;
                }
            }
            if exp_digits == 0 {
                return self.fail();
            }
        }

        let Some(slice) = self.input.get(start..self.pos) else {
            return self.fail();
        };
        Ok(JsonToken::Number(slice))
    }

    fn match_literal(&mut self, tail: &[u8], token: JsonToken<'a>) -> Result<JsonToken<'a>, Errno> {
        let Some(end) = self.pos.checked_add(tail.len()) else {
            return self.fail();
        };
        let Some(slice) = self.input.get(self.pos..end) else {
            return self.fail();
        };
        if slice == tail {
            self.pos = end;
            Ok(token)
        } else {
            self.fail()
        }
    }
}

impl<'a> Iterator for JsonLexer<'a> {
    type Item = Result<JsonToken<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        self.skip_whitespace();
        let b = self.bump()?;
        let res = match b {
            b'{' => Ok(JsonToken::LBrace),
            b'}' => Ok(JsonToken::RBrace),
            b'[' => Ok(JsonToken::LBracket),
            b']' => Ok(JsonToken::RBracket),
            b':' => Ok(JsonToken::Colon),
            b',' => Ok(JsonToken::Comma),
            b'"' => self.scan_string(),
            b'-' | b'0'..=b'9' => self.scan_number(b),
            b't' => self.match_literal(b"rue", JsonToken::Bool(true)),
            b'f' => self.match_literal(b"alse", JsonToken::Bool(false)),
            b'n' => self.match_literal(b"ull", JsonToken::Null),
            _ => self.fail(),
        };
        Some(res)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    Array,
    Object,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    ArrayStart,
    ArrayAfterComma,
    ObjectStart,
    ObjectAfterComma,
    ObjectAfterKey,
    AfterValue,
}

/// Compact zero-allocation bitstack storing up to [`MAX_SUPPORTED_DEPTH`] container kinds.
#[derive(Debug, Clone, Copy)]
struct ContainerStack {
    words: [u64; MAX_SUPPORTED_DEPTH / 64],
    depth: usize,
}

impl ContainerStack {
    const fn new() -> Self {
        Self {
            words: [0; MAX_SUPPORTED_DEPTH / 64],
            depth: 0,
        }
    }

    const fn depth(&self) -> usize {
        self.depth
    }

    fn push(&mut self, kind: Container, max_depth: usize) -> Result<(), Errno> {
        if self.depth >= max_depth {
            return Err(Errno::Eoverflow);
        }
        let word_idx = self.depth / 64;
        let bit_idx = self.depth % 64;
        let Some(word) = self.words.get_mut(word_idx) else {
            return Err(Errno::Eoverflow);
        };
        let mask = 1u64 << bit_idx;
        match kind {
            Container::Array => *word &= !mask,
            Container::Object => *word |= mask,
        }
        self.depth = self.depth.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    fn peek(&self) -> Option<Container> {
        let top = self.depth.checked_sub(1)?;
        let word = self.words.get(top / 64)?;
        let mask = 1u64 << (top % 64);
        if (*word & mask) != 0 {
            Some(Container::Object)
        } else {
            Some(Container::Array)
        }
    }

    fn pop(&mut self, expected: Container) -> Result<(), Errno> {
        if self.peek() != Some(expected) {
            return Err(Errno::Einval);
        }
        self.depth = self.depth.checked_sub(1).ok_or(Errno::Einval)?;
        Ok(())
    }
}

/// Validates RFC 8259 JSON structure without heap allocation.
///
/// Enforces balanced containers, exact object `"key": value` pairs, no trailing commas,
/// and container nesting depth at most `max_depth` (up to [`MAX_SUPPORTED_DEPTH`]).
pub fn validate_json(input: &[u8], max_depth: usize) -> Result<(), Errno> {
    if max_depth > MAX_SUPPORTED_DEPTH {
        return Err(Errno::E2big);
    }

    let mut stack = ContainerStack::new();
    let mut state = State::Start;

    for token_res in JsonLexer::new(input) {
        let token = token_res?;
        match state {
            State::Start | State::ArrayStart | State::ArrayAfterComma => match token {
                JsonToken::LBrace => {
                    stack.push(Container::Object, max_depth)?;
                    state = State::ObjectStart;
                }
                JsonToken::LBracket => {
                    stack.push(Container::Array, max_depth)?;
                    state = State::ArrayStart;
                }
                JsonToken::RBracket if state == State::ArrayStart => {
                    stack.pop(Container::Array)?;
                    state = State::AfterValue;
                }
                JsonToken::String(_)
                | JsonToken::Number(_)
                | JsonToken::Bool(_)
                | JsonToken::Null => {
                    state = State::AfterValue;
                }
                _ => return Err(Errno::Einval),
            },
            State::ObjectStart => match token {
                JsonToken::RBrace => {
                    stack.pop(Container::Object)?;
                    state = State::AfterValue;
                }
                JsonToken::String(_) => {
                    state = State::ObjectAfterKey;
                }
                _ => return Err(Errno::Einval),
            },
            State::ObjectAfterComma => match token {
                JsonToken::String(_) => {
                    state = State::ObjectAfterKey;
                }
                _ => return Err(Errno::Einval),
            },
            State::ObjectAfterKey => match token {
                JsonToken::Colon => {
                    state = State::ArrayAfterComma;
                }
                _ => return Err(Errno::Einval),
            },
            State::AfterValue => match token {
                JsonToken::Comma => match stack.peek() {
                    Some(Container::Array) => state = State::ArrayAfterComma,
                    Some(Container::Object) => state = State::ObjectAfterComma,
                    None => return Err(Errno::Einval),
                },
                JsonToken::RBracket => {
                    stack.pop(Container::Array)?;
                    state = State::AfterValue;
                }
                JsonToken::RBrace => {
                    stack.pop(Container::Object)?;
                    state = State::AfterValue;
                }
                _ => return Err(Errno::Einval),
            },
        }
    }

    if state == State::AfterValue && stack.depth() == 0 {
        Ok(())
    } else {
        Err(Errno::Einval)
    }
}

/// Computes a deterministic 64-bit FNV-1a hash over the token stream of `input`.
pub fn hash_state(input: &[u8]) -> Result<u64, Errno> {
    let mut h = FNV_OFFSET_BASIS;
    for token_res in JsonLexer::new(input) {
        let token = token_res?;
        fnv_bytes(&mut h, &token.hash_state().to_le_bytes());
    }
    Ok(h)
}

#[inline]
fn fnv_byte(hash: &mut u64, byte: u8) {
    *hash ^= u64::from(byte);
    *hash = hash.wrapping_mul(FNV_PRIME);
}

#[inline]
fn fnv_bytes(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        fnv_byte(hash, b);
    }
}