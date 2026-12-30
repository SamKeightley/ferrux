//! Deterministic, zero-allocation SD/MMC command framing and card state machine.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - [`MmcCommand`]: 48-bit (6-byte) SD/MMC command encoder/decoder with [`crc7`]
//!   computation and strict start-bit, end-bit, and CRC verification.
//! - [`CardState`] and [`MmcCard`]: deterministic command transition rules for
//!   `CMD0`, `CMD2`, `CMD3`, `CMD7`, `CMD8`, `CMD17`, and `CMD24`.
//! - Deterministic [`MmcCard::hash_state`] helper using [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Byte length of an SD/MMC 48-bit command frame.
pub const MMC_CMD_LEN: usize = 6;
/// Maximum 6-bit SD/MMC command index.
pub const MMC_MAX_CMD_INDEX: u8 = 63;

/// `CMD0`: Reset card to `Idle`.
pub const CMD_GO_IDLE_STATE: u8 = 0;
/// `CMD2`: All cards send CID (`Ready` -> `Ident`).
pub const CMD_ALL_SEND_CID: u8 = 2;
/// `CMD3`: Publish/send relative card address (`Ident`/`Stby` -> `Stby`).
pub const CMD_SEND_RELATIVE_ADDR: u8 = 3;
/// `CMD7`: Select/deselect card (`Stby` <-> `Tran`).
pub const CMD_SELECT_CARD: u8 = 7;
/// `CMD8`: Send interface condition (valid in `Idle`).
pub const CMD_SEND_IF_COND: u8 = 8;
/// `CMD17`: Read single block (valid only in `Tran`).
pub const CMD_READ_SINGLE_BLOCK: u8 = 17;
/// `CMD24`: Write single block (valid only in `Tran`).
pub const CMD_WRITE_SINGLE_BLOCK: u8 = 24;

/// Computes the 7-bit SD/MMC CRC-7 (`x^7 + x^3 + 1`, polynomial `0x09`) over `data`.
#[must_use]
pub fn crc7(data: &[u8]) -> u8 {
    let mut crc: u8 = 0;
    for &byte in data {
        let mut b = byte;
        for _ in 0..8 {
            crc <<= 1;
            if ((b ^ crc) & 0x80) != 0 {
                crc ^= 0x09;
            }
            b <<= 1;
        }
    }
    crc & 0x7F
}

/// 48-bit (6-byte) SD/MMC command frame.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct MmcCommand {
    /// 6-bit command index (`0..=63`).
    pub index: u8,
    /// 32-bit big-endian command argument.
    pub arg: u32,
    /// Transmission bit (`true` = host-to-card, `false` = card-to-host).
    pub transmission: bool,
}

impl MmcCommand {
    /// Constructs a validated host-to-card command.
    pub fn host(index: u8, arg: u32) -> Result<Self, Errno> {
        if index > MMC_MAX_CMD_INDEX {
            return Err(Errno::Einval);
        }
        Ok(Self {
            index,
            arg,
            transmission: true,
        })
    }

    /// Encodes the command into the first 6 bytes of `dst` with CRC-7 and end bit.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, Errno> {
        if self.index > MMC_MAX_CMD_INDEX {
            return Err(Errno::Einval);
        }
        if dst.len() < MMC_CMD_LEN {
            return Err(Errno::Enospc);
        }
        let mut frame = [0u8; MMC_CMD_LEN];
        if let Some(b0) = frame.get_mut(0) {
            *b0 = (u8::from(self.transmission) << 6) | (self.index & 0x3F);
        }
        if let Some(arg_dst) = frame.get_mut(1..5) {
            arg_dst.copy_from_slice(&self.arg.to_be_bytes());
        }
        let crc = match frame.get(..5) {
            Some(prefix) => crc7(prefix),
            None => return Err(Errno::Einval),
        };
        if let Some(b5) = frame.get_mut(5) {
            *b5 = (crc << 1) | 0x01;
        }
        if let Some(out) = dst.get_mut(..MMC_CMD_LEN) {
            out.copy_from_slice(&frame);
        }
        Ok(MMC_CMD_LEN)
    }

    /// Decodes a 6-byte command frame, rejecting bad start/end bits (`EINVAL`) or CRC mismatch (`EIO`).
    pub fn decode(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < MMC_CMD_LEN {
            return Err(Errno::Einval);
        }
        let b0 = *src.first().ok_or(Errno::Einval)?;
        let b5 = *src.get(5).ok_or(Errno::Einval)?;
        // Start bit (bit 7 of byte 0) must be 0; end bit (bit 0 of byte 5) must be 1.
        if (b0 & 0x80) != 0 || (b5 & 0x01) == 0 {
            return Err(Errno::Einval);
        }
        let prefix = src.get(..5).ok_or(Errno::Einval)?;
        let expected_crc = crc7(prefix);
        let received_crc = b5 >> 1;
        if expected_crc != received_crc {
            return Err(Errno::Eio);
        }
        let arg_slice = src.get(1..5).ok_or(Errno::Einval)?;
        let mut arg_bytes = [0u8; 4];
        arg_bytes.copy_from_slice(arg_slice);
        Ok(Self {
            index: b0 & 0x3F,
            arg: u32::from_be_bytes(arg_bytes),
            transmission: (b0 & 0x40) != 0,
        })
    }
}

/// SD/MMC card operational state.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum CardState {
    Idle,
    Ready,
    Ident,
    Stby,
    Tran,
    Inactive,
}

impl CardState {
    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Ready => 1,
            Self::Ident => 2,
            Self::Stby => 3,
            Self::Tran => 4,
            Self::Inactive => 5,
        }
    }
}

/// Deterministic SD/MMC card state machine.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MmcCard {
    state: CardState,
    rca: u16,
    selected: bool,
    last_cmd: u8,
    last_arg: u32,
}

impl Default for MmcCard {
    fn default() -> Self {
        Self::new()
    }
}

impl MmcCard {
    /// Creates a new card in [`CardState::Idle`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: CardState::Idle,
            rca: 0,
            selected: false,
            last_cmd: 0,
            last_arg: 0,
        }
    }

    #[must_use]
    pub const fn state(&self) -> CardState {
        self.state
    }

    #[must_use]
    pub const fn rca(&self) -> u16 {
        self.rca
    }

    #[must_use]
    pub const fn is_selected(&self) -> bool {
        self.selected
    }

    /// Advances an [`CardState::Idle`] card to [`CardState::Ready`] (e.g. after initialization).
    pub fn set_ready(&mut self) -> Result<(), Errno> {
        if self.state != CardState::Idle {
            return Err(Errno::Einval);
        }
        self.state = CardState::Ready;
        Ok(())
    }

    /// Transitions the card to [`CardState::Inactive`].
    pub fn deactivate(&mut self) {
        self.state = CardState::Inactive;
        self.selected = false;
    }

    /// Applies an [`MmcCommand`] according to standard SD/MMC state transition rules.
    pub fn apply_command(&mut self, cmd: MmcCommand) -> Result<CardState, Errno> {
        if self.state == CardState::Inactive {
            return Err(Errno::Eio);
        }
        if !cmd.transmission || cmd.index > MMC_MAX_CMD_INDEX {
            return Err(Errno::Einval);
        }

        match cmd.index {
            CMD_GO_IDLE_STATE => {
                self.state = CardState::Idle;
                self.rca = 0;
                self.selected = false;
            }
            CMD_SEND_IF_COND => {
                if self.state != CardState::Idle {
                    return Err(Errno::Einval);
                }
            }
            CMD_ALL_SEND_CID => {
                if self.state != CardState::Ready {
                    return Err(Errno::Einval);
                }
                self.state = CardState::Ident;
            }
            CMD_SEND_RELATIVE_ADDR => {
                if self.state != CardState::Ident && self.state != CardState::Stby {
                    return Err(Errno::Einval);
                }
                let raw_rca = u16::try_from(cmd.arg >> 16).unwrap_or(0);
                self.rca = if raw_rca == 0 { 1 } else { raw_rca };
                self.state = CardState::Stby;
                self.selected = false;
            }
            CMD_SELECT_CARD => {
                let target_rca = u16::try_from(cmd.arg >> 16).unwrap_or(0);
                if self.rca != 0 && target_rca == self.rca {
                    if self.state != CardState::Stby {
                        return Err(Errno::Einval);
                    }
                    self.state = CardState::Tran;
                    self.selected = true;
                } else if self.state == CardState::Tran {
                    self.state = CardState::Stby;
                    self.selected = false;
                } else {
                    return Err(Errno::Einval);
                }
            }
            CMD_READ_SINGLE_BLOCK | CMD_WRITE_SINGLE_BLOCK => {
                if self.state != CardState::Tran {
                    return Err(Errno::Einval);
                }
            }
            _ => return Err(Errno::Einval),
        }

        self.last_cmd = cmd.index;
        self.last_arg = cmd.arg;
        Ok(self.state)
    }

    /// Computes a deterministic FNV-1a digest of the card state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[self.state.tag(), u8::from(self.selected), self.last_cmd]);
        hasher.write_bytes(&self.rca.to_le_bytes());
        hasher.write_u32(self.last_arg);
        hasher.finish()
    }
}
