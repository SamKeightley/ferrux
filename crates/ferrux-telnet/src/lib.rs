//! Deterministic, zero-allocation Telnet (RFC 854 / RFC 855) IAC command and
//! subnegotiation framing codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Standard Telnet TCP port (`23`).
pub const TELNET_PORT: u16 = 23;
/// End of subnegotiation parameters (`SE`).
pub const CMD_SE: u8 = 240;
/// No operation (`NOP`).
pub const CMD_NOP: u8 = 241;
/// Data mark (`DM`).
pub const CMD_DM: u8 = 242;
/// Break (`BRK`).
pub const CMD_BRK: u8 = 243;
/// Interrupt process (`IP`).
pub const CMD_IP: u8 = 244;
/// Abort output (`AO`).
pub const CMD_AO: u8 = 245;
/// Are you there (`AYT`).
pub const CMD_AYT: u8 = 246;
/// Erase character (`EC`).
pub const CMD_EC: u8 = 247;
/// Erase line (`EL`).
pub const CMD_EL: u8 = 248;
/// Go ahead (`GA`).
pub const CMD_GA: u8 = 249;
/// Begin subnegotiation (`SB`).
pub const CMD_SB: u8 = 250;
/// Option negotiation: `WILL`.
pub const CMD_WILL: u8 = 251;
/// Option negotiation: `WONT`.
pub const CMD_WONT: u8 = 252;
/// Option negotiation: `DO`.
pub const CMD_DO: u8 = 253;
/// Option negotiation: `DONT`.
pub const CMD_DONT: u8 = 254;
/// Interpret As Command (`IAC`).
pub const CMD_IAC: u8 = 255;

/// Parsed Telnet stream event borrowing slices directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelnetEvent<'a> {
    /// Contiguous non-IAC data span.
    Data(&'a [u8]),
    /// Escaped literal `0xFF` (`IAC IAC`).
    EscapedIac,
    /// Single-byte command (`241..=249`).
    Command(u8),
    /// Option negotiation (`WILL`/`WONT`/`DO`/`DONT` + option byte).
    Negotiate {
        /// Negotiation verb (`251..=254`).
        verb: u8,
        /// Option code byte.
        option: u8,
    },
    /// Subnegotiation frame (`IAC SB <option> <payload> IAC SE`).
    Subnegotiation {
        /// Option code byte.
        option: u8,
        /// Borrowed raw payload bytes between `<option>` and `IAC SE`.
        payload: &'a [u8],
    },
}

/// Parses the next Telnet event from the front of `buf`, returning
/// `(event, remainder)`.
///
/// Rejects empty input, truncated `IAC`/negotiation/subnegotiation sequences,
/// and unknown command bytes with [`Errno::Einval`].
pub fn parse_next(buf: &[u8]) -> Result<(TelnetEvent<'_>, &[u8]), Errno> {
    let first = buf.first().copied().ok_or(Errno::Einval)?;
    if first != CMD_IAC {
        let end = buf
            .iter()
            .position(|&b| b == CMD_IAC)
            .unwrap_or(buf.len());
        let data = buf.get(..end).ok_or(Errno::Einval)?;
        let rest = buf.get(end..).ok_or(Errno::Einval)?;
        return Ok((TelnetEvent::Data(data), rest));
    }

    let cmd = buf.get(1).copied().ok_or(Errno::Einval)?;
    match cmd {
        CMD_IAC => {
            let rest = buf.get(2..).ok_or(Errno::Einval)?;
            Ok((TelnetEvent::EscapedIac, rest))
        }
        CMD_NOP..=CMD_GA => {
            let rest = buf.get(2..).ok_or(Errno::Einval)?;
            Ok((TelnetEvent::Command(cmd), rest))
        }
        CMD_WILL..=CMD_DONT => {
            let option = buf.get(2).copied().ok_or(Errno::Einval)?;
            let rest = buf.get(3..).ok_or(Errno::Einval)?;
            Ok((TelnetEvent::Negotiate { verb: cmd, option }, rest))
        }
        CMD_SB => {
            let option = buf.get(2).copied().ok_or(Errno::Einval)?;
            let body = buf.get(3..).ok_or(Errno::Einval)?;
            let mut idx = 0usize;
            while idx < body.len() {
                if body.get(idx) == Some(&CMD_IAC) {
                    let next = body.get(idx.saturating_add(1)).copied().ok_or(Errno::Einval)?;
                    if next == CMD_SE {
                        let payload = body.get(..idx).ok_or(Errno::Einval)?;
                        let rest = body.get(idx.saturating_add(2)..).ok_or(Errno::Einval)?;
                        return Ok((TelnetEvent::Subnegotiation { option, payload }, rest));
                    } else if next == CMD_IAC {
                        // Skip escaped IAC IAC inside subnegotiation payload.
                        idx = idx.saturating_add(2);
                        continue;
                    } else {
                        return Err(Errno::Einval);
                    }
                }
                idx = idx.saturating_add(1);
            }
            Err(Errno::Einval)
        }
        _ => Err(Errno::Einval),
    }
}

/// Encodes a 3-byte Telnet option negotiation `[IAC, verb, option]` into `out`.
///
/// Validates `verb` is in `251..=254` (`Errno::Einval`) and returns
/// [`Errno::Enomem`] if `out.len() < 3`.
pub fn encode_negotiate(verb: u8, option: u8, out: &mut [u8]) -> Result<usize, Errno> {
    if !(CMD_WILL..=CMD_DONT).contains(&verb) {
        return Err(Errno::Einval);
    }
    let dst = out.get_mut(..3).ok_or(Errno::Enomem)?;
    if let Some(b) = dst.first_mut() {
        *b = CMD_IAC;
    }
    if let Some(b) = dst.get_mut(1) {
        *b = verb;
    }
    if let Some(b) = dst.get_mut(2) {
        *b = option;
    }
    Ok(3)
}
