//! Zero-allocation parser and lookup for Linux `/proc/net/atm/br2684`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::Lines;

/// Errors returned while parsing `/proc/net/atm/br2684`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// A `dev ...` header line was malformed.
    InvalidDeviceLine { line: usize },
    /// A `vcc ...` line was malformed or appeared before any `dev` line.
    InvalidVccLine { line: usize },
    /// A line did not start with `dev ` or `vcc `.
    UnexpectedLine { line: usize },
    /// A colon-separated MAC address was invalid.
    InvalidMac { line: usize },
    /// A decimal integer field was invalid.
    InvalidInteger { line: usize, column: &'static str },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDeviceLine { line } => {
                write!(f, "invalid dev line on line {line}")
            }
            Self::InvalidVccLine { line } => {
                write!(f, "invalid vcc line on line {line}")
            }
            Self::UnexpectedLine { line } => {
                write!(f, "unexpected line format on line {line}")
            }
            Self::InvalidMac { line } => {
                write!(f, "invalid MAC address on line {line}")
            }
            Self::InvalidInteger { line, column } => {
                write!(f, "invalid integer value for {column} on line {line}")
            }
        }
    }
}

impl core::error::Error for ParseError {}

/// MAC assignment mode reported in a `dev` header line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacMode {
    /// Automatically assigned MAC (`auto`).
    Auto,
    /// Manually configured MAC (`manual`).
    Manual,
}

/// A parsed RFC 2684 device header entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Br2684Device<'a> {
    /// Interface name (`dev <name>`).
    pub name: &'a str,
    /// Device number (`num=<N>`).
    pub num: u32,
    /// Colon-separated 6-byte MAC address (`mac=<MAC>`).
    pub mac: [u8; 6],
    /// MAC assignment mode (`auto` or `manual`).
    pub mac_mode: MacMode,
}

/// A parsed nested VCC entry attached to a [`Br2684Device`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Br2684Vcc<'a> {
    /// Owning device name from the enclosing `dev` line.
    pub dev: &'a str,
    /// ATM interface index (`itf`).
    pub itf: i32,
    /// Virtual Path Identifier (`vpi`).
    pub vpi: u16,
    /// Virtual Channel Identifier (`vci`).
    pub vci: u16,
    /// Encapsulation mode (`encaps=<encap>`).
    pub encaps: &'a str,
    /// Payload mode (`payload=<payload>`).
    pub payload: &'a str,
    /// Failed packet counter (`failed=<N>`).
    pub failed: u64,
}

/// Validated zero-allocation view over `/proc/net/atm/br2684`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Br2684Table<'a> {
    input: &'a str,
}

impl<'a> Br2684Table<'a> {
    /// Parses and validates `/proc/net/atm/br2684` content without allocating.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        let mut current_dev: Option<&'a str> = None;
        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with("dev ") {
                let dev = parse_device_line(trimmed, line_no)?;
                current_dev = Some(dev.name);
            } else if trimmed.starts_with("vcc ") {
                let Some(dev_name) = current_dev else {
                    return Err(ParseError::InvalidVccLine { line: line_no });
                };
                let _ = parse_vcc_line(trimmed, dev_name, line_no)?;
            } else {
                return Err(ParseError::UnexpectedLine { line: line_no });
            }
        }
        Ok(Self { input })
    }

    /// Returns an iterator over all parsed `dev` entries.
    pub fn devices(&self) -> DeviceIter<'a> {
        DeviceIter {
            lines: self.input.lines(),
        }
    }

    /// Returns an iterator over all parsed `vcc` entries.
    pub fn vccs(&self) -> VccIter<'a> {
        VccIter {
            lines: self.input.lines(),
            current_dev: None,
        }
    }

    /// Finds the first device matching `name`.
    pub fn find_device(&self, name: &str) -> Option<Br2684Device<'a>> {
        self.devices().find(|dev| dev.name == name)
    }

    /// Finds the first VCC matching `(itf, vpi, vci)`.
    pub fn find_vcc(&self, itf: i32, vpi: u16, vci: u16) -> Option<Br2684Vcc<'a>> {
        self.vccs()
            .find(|vcc| vcc.itf == itf && vcc.vpi == vpi && vcc.vci == vci)
    }

    /// Returns the saturating sum of `failed` across all VCC entries.
    pub fn total_failed(&self) -> u64 {
        self.vccs()
            .fold(0u64, |acc, vcc| acc.saturating_add(vcc.failed))
    }
}

/// Iterator over validated [`Br2684Device`] headers.
#[derive(Debug, Clone)]
pub struct DeviceIter<'a> {
    lines: Lines<'a>,
}

impl<'a> Iterator for DeviceIter<'a> {
    type Item = Br2684Device<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        for raw_line in self.lines.by_ref() {
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.starts_with("dev ")
                && let Ok(dev) = parse_device_line(trimmed, 0)
            {
                return Some(dev);
            }
        }
        None
    }
}

/// Iterator over validated [`Br2684Vcc`] entries.
#[derive(Debug, Clone)]
pub struct VccIter<'a> {
    lines: Lines<'a>,
    current_dev: Option<&'a str>,
}

impl<'a> Iterator for VccIter<'a> {
    type Item = Br2684Vcc<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        for raw_line in self.lines.by_ref() {
            let trimmed = raw_line.trim_end_matches('\r').trim();
            if trimmed.starts_with("dev ") {
                if let Ok(dev) = parse_device_line(trimmed, 0) {
                    self.current_dev = Some(dev.name);
                }
            } else if trimmed.starts_with("vcc ")
                && let Some(dev_name) = self.current_dev
                && let Ok(vcc) = parse_vcc_line(trimmed, dev_name, 0)
            {
                return Some(vcc);
            }
        }
        None
    }
}

fn parse_mac(raw: &str, line: usize) -> Result<[u8; 6], ParseError> {
    let mut parts = raw.split(':');
    let mut out = [0u8; 6];
    for byte in &mut out {
        let Some(octet) = parts.next() else {
            return Err(ParseError::InvalidMac { line });
        };
        if octet.len() != 2 || !octet.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ParseError::InvalidMac { line });
        }
        *byte = u8::from_str_radix(octet, 16).map_err(|_| ParseError::InvalidMac { line })?;
    }
    if parts.next().is_some() {
        return Err(ParseError::InvalidMac { line });
    }
    Ok(out)
}

fn parse_dec_u32(raw: &str, line: usize, column: &'static str) -> Result<u32, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line, column });
    }
    raw.parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { line, column })
}

fn parse_dec_u64(raw: &str, line: usize, column: &'static str) -> Result<u64, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line, column });
    }
    raw.parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { line, column })
}

fn parse_dec_u16(raw: &str, line: usize, column: &'static str) -> Result<u16, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line, column });
    }
    raw.parse::<u16>()
        .map_err(|_| ParseError::InvalidInteger { line, column })
}

fn parse_dec_i32(raw: &str, line: usize, column: &'static str) -> Result<i32, ParseError> {
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidInteger { line, column });
    }
    raw.parse::<i32>()
        .map_err(|_| ParseError::InvalidInteger { line, column })
}

fn parse_device_line<'a>(trimmed: &'a str, line: usize) -> Result<Br2684Device<'a>, ParseError> {
    let rest = trimmed
        .strip_prefix("dev ")
        .ok_or(ParseError::InvalidDeviceLine { line })?;
    let Some((name, after_name)) = rest.split_once(':') else {
        return Err(ParseError::InvalidDeviceLine { line });
    };
    let name = name.trim();
    if name.is_empty() {
        return Err(ParseError::InvalidDeviceLine { line });
    }

    let mut parts = after_name.split_ascii_whitespace();
    let Some(num_tok) = parts.next() else {
        return Err(ParseError::InvalidDeviceLine { line });
    };
    let Some(mac_tok) = parts.next() else {
        return Err(ParseError::InvalidDeviceLine { line });
    };
    let Some(mode_tok) = parts.next() else {
        return Err(ParseError::InvalidDeviceLine { line });
    };
    if parts.next().is_some() {
        return Err(ParseError::InvalidDeviceLine { line });
    }

    let num_raw = num_tok
        .strip_prefix("num=")
        .and_then(|s| s.strip_suffix(','))
        .ok_or(ParseError::InvalidDeviceLine { line })?;
    let mac_raw = mac_tok
        .strip_prefix("mac=")
        .ok_or(ParseError::InvalidDeviceLine { line })?;
    let mac_mode = match mode_tok {
        "(auto)" => MacMode::Auto,
        "(manual)" => MacMode::Manual,
        _ => return Err(ParseError::InvalidDeviceLine { line }),
    };

    Ok(Br2684Device {
        name,
        num: parse_dec_u32(num_raw, line, "num")?,
        mac: parse_mac(mac_raw, line)?,
        mac_mode,
    })
}

fn parse_vcc_line<'a>(
    trimmed: &'a str,
    dev: &'a str,
    line: usize,
) -> Result<Br2684Vcc<'a>, ParseError> {
    let rest = trimmed
        .strip_prefix("vcc ")
        .ok_or(ParseError::InvalidVccLine { line })?;
    let Some((triple, after_triple)) = rest.split_once(':') else {
        return Err(ParseError::InvalidVccLine { line });
    };
    let mut triple_parts = triple.trim().split('.');
    let Some(raw_itf) = triple_parts.next() else {
        return Err(ParseError::InvalidVccLine { line });
    };
    let Some(raw_vpi) = triple_parts.next() else {
        return Err(ParseError::InvalidVccLine { line });
    };
    let Some(raw_vci) = triple_parts.next() else {
        return Err(ParseError::InvalidVccLine { line });
    };
    if triple_parts.next().is_some() {
        return Err(ParseError::InvalidVccLine { line });
    }

    let mut parts = after_triple.split_ascii_whitespace();
    let Some(encaps_tok) = parts.next() else {
        return Err(ParseError::InvalidVccLine { line });
    };
    let Some(payload_tok) = parts.next() else {
        return Err(ParseError::InvalidVccLine { line });
    };
    let Some(failed_tok) = parts.next() else {
        return Err(ParseError::InvalidVccLine { line });
    };
    if parts.next().is_some() {
        return Err(ParseError::InvalidVccLine { line });
    }

    let encaps = encaps_tok
        .strip_prefix("encaps=")
        .and_then(|s| s.strip_suffix(','))
        .ok_or(ParseError::InvalidVccLine { line })?;
    let payload = payload_tok
        .strip_prefix("payload=")
        .and_then(|s| s.strip_suffix(','))
        .ok_or(ParseError::InvalidVccLine { line })?;
    let failed_raw = failed_tok
        .strip_prefix("failed=")
        .ok_or(ParseError::InvalidVccLine { line })?;

    Ok(Br2684Vcc {
        dev,
        itf: parse_dec_i32(raw_itf, line, "itf")?,
        vpi: parse_dec_u16(raw_vpi, line, "vpi")?,
        vci: parse_dec_u16(raw_vci, line, "vci")?,
        encaps,
        payload,
        failed: parse_dec_u64(failed_raw, line, "failed")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_and_nested_vcc() {
        let input = "\r\ndev nas0: num=1, mac=00:11:22:33:44:55 (auto)\r\n  vcc 0.8.35: encaps=LLC, payload=bridged, failed=7\r\n\r\n";
        let parsed = Br2684Table::parse(input);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.total_failed(), 7);
            assert_eq!(
                table.find_device("nas0"),
                Some(Br2684Device {
                    name: "nas0",
                    num: 1,
                    mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                    mac_mode: MacMode::Auto,
                })
            );
            assert_eq!(
                table.find_vcc(0, 8, 35),
                Some(Br2684Vcc {
                    dev: "nas0",
                    itf: 0,
                    vpi: 8,
                    vci: 35,
                    encaps: "LLC",
                    payload: "bridged",
                    failed: 7,
                })
            );
        }
    }

    #[test]
    fn rejects_invalid_mac_and_orphan_vcc() {
        assert_eq!(
            Br2684Table::parse("vcc 0.8.35: encaps=LLC, payload=bridged, failed=0\n"),
            Err(ParseError::InvalidVccLine { line: 1 })
        );
        assert_eq!(
            Br2684Table::parse("dev nas0: num=1, mac=00:1:22:33:44:55 (auto)\n"),
            Err(ParseError::InvalidMac { line: 1 })
        );
    }
}