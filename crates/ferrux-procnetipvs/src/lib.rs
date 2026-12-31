#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Zero-allocation parser and lookup crate for Linux `/proc/net/ip_vs`.

const HEADER_LINE_2: &[&str] = &["Prot", "LocalAddress:Port", "Scheduler", "Flags"];
const HEADER_LINE_3: &[&str] = &[
    "->",
    "RemoteAddress:Port",
    "Forward",
    "Weight",
    "ActiveConn",
    "InActConn",
];

/// Error returned when parsing `/proc/net/ip_vs` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Input ended before the 3 required header lines were read.
    UnexpectedEof,
    /// One of the 3 header lines does not match the expected `/proc/net/ip_vs` banner/header.
    MalformedHeader {
        /// 1-based logical header line number (1, 2, or 3).
        line: usize,
    },
    /// A service or backend row is malformed or a backend row appears before any service.
    MalformedRow {
        /// 1-based non-empty body row index (excluding headers and blank lines).
        row: usize,
    },
    /// An IPv4 address (8 hex digits) or port (4 hex digits) is invalid hexadecimal.
    InvalidHex {
        /// 1-based non-empty body row index.
        row: usize,
    },
    /// Weight, ActiveConn, or InActConn is not a valid base-10 integer.
    InvalidInteger {
        /// 1-based non-empty body row index.
        row: usize,
    },
}

/// A parsed backend destination row (`-> RemoteAddress:Port ...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpVsDestination<'a> {
    /// Backend IPv4 address decoded from 8-hex-digit big-endian text.
    pub address: u32,
    /// Backend port decoded from 4-hex-digit hexadecimal text.
    pub port: u16,
    /// Forwarding method (for example, `Route`, `Masq`, or `Tunnel`).
    pub forward: &'a str,
    /// Backend weight.
    pub weight: u32,
    /// Active connections count.
    pub active_conn: u64,
    /// Inactive connections count.
    pub inact_conn: u64,
}

impl IpVsDestination<'_> {
    /// Returns `address` as big-endian IPv4 octets `[a, b, c, d]`.
    #[inline]
    pub const fn address_octets(&self) -> [u8; 4] {
        self.address.to_be_bytes()
    }
}

/// A parsed virtual service entry borrowing from the `/proc/net/ip_vs` input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpVsService<'a> {
    /// Protocol name (for example, `TCP` or `UDP`).
    pub protocol: &'a str,
    /// Local virtual IPv4 address decoded from 8-hex-digit big-endian text.
    pub address: u32,
    /// Local virtual port decoded from 4-hex-digit hexadecimal text.
    pub port: u16,
    /// Scheduler name (for example, `rr`, `wlc`, `wrr`).
    pub scheduler: &'a str,
    /// Optional trailing flags text after the scheduler name.
    pub flags: Option<&'a str>,
    dests_rest: &'a str,
}

impl<'a> IpVsService<'a> {
    /// Returns `address` as big-endian IPv4 octets `[a, b, c, d]`.
    #[inline]
    pub const fn address_octets(&self) -> [u8; 4] {
        self.address.to_be_bytes()
    }

    /// Iterates over all backend destinations belonging to this virtual service.
    #[inline]
    pub fn destinations(&self) -> IpVsDestIter<'a> {
        IpVsDestIter {
            rest: self.dests_rest,
        }
    }
}

/// Parsed `/proc/net/ip_vs` table borrowing directly from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpVsTable<'a> {
    version_line: &'a str,
    body: &'a str,
}

impl<'a> IpVsTable<'a> {
    /// Parses and validates a Linux `/proc/net/ip_vs` table.
    ///
    /// Handles CRLF (`\r\n`) line endings and skips blank lines.
    pub fn parse(input: &'a str) -> Result<Self, ParseError> {
        let mut rest = input;
        let h1 = next_non_empty(&mut rest).ok_or(ParseError::UnexpectedEof)?;
        if !h1.starts_with("IP Virtual Server version") {
            return Err(ParseError::MalformedHeader { line: 1 });
        }

        let h2 = next_non_empty(&mut rest).ok_or(ParseError::UnexpectedEof)?;
        if !matches_exact_tokens(h2, HEADER_LINE_2) {
            return Err(ParseError::MalformedHeader { line: 2 });
        }

        let h3 = next_non_empty(&mut rest).ok_or(ParseError::UnexpectedEof)?;
        if !matches_exact_tokens(h3, HEADER_LINE_3) {
            return Err(ParseError::MalformedHeader { line: 3 });
        }

        let body = rest;
        let mut scan = body;
        let mut row_num: usize = 0;
        let mut seen_service = false;

        while let Some(line) = next_non_empty(&mut scan) {
            row_num = row_num.saturating_add(1);
            if line.starts_with("->") {
                if !seen_service {
                    return Err(ParseError::MalformedRow { row: row_num });
                }
                let _ = parse_dest_row(line, row_num)?;
            } else {
                let _ = parse_service_row(line, row_num, scan)?;
                seen_service = true;
            }
        }

        Ok(Self {
            version_line: h1,
            body,
        })
    }

    /// Returns the banner version line (starting with `IP Virtual Server version`).
    #[inline]
    pub const fn version_line(&self) -> &'a str {
        self.version_line
    }

    /// Iterates over all virtual services in input order.
    #[inline]
    pub fn services(&self) -> IpVsServiceIter<'a> {
        IpVsServiceIter { rest: self.body }
    }

    /// Looks up the first virtual service matching `protocol` and `port`.
    pub fn find_service(&self, protocol: &str, port: u16) -> Option<IpVsService<'a>> {
        self.services()
            .find(|svc| svc.protocol == protocol && svc.port == port)
    }

    /// Iterates over all virtual services matching `protocol`.
    pub fn find_by_protocol<'b>(
        &'b self,
        protocol: &'b str,
    ) -> impl Iterator<Item = IpVsService<'a>> + 'b {
        self.services().filter(move |svc| svc.protocol == protocol)
    }
}

/// Iterator over validated [`IpVsService`] entries.
#[derive(Debug, Clone, Copy)]
pub struct IpVsServiceIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for IpVsServiceIter<'a> {
    type Item = IpVsService<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(line) = next_non_empty(&mut self.rest) {
            if line.starts_with("->") {
                continue;
            }
            if let Ok(svc) = parse_service_row(line, 0, self.rest) {
                return Some(svc);
            }
        }
        None
    }
}

/// Iterator over validated [`IpVsDestination`] entries belonging to a single service.
#[derive(Debug, Clone, Copy)]
pub struct IpVsDestIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for IpVsDestIter<'a> {
    type Item = IpVsDestination<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_non_empty(&mut self.rest)?;
        if !line.starts_with("->") {
            self.rest = "";
            return None;
        }
        parse_dest_row(line, 0).ok()
    }
}

fn parse_service_row<'a>(
    line: &'a str,
    row: usize,
    dests_rest: &'a str,
) -> Result<IpVsService<'a>, ParseError> {
    let (protocol, after_proto) = split_ws_once(line).ok_or(ParseError::MalformedRow { row })?;
    let (addr_port, after_addr) =
        split_ws_once(after_proto).ok_or(ParseError::MalformedRow { row })?;
    let (address, port) = parse_addr_port(addr_port, row)?;

    let (scheduler, flags) = match split_ws_once(after_addr) {
        Some((sched, rest)) => {
            let trimmed = rest.trim();
            if trimmed.is_empty() {
                (sched, None)
            } else {
                (sched, Some(trimmed))
            }
        }
        None => (after_addr, None),
    };

    if scheduler.is_empty() {
        return Err(ParseError::MalformedRow { row });
    }

    Ok(IpVsService {
        protocol,
        address,
        port,
        scheduler,
        flags,
        dests_rest,
    })
}

fn parse_dest_row<'a>(line: &'a str, row: usize) -> Result<IpVsDestination<'a>, ParseError> {
    let mut tokens = line.split_ascii_whitespace();
    if tokens.next() != Some("->") {
        return Err(ParseError::MalformedRow { row });
    }
    let addr_port = tokens.next().ok_or(ParseError::MalformedRow { row })?;
    let forward = tokens.next().ok_or(ParseError::MalformedRow { row })?;
    let weight_tok = tokens.next().ok_or(ParseError::MalformedRow { row })?;
    let active_tok = tokens.next().ok_or(ParseError::MalformedRow { row })?;
    let inact_tok = tokens.next().ok_or(ParseError::MalformedRow { row })?;
    if tokens.next().is_some() {
        return Err(ParseError::MalformedRow { row });
    }

    let (address, port) = parse_addr_port(addr_port, row)?;
    let weight = weight_tok
        .parse::<u32>()
        .map_err(|_| ParseError::InvalidInteger { row })?;
    let active_conn = active_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row })?;
    let inact_conn = inact_tok
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidInteger { row })?;

    Ok(IpVsDestination {
        address,
        port,
        forward,
        weight,
        active_conn,
        inact_conn,
    })
}

fn parse_addr_port(token: &str, row: usize) -> Result<(u32, u16), ParseError> {
    let (addr_hex, port_hex) = token
        .split_once(':')
        .ok_or(ParseError::MalformedRow { row })?;
    let address = parse_hex_u32_8(addr_hex).ok_or(ParseError::InvalidHex { row })?;
    let port = parse_hex_u16_4(port_hex).ok_or(ParseError::InvalidHex { row })?;
    Ok((address, port))
}

#[inline]
fn next_non_empty<'a>(rest: &mut &'a str) -> Option<&'a str> {
    while !rest.is_empty() {
        let (raw_line, next_rest) = match rest.split_once('\n') {
            Some((line, rem)) => (line, rem),
            None => (*rest, ""),
        };
        *rest = next_rest;
        let trimmed = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

#[inline]
fn split_ws_once(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    let (first, rest) = trimmed.split_once(char::is_whitespace)?;
    let rest_trimmed = rest.trim_start();
    if rest_trimmed.is_empty() {
        None
    } else {
        Some((first, rest_trimmed))
    }
}

#[inline]
fn matches_exact_tokens(line: &str, expected: &[&str]) -> bool {
    let mut tokens = line.split_ascii_whitespace();
    for exp in expected {
        if tokens.next() != Some(*exp) {
            return false;
        }
    }
    tokens.next().is_none()
}

#[inline]
fn parse_hex_u32_8(token: &str) -> Option<u32> {
    if token.len() != 8 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(token, 16).ok()
}

#[inline]
fn parse_hex_u16_4(token: &str) -> Option<u16> {
    if token.len() != 4 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(token, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
IP Virtual Server version 1.2.1 (size=4096)
Prot LocalAddress:Port Scheduler Flags
  -> RemoteAddress:Port Forward Weight ActiveConn InActConn
TCP  C0A80164:0050 rr
  -> 0A000001:0050      Route   1      10         20
  -> 0A000002:0050      Route   2      30         40
UDP  C0A80164:0035 wlc persistent 300
  -> 0A000003:0035      Masq    1      5          0
";

    #[test]
    fn parses_services_and_destinations() {
        let parsed = IpVsTable::parse(SAMPLE);
        assert!(parsed.is_ok());
        if let Ok(table) = parsed {
            assert_eq!(table.services().count(), 2);
            let http = table.find_service("TCP", 80);
            assert!(http.is_some());
            if let Some(svc) = http {
                assert_eq!(svc.address_octets(), [192, 168, 1, 100]);
                assert_eq!(svc.scheduler, "rr");
                assert_eq!(svc.flags, None);
                let mut dests = svc.destinations();
                assert_eq!(
                    dests.next(),
                    Some(IpVsDestination {
                        address: 0x0a00_0001,
                        port: 80,
                        forward: "Route",
                        weight: 1,
                        active_conn: 10,
                        inact_conn: 20,
                    })
                );
                assert_eq!(
                    dests.next(),
                    Some(IpVsDestination {
                        address: 0x0a00_0002,
                        port: 80,
                        forward: "Route",
                        weight: 2,
                        active_conn: 30,
                        inact_conn: 40,
                    })
                );
                assert_eq!(dests.next(), None);
            }

            let dns = table.find_service("UDP", 53);
            assert_eq!(dns.and_then(|s| s.flags), Some("persistent 300"));
        }
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(IpVsTable::parse(""), Err(ParseError::UnexpectedEof));
        assert_eq!(
            IpVsTable::parse("Bad Banner\nProt LocalAddress:Port Scheduler Flags\n-> RemoteAddress:Port Forward Weight ActiveConn InActConn\n"),
            Err(ParseError::MalformedHeader { line: 1 })
        );
        let hdr = "IP Virtual Server version 1.2.1 (size=4096)\nProt LocalAddress:Port Scheduler Flags\n-> RemoteAddress:Port Forward Weight ActiveConn InActConn\n";
        assert_eq!(
            IpVsTable::parse(&[hdr, "-> 0A000001:0050 Route 1 0 0\n"].concat()),
            Err(ParseError::MalformedRow { row: 1 })
        );
        assert_eq!(
            IpVsTable::parse(&[hdr, "TCP C0A8016:0050 rr\n"].concat()),
            Err(ParseError::InvalidHex { row: 1 })
        );
        assert_eq!(
            IpVsTable::parse(&[hdr, "TCP C0A80164:0050 rr\n-> 0A000001:0050 Route nope 0 0\n"].concat()),
            Err(ParseError::InvalidInteger { row: 2 })
        );
    }
}
