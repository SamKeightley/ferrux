//! Zero-allocation parser and lookup for Linux `/proc/net/nf_conntrack`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/net/nf_conntrack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConntrackError {
    /// A row was missing required leading fields (`l3proto l3num l4proto l4num timeout`).
    InvalidRow,
    /// A numeric field (`l3num`, `l4num`, `timeout`, `sport`, `dport`, `mark`, or `use`) was malformed.
    InvalidNumber,
}

impl fmt::Display for ConntrackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRow => f.write_str("invalid /proc/net/nf_conntrack row"),
            Self::InvalidNumber => {
                f.write_str("invalid numeric field in /proc/net/nf_conntrack row")
            }
        }
    }
}

/// Address/port tuple for one direction (`original` or `reply`) of a conntrack entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirectionTuple<'a> {
    /// Source IP address string.
    pub src: Option<&'a str>,
    /// Destination IP address string.
    pub dst: Option<&'a str>,
    /// Source port (TCP/UDP/etc.).
    pub sport: Option<u16>,
    /// Destination port (TCP/UDP/etc.).
    pub dport: Option<u16>,
}

impl DirectionTuple<'_> {
    fn matches_ip(&self, ip: &str) -> bool {
        self.src.is_some_and(|s| s.contains(ip)) || self.dst.is_some_and(|s| s.contains(ip))
    }
}

/// A parsed `/proc/net/nf_conntrack` flow entry borrowing string slices from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConntrackEntry<'a> {
    /// Layer-3 protocol name (for example, `"ipv4"` or `"ipv6"`).
    pub l3proto: &'a str,
    /// Layer-3 protocol number (for example, `2` or `10`).
    pub l3num: u8,
    /// Layer-4 protocol name (for example, `"tcp"`, `"udp"`, `"icmp"`).
    pub l4proto: &'a str,
    /// Layer-4 protocol number (for example, `6`, `17`, `1`).
    pub l4num: u8,
    /// Remaining timeout in seconds.
    pub timeout: u64,
    /// Optional TCP/L4 state name (for example, `"ESTABLISHED"`).
    pub state: Option<&'a str>,
    /// Original direction address/port tuple.
    pub original: DirectionTuple<'a>,
    /// Reply direction address/port tuple.
    pub reply: DirectionTuple<'a>,
    /// Netfilter connection mark (`mark=`).
    pub mark: Option<u32>,
    /// Reference/use count (`use=`).
    pub use_count: Option<u32>,
    /// Whether `[ASSURED]` is present.
    pub assured: bool,
    /// Whether `[UNREPLIED]` is present.
    pub unreplied: bool,
}

impl ConntrackEntry<'_> {
    /// Returns `true` if `ip` matches any source or destination address in either direction.
    pub fn matches_ip(&self, ip: &str) -> bool {
        self.original.matches_ip(ip) || self.reply.matches_ip(ip)
    }
}

/// A lazy `/proc/net/nf_conntrack` parser borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conntrack<'a> {
    input: &'a str,
}

impl<'a> Conntrack<'a> {
    /// Creates a lazy parser over `/proc/net/nf_conntrack` text.
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    /// Returns a zero-allocation iterator over all non-empty conntrack entries.
    pub fn iter(&self) -> ConntrackIter<'a> {
        ConntrackIter { rest: self.input }
    }

    /// Returns a filtered iterator yielding entries matching layer-4 protocol name `l4proto`.
    pub fn by_l4proto<'p>(&self, l4proto: &'p str) -> L4ProtoIter<'a, 'p> {
        L4ProtoIter {
            iter: self.iter(),
            l4proto,
        }
    }

    /// Returns a filtered iterator yielding entries matching `mark`.
    pub fn by_mark(&self, mark: u32) -> MarkIter<'a> {
        MarkIter {
            iter: self.iter(),
            mark,
        }
    }

    /// Returns a filtered iterator yielding entries whose original or reply IPs contain `ip`.
    pub fn by_ip<'s>(&self, ip: &'s str) -> IpIter<'a, 's> {
        IpIter {
            iter: self.iter(),
            ip,
        }
    }
}

/// Lazy iterator over [`ConntrackEntry`] rows.
#[derive(Debug, Clone)]
pub struct ConntrackIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for ConntrackIter<'a> {
    type Item = Result<ConntrackEntry<'a>, ConntrackError>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_nonempty_line(&mut self.rest)?;
        Some(parse_row(line))
    }
}

/// Filtered iterator yielding entries matching a layer-4 protocol name.
#[derive(Debug, Clone)]
pub struct L4ProtoIter<'a, 'p> {
    iter: ConntrackIter<'a>,
    l4proto: &'p str,
}

impl<'a> Iterator for L4ProtoIter<'a, '_> {
    type Item = Result<ConntrackEntry<'a>, ConntrackError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) if entry.l4proto == self.l4proto => return Some(Ok(entry)),
                Ok(_) => {}
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

/// Filtered iterator yielding entries matching a netfilter mark.
#[derive(Debug, Clone)]
pub struct MarkIter<'a> {
    iter: ConntrackIter<'a>,
    mark: u32,
}

impl<'a> Iterator for MarkIter<'a> {
    type Item = Result<ConntrackEntry<'a>, ConntrackError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) if entry.mark == Some(self.mark) => return Some(Ok(entry)),
                Ok(_) => {}
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

/// Filtered iterator yielding entries matching an IP substring.
#[derive(Debug, Clone)]
pub struct IpIter<'a, 's> {
    iter: ConntrackIter<'a>,
    ip: &'s str,
}

impl<'a> Iterator for IpIter<'a, '_> {
    type Item = Result<ConntrackEntry<'a>, ConntrackError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.next()? {
                Ok(entry) if entry.matches_ip(self.ip) => return Some(Ok(entry)),
                Ok(_) => {}
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn next_nonempty_line<'a>(rest: &mut &'a str) -> Option<&'a str> {
    loop {
        if rest.is_empty() {
            return None;
        }
        let (raw_line, next_rest) = match rest.split_once('\n') {
            Some((l, r)) => (l, r),
            None => (*rest, ""),
        };
        *rest = next_rest;
        let line = strip_cr(raw_line).trim();
        if !line.is_empty() {
            return Some(line);
        }
    }
}

fn assign_opt<'a>(first: &mut Option<&'a str>, second: &mut Option<&'a str>, val: &'a str) {
    if first.is_none() {
        *first = Some(val);
    } else if second.is_none() {
        *second = Some(val);
    }
}

fn assign_port(first: &mut Option<u16>, second: &mut Option<u16>, val: u16) {
    if first.is_none() {
        *first = Some(val);
    } else if second.is_none() {
        *second = Some(val);
    }
}

fn parse_row(line: &str) -> Result<ConntrackEntry<'_>, ConntrackError> {
    let mut parts = line.split_ascii_whitespace();
    let l3proto = parts.next().ok_or(ConntrackError::InvalidRow)?;
    let l3num_raw = parts.next().ok_or(ConntrackError::InvalidRow)?;
    let l4proto = parts.next().ok_or(ConntrackError::InvalidRow)?;
    let l4num_raw = parts.next().ok_or(ConntrackError::InvalidRow)?;
    let timeout_raw = parts.next().ok_or(ConntrackError::InvalidRow)?;

    let l3num = l3num_raw
        .parse::<u8>()
        .map_err(|_| ConntrackError::InvalidNumber)?;
    let l4num = l4num_raw
        .parse::<u8>()
        .map_err(|_| ConntrackError::InvalidNumber)?;
    let timeout = timeout_raw
        .parse::<u64>()
        .map_err(|_| ConntrackError::InvalidNumber)?;

    let mut state = None;
    let mut original = DirectionTuple::default();
    let mut reply = DirectionTuple::default();
    let mut mark = None;
    let mut use_count = None;
    let mut assured = false;
    let mut unreplied = false;

    for (idx, tok) in parts.enumerate() {
        if tok == "[ASSURED]" {
            assured = true;
            continue;
        }
        if tok == "[UNREPLIED]" {
            unreplied = true;
            continue;
        }
        if let Some((key, val)) = tok.split_once('=') {
            match key {
                "src" => assign_opt(&mut original.src, &mut reply.src, val),
                "dst" => assign_opt(&mut original.dst, &mut reply.dst, val),
                "sport" => {
                    let port = val
                        .parse::<u16>()
                        .map_err(|_| ConntrackError::InvalidNumber)?;
                    assign_port(&mut original.sport, &mut reply.sport, port);
                }
                "dport" => {
                    let port = val
                        .parse::<u16>()
                        .map_err(|_| ConntrackError::InvalidNumber)?;
                    assign_port(&mut original.dport, &mut reply.dport, port);
                }
                "mark" => {
                    let parsed = val
                        .parse::<u32>()
                        .map_err(|_| ConntrackError::InvalidNumber)?;
                    mark = Some(parsed);
                }
                "use" => {
                    let parsed = val
                        .parse::<u32>()
                        .map_err(|_| ConntrackError::InvalidNumber)?;
                    use_count = Some(parsed);
                }
                _ => {}
            }
        } else if idx == 0 && !tok.starts_with('[') {
            state = Some(tok);
        }
    }

    Ok(ConntrackEntry {
        l3proto,
        l3num,
        l4proto,
        l4num,
        timeout,
        state,
        original,
        reply,
        mark,
        use_count,
        assured,
        unreplied,
    })
}
