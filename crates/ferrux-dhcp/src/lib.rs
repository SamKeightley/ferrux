//! Deterministic, zero-allocation RFC 2131 DHCPv4 wire packet codec.
//!
//! All option slices borrow directly from the caller's input buffer.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Fixed size of the BOOTP/DHCPv4 header including the 4-byte magic cookie.
pub const DHCP_HEADER_LEN: usize = 240;

/// RFC 2131 DHCP magic cookie (`0x63, 0x82, 0x53, 0x63`).
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// DHCP pad option (single byte, no length).
pub const OPT_PAD: u8 = 0;
/// Subnet mask option code.
pub const OPT_SUBNET_MASK: u8 = 1;
/// Router option code.
pub const OPT_ROUTER: u8 = 3;
/// Domain Name Server option code.
pub const OPT_DNS: u8 = 6;
/// Requested IP address option code.
pub const OPT_REQ_IP: u8 = 50;
/// IP address lease time option code.
pub const OPT_LEASE_TIME: u8 = 51;
/// DHCP message type option code.
pub const OPT_MSG_TYPE: u8 = 53;
/// Server identifier option code.
pub const OPT_SERVER_ID: u8 = 54;
/// DHCP end option (single byte, terminates option list).
pub const OPT_END: u8 = 255;

/// Parsed RFC 2131 DHCPv4/BOOTP fixed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DhcpHeader {
    /// Message opcode (`1` = BOOTREQUEST, `2` = BOOTREPLY).
    pub op: u8,
    /// Hardware address type (e.g. `1` = Ethernet).
    pub htype: u8,
    /// Hardware address length in bytes (`0..=16`).
    pub hlen: u8,
    /// Relay hops count.
    pub hops: u8,
    /// Transaction ID (big-endian on wire).
    pub xid: u32,
    /// Seconds elapsed since client began address acquisition.
    pub secs: u16,
    /// BOOTP flags field (big-endian on wire).
    pub flags: u16,
    /// Client IP address.
    pub ciaddr: [u8; 4],
    /// 'Your' (client) IP address.
    pub yiaddr: [u8; 4],
    /// Next server IP address.
    pub siaddr: [u8; 4],
    /// Relay agent IP address.
    pub giaddr: [u8; 4],
    /// Client hardware address buffer.
    pub chaddr: [u8; 16],
}

/// Borrowed DHCPv4 option entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpOption<'a> {
    /// Option code (excluding [`OPT_PAD`] and [`OPT_END`]).
    pub code: u8,
    /// Borrowed option payload bytes.
    pub data: &'a [u8],
}

/// Parses a 240-byte DHCPv4 header and validates the RFC 2131 magic cookie.
///
/// Returns `(header, options_slice)` on success. Rejects buffers shorter than
/// 240 bytes, `hlen > 16`, or missing/invalid magic cookies with [`Errno::Einval`].
pub fn parse_header(buf: &[u8]) -> Result<(DhcpHeader, &[u8]), Errno> {
    if buf.len() < DHCP_HEADER_LEN {
        return Err(Errno::Einval);
    }
    let cookie = buf.get(236..240).ok_or(Errno::Einval)?;
    if cookie != DHCP_MAGIC_COOKIE {
        return Err(Errno::Einval);
    }

    let op = buf.first().copied().ok_or(Errno::Einval)?;
    let htype = buf.get(1).copied().ok_or(Errno::Einval)?;
    let hlen = buf.get(2).copied().ok_or(Errno::Einval)?;
    if hlen > 16 {
        return Err(Errno::Einval);
    }
    let hops = buf.get(3).copied().ok_or(Errno::Einval)?;

    let xid = u32::from_be_bytes(read_array::<4>(buf, 4)?);
    let secs = u16::from_be_bytes(read_array::<2>(buf, 8)?);
    let flags = u16::from_be_bytes(read_array::<2>(buf, 10)?);
    let ciaddr = read_array::<4>(buf, 12)?;
    let yiaddr = read_array::<4>(buf, 16)?;
    let siaddr = read_array::<4>(buf, 20)?;
    let giaddr = read_array::<4>(buf, 24)?;
    let chaddr = read_array::<16>(buf, 28)?;
    let options = buf.get(DHCP_HEADER_LEN..).ok_or(Errno::Einval)?;

    Ok((
        DhcpHeader {
            op,
            htype,
            hlen,
            hops,
            xid,
            secs,
            flags,
            ciaddr,
            yiaddr,
            siaddr,
            giaddr,
            chaddr,
        },
        options,
    ))
}

/// Encodes a 240-byte DHCPv4 header (with zeroed `sname`/`file` and magic
/// cookie) into `out`, returning `240`.
///
/// Rejects `hdr.hlen > 16` with [`Errno::Einval`] and returns [`Errno::Enomem`]
/// if `out.len() < 240`.
pub fn encode_header(hdr: &DhcpHeader, out: &mut [u8]) -> Result<usize, Errno> {
    if hdr.hlen > 16 {
        return Err(Errno::Einval);
    }
    let dst = out.get_mut(..DHCP_HEADER_LEN).ok_or(Errno::Enomem)?;
    dst.fill(0);

    if let Some(b) = dst.first_mut() {
        *b = hdr.op;
    }
    if let Some(b) = dst.get_mut(1) {
        *b = hdr.htype;
    }
    if let Some(b) = dst.get_mut(2) {
        *b = hdr.hlen;
    }
    if let Some(b) = dst.get_mut(3) {
        *b = hdr.hops;
    }
    write_slice(dst, 4, &hdr.xid.to_be_bytes());
    write_slice(dst, 8, &hdr.secs.to_be_bytes());
    write_slice(dst, 10, &hdr.flags.to_be_bytes());
    write_slice(dst, 12, &hdr.ciaddr);
    write_slice(dst, 16, &hdr.yiaddr);
    write_slice(dst, 20, &hdr.siaddr);
    write_slice(dst, 24, &hdr.giaddr);
    write_slice(dst, 28, &hdr.chaddr);
    write_slice(dst, 236, &DHCP_MAGIC_COOKIE);

    Ok(DHCP_HEADER_LEN)
}

/// Zero-allocation iterator over DHCPv4 options.
///
/// Skips [`OPT_PAD`], stops cleanly at [`OPT_END`] or EOF, and yields
/// `Err(Errno::Einval)` once on truncated option headers or payloads before halting.
#[derive(Debug, Clone, Copy)]
pub struct OptionIter<'a> {
    remaining: &'a [u8],
    done: bool,
}

impl<'a> OptionIter<'a> {
    /// Creates a new iterator over the DHCP options slice (starting after the magic cookie).
    #[must_use]
    pub const fn new(options: &'a [u8]) -> Self {
        Self {
            remaining: options,
            done: false,
        }
    }
}

impl<'a> Iterator for OptionIter<'a> {
    type Item = Result<DhcpOption<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            let (&code, rest) = self.remaining.split_first()?;
            if code == OPT_PAD {
                self.remaining = rest;
                continue;
            }
            if code == OPT_END {
                self.done = true;
                self.remaining = &[];
                return None;
            }
            let Some((&len, payload_and_tail)) = rest.split_first() else {
                self.done = true;
                return Some(Err(Errno::Einval));
            };
            let len_usize = usize::from(len);
            let Some(data) = payload_and_tail.get(..len_usize) else {
                self.done = true;
                return Some(Err(Errno::Einval));
            };
            self.remaining = payload_and_tail.get(len_usize..).unwrap_or(&[]);
            return Some(Ok(DhcpOption { code, data }));
        }
    }
}

/// Extracts the DHCP message type from option [`OPT_MSG_TYPE`] (`53`).
///
/// Returns `Ok(None)` if option 53 is absent, or `Err(Errno::Einval)` if the
/// option stream is malformed or option 53 does not have length `1`.
pub fn message_type(options: &[u8]) -> Result<Option<u8>, Errno> {
    for item in OptionIter::new(options) {
        let opt = item?;
        if opt.code == OPT_MSG_TYPE {
            if opt.data.len() != 1 {
                return Err(Errno::Einval);
            }
            return Ok(opt.data.first().copied());
        }
    }
    Ok(None)
}

#[inline]
fn read_array<const N: usize>(buf: &[u8], offset: usize) -> Result<[u8; N], Errno> {
    let end = offset.checked_add(N).ok_or(Errno::Einval)?;
    buf.get(offset..end)
        .ok_or(Errno::Einval)?
        .try_into()
        .map_err(|_| Errno::Einval)
}

#[inline]
fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) {
    if let Some(end) = offset.checked_add(src.len())
        && let Some(target) = dst.get_mut(offset..end)
    {
        target.copy_from_slice(src);
    }
}
