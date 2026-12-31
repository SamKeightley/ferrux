//! Deterministic, zero-allocation XMPP (RFC 6120 / RFC 7622) JID parser
//! and stanza kind codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Default TCP port for XMPP client-to-server connections.
pub const XMPP_CLIENT_PORT: u16 = 5222;
/// Default TCP port for XMPP server-to-server connections.
pub const XMPP_SERVER_PORT: u16 = 5269;

/// Parsed XMPP Jabber ID (`[local@]domain[/resource]`) borrowing slices from input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Jid<'a> {
    /// Optional localpart before `@`.
    pub local: Option<&'a [u8]>,
    /// Required domainpart.
    pub domain: &'a [u8],
    /// Optional resourcepart after `/`.
    pub resource: Option<&'a [u8]>,
}

/// Top-level XMPP stanza kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StanzaKind {
    /// `<message/>` stanza.
    Message,
    /// `<presence/>` stanza.
    Presence,
    /// `<iq/>` stanza.
    Iq,
}

fn has_ws_or_ctl(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b <= 0x20 || b == 0x7F)
}

fn validate_part(part: &[u8], forbid_at: bool, forbid_slash: bool) -> Result<(), Errno> {
    if part.is_empty() || has_ws_or_ctl(part) {
        return Err(Errno::Einval);
    }
    if forbid_at && part.contains(&b'@') {
        return Err(Errno::Einval);
    }
    if forbid_slash && part.contains(&b'/') {
        return Err(Errno::Einval);
    }
    Ok(())
}

/// Parses an XMPP JID (`[local@]domain[/resource]`) from `input`.
///
/// Requires a non-empty domain, rejects empty local/resource parts, extra `@`
/// in local or domain, and any ASCII whitespace or control bytes with `Errno::Einval`.
pub fn parse_jid(input: &[u8]) -> Result<Jid<'_>, Errno> {
    if input.is_empty() || has_ws_or_ctl(input) {
        return Err(Errno::Einval);
    }

    let (bare, resource) = match input.iter().position(|&b| b == b'/') {
        Some(idx) => {
            let b = input.get(..idx).ok_or(Errno::Einval)?;
            let after = idx.checked_add(1).ok_or(Errno::Einval)?;
            let r = input.get(after..).ok_or(Errno::Einval)?;
            if r.is_empty() {
                return Err(Errno::Einval);
            }
            (b, Some(r))
        }
        None => (input, None),
    };

    let (local, domain) = match bare.iter().position(|&b| b == b'@') {
        Some(idx) => {
            let l = bare.get(..idx).ok_or(Errno::Einval)?;
            let after = idx.checked_add(1).ok_or(Errno::Einval)?;
            let d = bare.get(after..).ok_or(Errno::Einval)?;
            if l.is_empty() || d.is_empty() || d.contains(&b'@') {
                return Err(Errno::Einval);
            }
            (Some(l), d)
        }
        None => {
            if bare.is_empty() {
                return Err(Errno::Einval);
            }
            (None, bare)
        }
    };

    Ok(Jid {
        local,
        domain,
        resource,
    })
}

/// Encodes `jid` as `[local@]domain[/resource]` into `out`.
///
/// Rejects empty parts, invalid delimiters, or whitespace/control bytes with
/// `Errno::Einval`, and returns `Errno::Enomem` if `out` is too short.
pub fn encode_jid(jid: &Jid<'_>, out: &mut [u8]) -> Result<usize, Errno> {
    validate_part(jid.domain, true, true)?;
    if let Some(l) = jid.local {
        validate_part(l, true, true)?;
    }
    if let Some(r) = jid.resource {
        validate_part(r, false, false)?;
    }

    let mut total = jid.domain.len();
    if let Some(l) = jid.local {
        total = total
            .checked_add(l.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(Errno::Einval)?;
    }
    if let Some(r) = jid.resource {
        total = total
            .checked_add(r.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(Errno::Einval)?;
    }

    if out.len() < total {
        return Err(Errno::Enomem);
    }

    let mut pos: usize = 0;
    if let Some(l) = jid.local {
        let end = pos.checked_add(l.len()).ok_or(Errno::Enomem)?;
        out.get_mut(pos..end)
            .ok_or(Errno::Enomem)?
            .copy_from_slice(l);
        *out.get_mut(end).ok_or(Errno::Enomem)? = b'@';
        pos = end.checked_add(1).ok_or(Errno::Enomem)?;
    }

    let dom_end = pos.checked_add(jid.domain.len()).ok_or(Errno::Enomem)?;
    out.get_mut(pos..dom_end)
        .ok_or(Errno::Enomem)?
        .copy_from_slice(jid.domain);
    pos = dom_end;

    if let Some(r) = jid.resource {
        *out.get_mut(pos).ok_or(Errno::Enomem)? = b'/';
        pos = pos.checked_add(1).ok_or(Errno::Enomem)?;
        let res_end = pos.checked_add(r.len()).ok_or(Errno::Enomem)?;
        out.get_mut(pos..res_end)
            .ok_or(Errno::Enomem)?
            .copy_from_slice(r);
        pos = res_end;
    }

    Ok(pos)
}

/// Classifies an XMPP stanza element tag name (`b"message"`, `b"presence"`, `b"iq"`).
pub fn classify_stanza(tag: &[u8]) -> Option<StanzaKind> {
    match tag {
        b"message" => Some(StanzaKind::Message),
        b"presence" => Some(StanzaKind::Presence),
        b"iq" => Some(StanzaKind::Iq),
        _ => None,
    }
}
