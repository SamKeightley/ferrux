//! Deterministic, zero-allocation IEEE 802.1D STP and 802.1w RSTP BPDU codec.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// Spanning Tree Protocol Identifier (IEEE 802.1D §9.3.1).
pub const STP_PROTOCOL_ID: u16 = 0x0000;
/// Protocol Version Identifier for STP Config and TCN BPDUs.
pub const STP_VERSION_CONFIG: u8 = 0x00;
/// Protocol Version Identifier for RSTP BPDUs.
pub const RSTP_VERSION: u8 = 0x02;
/// BPDU Type for Configuration BPDU.
pub const BPDU_TYPE_CONFIG: u8 = 0x00;
/// BPDU Type for Topology Change Notification (TCN) BPDU.
pub const BPDU_TYPE_TCN: u8 = 0x80;
/// BPDU Type for Rapid Spanning Tree (RSTP) BPDU.
pub const BPDU_TYPE_RSTP: u8 = 0x02;
/// Length of a Configuration BPDU in bytes.
pub const CONFIG_BPDU_LEN: usize = 35;
/// Length of an RSTP BPDU in bytes.
pub const RSTP_BPDU_LEN: usize = 36;
/// Length of a TCN BPDU in bytes.
pub const TCN_BPDU_LEN: usize = 4;

/// 8-byte IEEE 802.1D Bridge Identifier (2-byte big-endian priority + 6-byte MAC address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeId {
    /// Bridge priority field (big-endian on wire).
    pub priority: u16,
    /// Bridge MAC address.
    pub mac: [u8; 6],
}

impl BridgeId {
    /// Serialize this Bridge Identifier into 8 big-endian wire bytes.
    pub fn to_bytes(&self) -> [u8; 8] {
        let [p0, p1] = self.priority.to_be_bytes();
        [
            p0,
            p1,
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.mac[3],
            self.mac[4],
            self.mac[5],
        ]
    }

    /// Deserialize a Bridge Identifier from 8 big-endian wire bytes.
    pub fn from_bytes(b: [u8; 8]) -> Self {
        Self {
            priority: u16::from_be_bytes([b[0], b[1]]),
            mac: [b[2], b[3], b[4], b[5], b[6], b[7]],
        }
    }
}

/// Parsed STP / RSTP Bridge Protocol Data Unit (BPDU).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bpdu {
    /// IEEE 802.1D Configuration BPDU (35 bytes).
    Config {
        flags: u8,
        root_id: BridgeId,
        root_path_cost: u32,
        bridge_id: BridgeId,
        port_id: u16,
        message_age: u16,
        max_age: u16,
        hello_time: u16,
        forward_delay: u16,
    },
    /// IEEE 802.1w Rapid Spanning Tree BPDU (36 bytes).
    Rstp {
        flags: u8,
        root_id: BridgeId,
        root_path_cost: u32,
        bridge_id: BridgeId,
        port_id: u16,
        message_age: u16,
        max_age: u16,
        hello_time: u16,
        forward_delay: u16,
        version1_length: u8,
    },
    /// IEEE 802.1D Topology Change Notification BPDU (4 bytes).
    Tcn,
}

/// Shared 31-byte body of Config and RSTP BPDUs starting at byte offset 4.
struct CommonFields {
    flags: u8,
    root_id: BridgeId,
    root_path_cost: u32,
    bridge_id: BridgeId,
    port_id: u16,
    message_age: u16,
    max_age: u16,
    hello_time: u16,
    forward_delay: u16,
}

fn parse_common_body(buf: &[u8]) -> Result<CommonFields, Errno> {
    let body = buf.get(4..CONFIG_BPDU_LEN).ok_or(Errno::Einval)?;
    let &[
        flags,
        r0,
        r1,
        r2,
        r3,
        r4,
        r5,
        r6,
        r7,
        c0,
        c1,
        c2,
        c3,
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        p0,
        p1,
        ma0,
        ma1,
        mx0,
        mx1,
        ht0,
        ht1,
        fd0,
        fd1,
    ] = body
    else {
        return Err(Errno::Einval);
    };

    Ok(CommonFields {
        flags,
        root_id: BridgeId::from_bytes([r0, r1, r2, r3, r4, r5, r6, r7]),
        root_path_cost: u32::from_be_bytes([c0, c1, c2, c3]),
        bridge_id: BridgeId::from_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        port_id: u16::from_be_bytes([p0, p1]),
        message_age: u16::from_be_bytes([ma0, ma1]),
        max_age: u16::from_be_bytes([mx0, mx1]),
        hello_time: u16::from_be_bytes([ht0, ht1]),
        forward_delay: u16::from_be_bytes([fd0, fd1]),
    })
}

fn write_common_body(dst: &mut [u8], fields: &CommonFields) -> Result<(), Errno> {
    let body = dst.get_mut(4..CONFIG_BPDU_LEN).ok_or(Errno::Enomem)?;
    let r = fields.root_id.to_bytes();
    let c = fields.root_path_cost.to_be_bytes();
    let b = fields.bridge_id.to_bytes();
    let p = fields.port_id.to_be_bytes();
    let ma = fields.message_age.to_be_bytes();
    let mx = fields.max_age.to_be_bytes();
    let ht = fields.hello_time.to_be_bytes();
    let fd = fields.forward_delay.to_be_bytes();

    body.copy_from_slice(&[
        fields.flags,
        r[0],
        r[1],
        r[2],
        r[3],
        r[4],
        r[5],
        r[6],
        r[7],
        c[0],
        c[1],
        c[2],
        c[3],
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        p[0],
        p[1],
        ma[0],
        ma[1],
        mx[0],
        mx[1],
        ht[0],
        ht[1],
        fd[0],
        fd[1],
    ]);
    Ok(())
}

/// Parse an STP Config, RSTP, or TCN BPDU from `buf`.
///
/// Validates `protocol_id == 0x0000`, supported `(version, bpdu_type)` combinations,
/// and minimum lengths (35 for Config, 36 for RSTP, 4 for TCN).
pub fn parse_bpdu(buf: &[u8]) -> Result<Bpdu, Errno> {
    let hdr = buf.get(..TCN_BPDU_LEN).ok_or(Errno::Einval)?;
    let &[p0, p1, version, bpdu_type] = hdr else {
        return Err(Errno::Einval);
    };

    if u16::from_be_bytes([p0, p1]) != STP_PROTOCOL_ID {
        return Err(Errno::Einval);
    }

    match (version, bpdu_type) {
        (STP_VERSION_CONFIG, BPDU_TYPE_TCN) => Ok(Bpdu::Tcn),
        (STP_VERSION_CONFIG, BPDU_TYPE_CONFIG) => {
            let f = parse_common_body(buf)?;
            Ok(Bpdu::Config {
                flags: f.flags,
                root_id: f.root_id,
                root_path_cost: f.root_path_cost,
                bridge_id: f.bridge_id,
                port_id: f.port_id,
                message_age: f.message_age,
                max_age: f.max_age,
                hello_time: f.hello_time,
                forward_delay: f.forward_delay,
            })
        }
        (RSTP_VERSION, BPDU_TYPE_RSTP) => {
            let f = parse_common_body(buf)?;
            let &version1_length = buf.get(CONFIG_BPDU_LEN).ok_or(Errno::Einval)?;
            Ok(Bpdu::Rstp {
                flags: f.flags,
                root_id: f.root_id,
                root_path_cost: f.root_path_cost,
                bridge_id: f.bridge_id,
                port_id: f.port_id,
                message_age: f.message_age,
                max_age: f.max_age,
                hello_time: f.hello_time,
                forward_delay: f.forward_delay,
                version1_length,
            })
        }
        _ => Err(Errno::Einval),
    }
}

/// Encode `bpdu` into `out`, returning the exact number of bytes written.
///
/// Returns [`Errno::Enomem`] if `out` is too short for the encoded BPDU.
pub fn encode_bpdu(bpdu: &Bpdu, out: &mut [u8]) -> Result<usize, Errno> {
    let [p0, p1] = STP_PROTOCOL_ID.to_be_bytes();
    match *bpdu {
        Bpdu::Tcn => {
            let dst = out.get_mut(..TCN_BPDU_LEN).ok_or(Errno::Enomem)?;
            dst.copy_from_slice(&[p0, p1, STP_VERSION_CONFIG, BPDU_TYPE_TCN]);
            Ok(TCN_BPDU_LEN)
        }
        Bpdu::Config {
            flags,
            root_id,
            root_path_cost,
            bridge_id,
            port_id,
            message_age,
            max_age,
            hello_time,
            forward_delay,
        } => {
            let dst = out.get_mut(..CONFIG_BPDU_LEN).ok_or(Errno::Enomem)?;
            if let Some(hdr) = dst.get_mut(..TCN_BPDU_LEN) {
                hdr.copy_from_slice(&[p0, p1, STP_VERSION_CONFIG, BPDU_TYPE_CONFIG]);
            }
            write_common_body(
                dst,
                &CommonFields {
                    flags,
                    root_id,
                    root_path_cost,
                    bridge_id,
                    port_id,
                    message_age,
                    max_age,
                    hello_time,
                    forward_delay,
                },
            )?;
            Ok(CONFIG_BPDU_LEN)
        }
        Bpdu::Rstp {
            flags,
            root_id,
            root_path_cost,
            bridge_id,
            port_id,
            message_age,
            max_age,
            hello_time,
            forward_delay,
            version1_length,
        } => {
            let dst = out.get_mut(..RSTP_BPDU_LEN).ok_or(Errno::Enomem)?;
            if let Some(hdr) = dst.get_mut(..TCN_BPDU_LEN) {
                hdr.copy_from_slice(&[p0, p1, RSTP_VERSION, BPDU_TYPE_RSTP]);
            }
            write_common_body(
                dst,
                &CommonFields {
                    flags,
                    root_id,
                    root_path_cost,
                    bridge_id,
                    port_id,
                    message_age,
                    max_age,
                    hello_time,
                    forward_delay,
                },
            )?;
            if let Some(v1_len) = dst.get_mut(CONFIG_BPDU_LEN) {
                *v1_len = version1_length;
            }
            Ok(RSTP_BPDU_LEN)
        }
    }
}
