//! Minimal TCP header framing and deterministic single-connection state machine.

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

use crate::{
    IP_PROTO_TCP, Ipv4Addr, TcpIpError, pseudo_header_checksum, read_u16_be, read_u32_be,
    write_bytes,
};

/// Minimum TCP header length in bytes (data offset = 5).
pub const TCP_MIN_HDR_LEN: usize = 20;
/// TCP control flag: FIN.
pub const TCP_FIN: u8 = 0x01;
/// TCP control flag: SYN.
pub const TCP_SYN: u8 = 0x02;
/// TCP control flag: RST.
pub const TCP_RST: u8 = 0x04;
/// TCP control flag: PSH.
pub const TCP_PSH: u8 = 0x08;
/// TCP control flag: ACK.
pub const TCP_ACK: u8 = 0x10;

/// Parsed TCP header (20 bytes without options).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
}

impl TcpHeader {
    /// Creates a standard 20-byte TCP header.
    #[must_use]
    pub const fn new(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
    ) -> Self {
        Self {
            src_port,
            dst_port,
            seq,
            ack,
            data_offset: 5,
            flags,
            window,
            checksum: 0,
            urgent_ptr: 0,
        }
    }

    #[must_use]
    pub const fn has_flag(&self, flag: u8) -> bool {
        (self.flags & flag) != 0
    }

    /// Parses and validates a TCP segment from `buf`.
    pub fn parse(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        buf: &[u8],
    ) -> Result<(Self, &[u8]), TcpIpError> {
        if buf.len() < TCP_MIN_HDR_LEN {
            return Err(TcpIpError::Truncated);
        }
        let seg_len = u16::try_from(buf.len()).map_err(|_| TcpIpError::InvalidLength)?;
        if pseudo_header_checksum(src_ip, dst_ip, IP_PROTO_TCP, seg_len, buf) != 0 {
            return Err(TcpIpError::InvalidChecksum);
        }
        let src_port = read_u16_be(buf, 0)?;
        let dst_port = read_u16_be(buf, 2)?;
        let seq = read_u32_be(buf, 4)?;
        let ack = read_u32_be(buf, 8)?;
        let offset_byte = *buf.get(12).ok_or(TcpIpError::Truncated)?;
        let data_offset = offset_byte >> 4;
        let hdr_len = (data_offset as usize).saturating_mul(4);
        if hdr_len < TCP_MIN_HDR_LEN || hdr_len > buf.len() {
            return Err(TcpIpError::InvalidHeaderLength);
        }
        let flags = *buf.get(13).ok_or(TcpIpError::Truncated)?;
        let window = read_u16_be(buf, 14)?;
        let checksum = read_u16_be(buf, 16)?;
        let urgent_ptr = read_u16_be(buf, 18)?;
        let payload = buf.get(hdr_len..).ok_or(TcpIpError::Truncated)?;
        Ok((
            Self {
                src_port,
                dst_port,
                seq,
                ack,
                data_offset,
                flags,
                window,
                checksum,
                urgent_ptr,
            },
            payload,
        ))
    }

    /// Encodes the 20-byte TCP header and `payload` into `out` with a valid checksum.
    pub fn encode(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, TcpIpError> {
        let total = TCP_MIN_HDR_LEN
            .checked_add(payload.len())
            .ok_or(TcpIpError::Overflow)?;
        let seg_len = u16::try_from(total).map_err(|_| TcpIpError::InvalidLength)?;
        if out.len() < total {
            return Err(TcpIpError::BufferTooSmall);
        }
        write_bytes(out, 0, &self.src_port.to_be_bytes())?;
        write_bytes(out, 2, &self.dst_port.to_be_bytes())?;
        write_bytes(out, 4, &self.seq.to_be_bytes())?;
        write_bytes(out, 8, &self.ack.to_be_bytes())?;
        write_bytes(out, 12, &[5u8 << 4, self.flags])?;
        write_bytes(out, 14, &self.window.to_be_bytes())?;
        write_bytes(out, 16, &[0, 0])?;
        write_bytes(out, 18, &self.urgent_ptr.to_be_bytes())?;
        write_bytes(out, TCP_MIN_HDR_LEN, payload)?;
        let segment = out.get(..total).ok_or(TcpIpError::BufferTooSmall)?;
        let csum = pseudo_header_checksum(src_ip, dst_ip, IP_PROTO_TCP, seg_len, segment);
        write_bytes(out, 16, &csum.to_be_bytes())?;
        Ok(total)
    }
}

/// RFC 9293 TCP connection states.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TcpState {
    Closed = 0,
    Listen = 1,
    SynSent = 2,
    SynReceived = 3,
    Established = 4,
    FinWait1 = 5,
    FinWait2 = 6,
    CloseWait = 7,
    Closing = 8,
    LastAck = 9,
    TimeWait = 10,
}

/// Minimal deterministic single-connection TCP endpoint with bounded RX storage.
#[derive(Debug, Clone)]
pub struct TcpEndpoint<const RX_CAP: usize> {
    pub state: TcpState,
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub iss: u32,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub window: u16,
    pub last_tick: LogicalTick,
    rx_buf: [u8; RX_CAP],
    rx_len: usize,
}

impl<const RX_CAP: usize> TcpEndpoint<RX_CAP> {
    /// Creates a new endpoint in `Closed` state.
    #[must_use]
    pub const fn new(local_ip: Ipv4Addr, iss: u32) -> Self {
        let win = if RX_CAP > u16::MAX as usize {
            u16::MAX
        } else {
            RX_CAP as u16
        };
        Self {
            state: TcpState::Closed,
            local_ip,
            local_port: 0,
            remote_ip: Ipv4Addr::UNSPECIFIED,
            remote_port: 0,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            rcv_nxt: 0,
            window: win,
            last_tick: LogicalTick(0),
            rx_buf: [0; RX_CAP],
            rx_len: 0,
        }
    }

    #[must_use]
    pub const fn rx_len(&self) -> usize {
        self.rx_len
    }

    /// Places the endpoint in passive `Listen` state on `port`.
    pub fn listen(&mut self, port: u16, now: LogicalTick) -> Result<(), TcpIpError> {
        if self.state != TcpState::Closed {
            return Err(TcpIpError::InvalidState);
        }
        self.state = TcpState::Listen;
        self.local_port = port;
        self.remote_ip = Ipv4Addr::UNSPECIFIED;
        self.remote_port = 0;
        self.snd_una = self.iss;
        self.snd_nxt = self.iss;
        self.rcv_nxt = 0;
        self.rx_len = 0;
        self.last_tick = now;
        Ok(())
    }

    /// Initiates an active open toward `(remote_ip, remote_port)`, returning the `SYN` header.
    pub fn connect(
        &mut self,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        now: LogicalTick,
    ) -> Result<TcpHeader, TcpIpError> {
        if self.state != TcpState::Closed {
            return Err(TcpIpError::InvalidState);
        }
        self.local_port = local_port;
        self.remote_ip = remote_ip;
        self.remote_port = remote_port;
        self.snd_una = self.iss;
        self.snd_nxt = self.iss.wrapping_add(1);
        self.rcv_nxt = 0;
        self.rx_len = 0;
        self.state = TcpState::SynSent;
        self.last_tick = now;
        Ok(TcpHeader::new(
            local_port,
            remote_port,
            self.iss,
            0,
            TCP_SYN,
            self.window,
        ))
    }

    /// Builds a `PSH|ACK` data header and advances `snd_nxt` by `payload.len()`.
    pub fn build_data_segment(&mut self, payload: &[u8]) -> Result<TcpHeader, TcpIpError> {
        if self.state != TcpState::Established && self.state != TcpState::CloseWait {
            return Err(TcpIpError::InvalidState);
        }
        let plen = u32::try_from(payload.len()).map_err(|_| TcpIpError::InvalidLength)?;
        let seq = self.snd_nxt;
        self.snd_nxt = self.snd_nxt.wrapping_add(plen);
        Ok(TcpHeader::new(
            self.local_port,
            self.remote_port,
            seq,
            self.rcv_nxt,
            TCP_PSH | TCP_ACK,
            self.available_window(),
        ))
    }

    /// Initiates active or passive close, returning a `FIN|ACK` header when applicable.
    pub fn close(&mut self, now: LogicalTick) -> Result<Option<TcpHeader>, TcpIpError> {
        self.last_tick = now;
        match self.state {
            TcpState::Closed => Ok(None),
            TcpState::Listen | TcpState::SynSent => {
                self.state = TcpState::Closed;
                Ok(None)
            }
            TcpState::SynReceived | TcpState::Established => {
                let seq = self.snd_nxt;
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                self.state = TcpState::FinWait1;
                Ok(Some(TcpHeader::new(
                    self.local_port,
                    self.remote_port,
                    seq,
                    self.rcv_nxt,
                    TCP_FIN | TCP_ACK,
                    self.available_window(),
                )))
            }
            TcpState::CloseWait => {
                let seq = self.snd_nxt;
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                self.state = TcpState::LastAck;
                Ok(Some(TcpHeader::new(
                    self.local_port,
                    self.remote_port,
                    seq,
                    self.rcv_nxt,
                    TCP_FIN | TCP_ACK,
                    self.available_window(),
                )))
            }
            TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::Closing
            | TcpState::LastAck
            | TcpState::TimeWait => Err(TcpIpError::InvalidState),
        }
    }

    /// Advances `TimeWait` to `Closed` once `wait_ticks` have elapsed.
    pub fn poll_time_wait(&mut self, now: LogicalTick, wait_ticks: u64) -> bool {
        if self.state == TcpState::TimeWait && now.0.saturating_sub(self.last_tick.0) >= wait_ticks
        {
            self.state = TcpState::Closed;
            true
        } else {
            false
        }
    }

    /// Drains buffered received bytes into `out`, returning the count copied.
    pub fn read_rx(&mut self, out: &mut [u8]) -> usize {
        let count = core::cmp::min(self.rx_len, out.len());
        if count == 0 {
            return 0;
        }
        if let (Some(src), Some(dst)) = (self.rx_buf.get(..count), out.get_mut(..count)) {
            dst.copy_from_slice(src);
        }
        let remaining = self.rx_len.saturating_sub(count);
        self.rx_buf.copy_within(count..self.rx_len, 0);
        self.rx_len = remaining;
        count
    }

    #[must_use]
    pub fn available_window(&self) -> u16 {
        let avail = RX_CAP.saturating_sub(self.rx_len);
        if avail > u16::MAX as usize {
            u16::MAX
        } else {
            avail as u16
        }
    }

    fn push_rx(&mut self, data: &[u8]) -> Result<(), TcpIpError> {
        let new_len = self
            .rx_len
            .checked_add(data.len())
            .ok_or(TcpIpError::BufferFull)?;
        if new_len > RX_CAP {
            return Err(TcpIpError::BufferFull);
        }
        let dst = self
            .rx_buf
            .get_mut(self.rx_len..new_len)
            .ok_or(TcpIpError::BufferFull)?;
        dst.copy_from_slice(data);
        self.rx_len = new_len;
        Ok(())
    }

    fn ack_advances(&self, ack: u32) -> bool {
        let una_to_ack = ack.wrapping_sub(self.snd_una);
        let una_to_nxt = self.snd_nxt.wrapping_sub(self.snd_una);
        una_to_ack <= una_to_nxt
    }

    fn make_ack(&self) -> TcpHeader {
        TcpHeader::new(
            self.local_port,
            self.remote_port,
            self.snd_nxt,
            self.rcv_nxt,
            TCP_ACK,
            self.available_window(),
        )
    }

    /// Processes an incoming TCP segment and optionally returns a reply header.
    pub fn on_segment(
        &mut self,
        src_ip: Ipv4Addr,
        seg: &TcpHeader,
        payload: &[u8],
        now: LogicalTick,
    ) -> Result<Option<TcpHeader>, TcpIpError> {
        if self.state == TcpState::Closed {
            return Ok(None);
        }
        if seg.dst_port != self.local_port {
            return Ok(None);
        }
        if self.state != TcpState::Listen
            && (src_ip != self.remote_ip || seg.src_port != self.remote_port)
        {
            return Ok(None);
        }

        if seg.has_flag(TCP_RST) {
            return Ok(self.handle_rst(seg, now));
        }

        self.last_tick = now;
        match self.state {
            TcpState::Listen => self.handle_listen(src_ip, seg),
            TcpState::SynSent => self.handle_syn_sent(seg),
            TcpState::SynReceived => self.handle_syn_received(seg),
            TcpState::Established => self.handle_established(seg, payload),
            TcpState::FinWait1 => self.handle_fin_wait1(seg),
            TcpState::FinWait2 => self.handle_fin_wait2(seg),
            TcpState::CloseWait => {
                if seg.has_flag(TCP_ACK) && self.ack_advances(seg.ack) {
                    self.snd_una = seg.ack;
                }
                Ok(None)
            }
            TcpState::Closing => {
                if seg.has_flag(TCP_ACK) && self.ack_advances(seg.ack) {
                    self.snd_una = seg.ack;
                    if seg.ack == self.snd_nxt {
                        self.state = TcpState::TimeWait;
                    }
                }
                Ok(None)
            }
            TcpState::LastAck => {
                if seg.has_flag(TCP_ACK) && seg.ack == self.snd_nxt {
                    self.snd_una = seg.ack;
                    self.state = TcpState::Closed;
                }
                Ok(None)
            }
            TcpState::TimeWait => {
                if seg.has_flag(TCP_FIN) {
                    return Ok(Some(self.make_ack()));
                }
                Ok(None)
            }
            TcpState::Closed => Ok(None),
        }
    }

    /// Handles incoming `RST` segments per RFC 5961 §3.2:
    /// - Ignored in `Listen` and `Closed`.
    /// - In `SynSent`: accepted only when `ACK` matches `snd_nxt`.
    /// - In synchronized states: exact `seq == rcv_nxt` resets; in-window `seq`
    ///   triggers a challenge ACK without closing; out-of-window `seq` is dropped.
    fn handle_rst(&mut self, seg: &TcpHeader, now: LogicalTick) -> Option<TcpHeader> {
        match self.state {
            TcpState::Closed | TcpState::Listen => None,
            TcpState::SynSent => {
                if seg.has_flag(TCP_ACK) && seg.ack == self.snd_nxt {
                    self.state = TcpState::Closed;
                    self.last_tick = now;
                }
                None
            }
            _ => {
                if seg.seq == self.rcv_nxt {
                    self.state = TcpState::Closed;
                    self.last_tick = now;
                    None
                } else {
                    let delta = seg.seq.wrapping_sub(self.rcv_nxt);
                    if delta < u32::from(self.available_window()) {
                        self.last_tick = now;
                        Some(self.make_ack())
                    } else {
                        None
                    }
                }
            }
        }
    }

    fn handle_listen(
        &mut self,
        src_ip: Ipv4Addr,
        seg: &TcpHeader,
    ) -> Result<Option<TcpHeader>, TcpIpError> {
        if !seg.has_flag(TCP_SYN) {
            return Ok(None);
        }
        self.remote_ip = src_ip;
        self.remote_port = seg.src_port;
        self.rcv_nxt = seg.seq.wrapping_add(1);
        self.snd_una = self.iss;
        self.snd_nxt = self.iss.wrapping_add(1);
        self.state = TcpState::SynReceived;
        Ok(Some(TcpHeader::new(
            self.local_port,
            self.remote_port,
            self.iss,
            self.rcv_nxt,
            TCP_SYN | TCP_ACK,
            self.available_window(),
        )))
    }

    fn handle_syn_sent(&mut self, seg: &TcpHeader) -> Result<Option<TcpHeader>, TcpIpError> {
        if seg.has_flag(TCP_SYN) && seg.has_flag(TCP_ACK) && seg.ack == self.snd_nxt {
            self.snd_una = seg.ack;
            self.rcv_nxt = seg.seq.wrapping_add(1);
            self.state = TcpState::Established;
            return Ok(Some(self.make_ack()));
        }
        Ok(None)
    }

    fn handle_syn_received(&mut self, seg: &TcpHeader) -> Result<Option<TcpHeader>, TcpIpError> {
        if seg.has_flag(TCP_ACK) && seg.ack == self.snd_nxt {
            self.snd_una = seg.ack;
            self.state = TcpState::Established;
        }
        Ok(None)
    }

    fn handle_established(
        &mut self,
        seg: &TcpHeader,
        payload: &[u8],
    ) -> Result<Option<TcpHeader>, TcpIpError> {
        if seg.has_flag(TCP_ACK) && self.ack_advances(seg.ack) {
            self.snd_una = seg.ack;
        }
        let mut need_ack = false;
        if !payload.is_empty() && seg.seq == self.rcv_nxt {
            self.push_rx(payload)?;
            let plen = u32::try_from(payload.len()).map_err(|_| TcpIpError::InvalidLength)?;
            self.rcv_nxt = self.rcv_nxt.wrapping_add(plen);
            need_ack = true;
        }
        if seg.has_flag(TCP_FIN)
            && seg
                .seq
                .wrapping_add(u32::try_from(payload.len()).map_err(|_| TcpIpError::InvalidLength)?)
                == self.rcv_nxt
        {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.state = TcpState::CloseWait;
            need_ack = true;
        }
        if need_ack {
            Ok(Some(self.make_ack()))
        } else {
            Ok(None)
        }
    }

    fn handle_fin_wait1(&mut self, seg: &TcpHeader) -> Result<Option<TcpHeader>, TcpIpError> {
        let fin_acked = seg.has_flag(TCP_ACK) && seg.ack == self.snd_nxt;
        if fin_acked {
            self.snd_una = seg.ack;
        }
        let got_fin = seg.has_flag(TCP_FIN) && seg.seq == self.rcv_nxt;
        if got_fin {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            if fin_acked {
                self.state = TcpState::TimeWait;
            } else {
                self.state = TcpState::Closing;
            }
            return Ok(Some(self.make_ack()));
        }
        if fin_acked {
            self.state = TcpState::FinWait2;
        }
        Ok(None)
    }

    fn handle_fin_wait2(&mut self, seg: &TcpHeader) -> Result<Option<TcpHeader>, TcpIpError> {
        if seg.has_flag(TCP_FIN) && seg.seq == self.rcv_nxt {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.state = TcpState::TimeWait;
            return Ok(Some(self.make_ack()));
        }
        Ok(None)
    }

    /// Verifies TCP endpoint invariants (`rx_len <= RX_CAP`, `snd_una <= snd_nxt` mod 2^32).
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.rx_len > RX_CAP {
            return Err(Errno::Eoverflow);
        }
        let outstanding = self.snd_nxt.wrapping_sub(self.snd_una);
        if outstanding > (1u32 << 31) {
            return Err(Errno::Einval);
        }
        if self.state == TcpState::Established && self.local_port == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the canonical TCP endpoint state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[self.state as u8]);
        hasher.write_bytes(self.local_ip.as_bytes());
        hasher.write_u32(u32::from(self.local_port));
        hasher.write_bytes(self.remote_ip.as_bytes());
        hasher.write_u32(u32::from(self.remote_port));
        hasher.write_u32(self.iss);
        hasher.write_u32(self.snd_una);
        hasher.write_u32(self.snd_nxt);
        hasher.write_u32(self.rcv_nxt);
        hasher.write_u32(u32::from(self.window));
        hasher.write_u64(self.last_tick.0);
        hasher.write_u64(self.rx_len as u64);
        if let Some(buffered) = self.rx_buf.get(..self.rx_len) {
            hasher.write_bytes(buffered);
        }
    }
}
