//! UDP over a vless/vmess stream.
//!
//! The reference offers three packet encodings and they differ only in how a
//! datagram is framed on the stream:
//!
//! - *length-prefixed* (`packet_encoding: ""`): `[len:u16][data]`. The request
//!   head carries the destination and the `UDP` command.
//! - *xudp* (the default): a meta block that names the destination once, then
//!   bare `Keep` frames. The request head uses the `Mux` command.
//! - *packetaddr*: the destination precedes every datagram, and the request
//!   head is addressed to the `sp.packet-addr.v2fly.arpa` magic name.
//!
//! Ported from sing-vmess `vless.PacketConn` / `vmess.NewXUDPConn` and Xray's
//! `common/xudp`.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use crate::inbound::{AnyStream, Target};

pub(crate) const CMD_TCP: u8 = 1;
pub(crate) const CMD_UDP: u8 = 2;
pub(crate) const CMD_MUX: u8 = 3;

/// `packetaddr.SeqPacketMagicAddress`
pub(crate) const SEQ_PACKET_MAGIC: &str = "sp.packet-addr.v2fly.arpa";

const MAX_DATAGRAM: usize = 65_535;
/// the largest address: type + 16 bytes + port
pub(crate) const MAX_ADDR_PORT: usize = 19;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PacketEncoding {
    /// `[len:u16][data]`
    LengthPrefixed,
    Xudp,
    /// `[address][port][data]`
    PacketAddr,
}

impl PacketEncoding {
    /// The reference reads an absent `packet_encoding` as xudp, and an empty
    /// string as the plain length-prefixed form; anything else is rejected.
    pub(crate) fn parse(value: Option<&str>, at: &str) -> anyhow::Result<Self> {
        match value {
            None | Some("xudp") => Ok(PacketEncoding::Xudp),
            Some("") => Ok(PacketEncoding::LengthPrefixed),
            Some("packetaddr") => Ok(PacketEncoding::PacketAddr),
            Some(other) => anyhow::bail!("{at}: unknown packet encoding: {other}"),
        }
    }

    /// The command byte the request head carries for this mode.
    pub(crate) fn command(self) -> u8 {
        match self {
            PacketEncoding::LengthPrefixed => CMD_UDP,
            _ => CMD_MUX,
        }
    }

    /// packetaddr addresses the request to the magic name, the others name the
    /// real destination.
    pub(crate) fn request_target(self, target: &Target) -> Target {
        match self {
            PacketEncoding::PacketAddr => {
                Target::Domain(SEQ_PACKET_MAGIC.to_string(), target.port())
            }
            _ => target.clone(),
        }
    }
}

/// `AddressSerializer.WriteAddrPort`: address first, then the port.
pub(crate) fn put_addr_port(out: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    match target {
        Target::Domain(host, port) => {
            if host.len() > 255 {
                return Err(io::Error::other("packet encoding: domain too long"));
            }
            out.push(0x02);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
        Target::Ip(addr) => match addr.ip() {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
            IpAddr::V6(v6) => {
                out.push(0x03);
                out.extend_from_slice(&v6.octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
        },
    }
    Ok(())
}

/// `AddressSerializer.ReadAddrPort`
pub(crate) fn take_addr_port(buf: &[u8]) -> io::Result<(Target, &[u8])> {
    let Some(&ty) = buf.first() else {
        return Err(io::Error::other("packet encoding: truncated address"));
    };
    let need = match ty {
        0x01 => 7,
        0x03 => 19,
        0x02 => match buf.get(1) {
            Some(&len) => 4 + len as usize,
            None => return Err(io::Error::other("packet encoding: truncated domain length")),
        },
        _ => return Err(io::Error::other("packet encoding: unknown address type")),
    };
    if buf.len() < need {
        return Err(io::Error::other("packet encoding: truncated address"));
    }
    let target = match ty {
        0x01 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&buf[1..5]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Target::Ip(std::net::SocketAddr::from((octets, port)))
        }
        0x03 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Target::Ip(std::net::SocketAddr::from((octets, port)))
        }
        _ => {
            let len = buf[1] as usize;
            let host = String::from_utf8_lossy(&buf[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Target::Domain(host, port)
        }
    };
    Ok((target, &buf[need..]))
}

/// Frames outgoing datagrams; the xudp writer remembers that the destination
/// was already named.
pub(crate) struct PacketWriter {
    mode: PacketEncoding,
    named: bool,
}

impl PacketWriter {
    pub(crate) fn new(mode: PacketEncoding) -> Self {
        Self { mode, named: false }
    }

    pub(crate) fn frame_into(
        &mut self,
        target: &Target,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        if payload.len() > u16::MAX as usize {
            return Err(io::Error::other("datagram too large"));
        }
        out.clear();
        match self.mode {
            PacketEncoding::LengthPrefixed => {
                out.reserve(payload.len() + 2);
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
            PacketEncoding::PacketAddr => {
                let len_offset = out.len();
                out.extend_from_slice(&[0, 0]);
                let body_start = out.len();
                put_addr_port(out, target)?;
                out.extend_from_slice(payload);
                let body_len = out.len() - body_start;
                if body_len > u16::MAX as usize {
                    return Err(io::Error::other("datagram too large"));
                }
                let len_bytes = (body_len as u16).to_be_bytes();
                out[len_offset..len_offset + 2].copy_from_slice(&len_bytes);
            }
            PacketEncoding::Xudp => {
                let meta_len_offset = out.len();
                out.extend_from_slice(&[0, 0]);
                let meta_start = out.len();
                out.extend_from_slice(&[0, 0]); // mux session id
                if self.named {
                    out.extend_from_slice(&[2, 1]); // Keep, opt
                } else {
                    out.extend_from_slice(&[1, 1, 2]); // New, opt, udp
                    let address_start = out.len();
                    put_addr_port(out, target)?;
                    out[address_start..].rotate_right(2);
                    self.named = true;
                }
                let meta_len = out.len() - meta_start;
                let meta_len_bytes = (meta_len as u16).to_be_bytes();
                out[meta_len_offset..meta_len_offset + 2].copy_from_slice(&meta_len_bytes);
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn frame(&mut self, target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(payload.len() + MAX_ADDR_PORT + 16);
        self.frame_into(target, payload, &mut out)?;
        Ok(out)
    }
}

/// Parses incoming datagrams. A server may name a new destination mid-session;
/// the relay is bound to one, so the name is read and dropped.
pub(crate) struct PacketReader {
    mode: PacketEncoding,
}

impl PacketReader {
    pub(crate) fn new(mode: PacketEncoding) -> Self {
        Self { mode }
    }

    pub(crate) async fn read(
        &mut self,
        stream: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<Vec<u8>> {
        loop {
            match self.mode {
                PacketEncoding::LengthPrefixed => {
                    let mut len = [0u8; 2];
                    stream.read_exact(&mut len).await?;
                    let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                    stream.read_exact(&mut payload).await?;
                    return Ok(payload);
                }
                PacketEncoding::PacketAddr => {
                    let mut len = [0u8; 2];
                    stream.read_exact(&mut len).await?;
                    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
                    stream.read_exact(&mut body).await?;
                    let (_target, rest) = take_addr_port(&body)?;
                    // drop the address in place: the payload is already in
                    // `body`, and a second Vec for it was one alloc per
                    // datagram for a memmove's worth of work
                    let at = body.len() - rest.len();
                    body.drain(..at);
                    return Ok(body);
                }
                PacketEncoding::Xudp => {
                    let mut len = [0u8; 2];
                    stream.read_exact(&mut len).await?;
                    let meta_len = u16::from_be_bytes(len) as usize;
                    if meta_len < 4 {
                        return Err(io::Error::other("xudp: meta too short"));
                    }
                    let mut meta = vec![0u8; meta_len];
                    stream.read_exact(&mut meta).await?;
                    let keep = meta[2] == 2;
                    let mut payload = Vec::new();
                    if meta[3] & 1 != 0 {
                        read_xudp_data(stream, &mut payload).await?;
                    }
                    // a fin (4) or an option-only frame carries no datagram
                    if keep && !payload.is_empty() {
                        return Ok(payload);
                    }
                }
            }
        }
    }
}

/// The meta flags the payload behind a `len:u16` prefix.
async fn read_xudp_data(
    stream: &mut (impl AsyncRead + Unpin),
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let len = u16::from_be_bytes(len) as usize;
    if len > 0 {
        out.resize(len, 0);
        stream.read_exact(out).await?;
    }
    Ok(())
}

tokio::task_local! {
    pub(crate) static UDP_BRIDGE_TIMEOUT: std::time::Duration;
}

pub(crate) fn udp_bridge_timeout() -> std::time::Duration {
    UDP_BRIDGE_TIMEOUT
        .try_with(|timeout| *timeout)
        .unwrap_or(crate::inbound::udp::DEFAULT_UDP_TIMEOUT)
}

pub(crate) fn spawn_packet_bridge(
    stream: AnyStream,
    peer: UdpSocket,
    mode: PacketEncoding,
    target: Target,
) {
    spawn_packet_bridge_with_timeout(stream, peer, mode, target, udp_bridge_timeout());
}

fn spawn_packet_bridge_with_timeout(
    stream: AnyStream,
    peer: UdpSocket,
    mode: PacketEncoding,
    target: Target,
    timeout: std::time::Duration,
) {
    let (activity, idle) = tokio::sync::watch::channel(tokio::time::Instant::now());
    let sent = activity.clone();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let out_socket = Arc::new(peer);
    let in_socket = Arc::clone(&out_socket);
    let mut out = PacketWriter::new(mode);
    let upstream = async move {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let mut framed = Vec::with_capacity(MAX_DATAGRAM + MAX_ADDR_PORT + 16);
        loop {
            let Ok(n) = in_socket.recv(&mut buf).await else {
                break;
            };
            sent.send_replace(tokio::time::Instant::now());
            if out.frame_into(&target, &buf[..n], &mut framed).is_err() {
                break;
            }
            if writer.write_all(&framed).await.is_err() {
                break;
            }
        }
    };
    let mut input = PacketReader::new(mode);
    let downstream = async move {
        loop {
            let Ok(packet) = input.read(&mut reader).await else {
                break;
            };
            activity.send_replace(tokio::time::Instant::now());
            if out_socket.send(&packet).await.is_err() {
                break;
            }
        }
    };
    tokio::spawn(async move {
        tokio::select! {
            _ = downstream => {},
            _ = upstream => {},
            _ = wait_bridge_idle(idle, timeout) => {}
        }
    });
}

/// Either direction keeps a UDP tunnel alive; an abandoned local socket cannot
/// signal EOF, so cancel both pumps once datagrams stop arriving.
pub(crate) async fn wait_bridge_idle(
    mut activity: tokio::sync::watch::Receiver<tokio::time::Instant>,
    timeout: std::time::Duration,
) {
    loop {
        let deadline = *activity.borrow_and_update() + timeout;
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                if tokio::time::Instant::now().duration_since(*activity.borrow()) >= timeout {
                    return;
                }
            }
            changed = activity.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}
