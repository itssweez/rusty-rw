//! UDP over VLESS, VMess and Trojan streams.
//!
//! VLESS and VMess offer three packet encodings:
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

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::secure::Vless;
use crate::inbound::{AnyStream, Target};

pub(crate) const CMD_TCP: u8 = 1;
pub(crate) const CMD_UDP: u8 = 2;
pub(crate) const CMD_MUX: u8 = 3;
pub(crate) const CMD_RVS: u8 = 4;
pub(crate) const TROJAN_UDP: u8 = 3;

/// `packetaddr.SeqPacketMagicAddress`
pub(crate) const SEQ_PACKET_MAGIC: &str = "sp.packet-addr.v2fly.arpa";

const MAX_DATAGRAM: usize = 65_535;
/// the largest address: type + 16 bytes + port
pub(crate) const MAX_ADDR_PORT: usize = 19;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PacketEncoding {
    /// `[len:u16][data]`
    LengthPrefixed,
    /// Trojan UDP ASSOCIATE always includes a SOCKS address and CRLF.
    Trojan,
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
            PacketEncoding::Trojan => TROJAN_UDP,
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

pub(crate) fn put_trojan_packet(
    out: &mut Vec<u8>,
    target: &Target,
    payload: &[u8],
) -> io::Result<()> {
    // Xray's Trojan PacketReader closes the association above 8192 payload bytes.
    if payload.len() > 8192 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    super::proxy::put_target(out, target)?;
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    Ok(())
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

/// One ID per logical UDP socket. The all-zero ID disables migration in Xray.
pub(super) fn xudp_global_id() -> io::Result<[u8; 8]> {
    let mut id = [0; 8];
    while id == [0; 8] {
        super::shadowsocks::crypto::random_bytes(&mut id)?;
    }
    Ok(id)
}

/// Frames outgoing datagrams; the xudp writer remembers that the destination
/// was already named.
pub(crate) struct PacketWriter {
    mode: PacketEncoding,
    named: bool,
    id: u16,
    global_id: Option<[u8; 8]>,
}

impl PacketWriter {
    pub(crate) fn new(mode: PacketEncoding) -> Self {
        Self {
            mode,
            named: false,
            id: 0,
            global_id: None,
        }
    }

    pub(super) fn xudp(id: u16, global_id: [u8; 8]) -> Self {
        Self {
            mode: PacketEncoding::Xudp,
            named: false,
            id,
            global_id: Some(global_id),
        }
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
            PacketEncoding::Trojan => put_trojan_packet(out, target, payload)?,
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
                out.extend_from_slice(&self.id.to_be_bytes());
                if self.named {
                    out.extend_from_slice(&[2, 1]); // Keep, opt
                } else {
                    out.extend_from_slice(&[1, 1, 2]); // New, opt, udp
                    let address_start = out.len();
                    put_addr_port(out, target)?;
                    out[address_start..].rotate_right(2);
                    if let Some(global_id) = self.global_id {
                        out.extend_from_slice(&global_id);
                    }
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
    ) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.mode {
                PacketEncoding::Trojan => {
                    let mut payload = Vec::new();
                    crate::inbound::proxy::read_trojan_packet(stream, &mut payload).await?;
                    return Ok(Some(payload));
                }
                PacketEncoding::LengthPrefixed => {
                    let mut len = [0u8; 2];
                    stream.read_exact(&mut len).await?;
                    let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                    stream.read_exact(&mut payload).await?;
                    return Ok(Some(payload));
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
                    return Ok(Some(body));
                }
                PacketEncoding::Xudp => {
                    let mut len = [0u8; 2];
                    stream.read_exact(&mut len).await?;
                    let meta_len = u16::from_be_bytes(len) as usize;
                    if !(4..=512).contains(&meta_len) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "xudp: invalid metadata length",
                        ));
                    }
                    let mut meta = [0; 512];
                    stream.read_exact(&mut meta[..meta_len]).await?;
                    match meta[2] {
                        3 => return Ok(None), // Explicit End closes this flow.
                        2 | 4 => {}
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "xudp: invalid status",
                            ));
                        }
                    }
                    let mut payload = Vec::new();
                    if meta[3] & 1 != 0 {
                        read_xudp_data(stream, &mut payload).await?;
                    }
                    // A KeepAlive (4) or option-only frame carries no datagram.
                    if meta[2] == 2 && !payload.is_empty() {
                        return Ok(Some(payload));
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
    spawn_packet_bridge_with_timeout(
        stream,
        peer,
        PacketWriter::new(mode),
        target,
        udp_bridge_timeout(),
        None,
    );
}

pub(super) fn spawn_vless_xudp(
    stream: AnyStream,
    peer: UdpSocket,
    target: Target,
    client: &Vless,
) -> io::Result<()> {
    let writer = PacketWriter::xudp(0, xudp_global_id()?);
    spawn_packet_bridge_with_timeout(
        stream,
        peer,
        writer,
        target,
        udp_bridge_timeout(),
        Some(Box::new(client.clone())),
    );
    Ok(())
}

fn spawn_packet_bridge_with_timeout(
    stream: AnyStream,
    peer: UdpSocket,
    writer: PacketWriter,
    target: Target,
    timeout: std::time::Duration,
    reconnect: Option<Box<Vless>>,
) {
    let (activity, idle) = tokio::sync::watch::channel(tokio::time::Instant::now());
    tokio::spawn(async move {
        tokio::select! {
            _ = relay_packets(stream, peer, writer, target, reconnect, activity) => {}
            _ = wait_bridge_idle(idle, timeout) => {}
        }
    });
}

async fn relay_packets(
    mut stream: AnyStream,
    peer: UdpSocket,
    mut out: PacketWriter,
    target: Target,
    reconnect: Option<Box<Vless>>,
    activity: tokio::sync::watch::Sender<tokio::time::Instant>,
) -> io::Result<()> {
    let mut input = PacketReader::new(out.mode);
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut framed = Vec::with_capacity(MAX_DATAGRAM + MAX_ADDR_PORT + 16);
    loop {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let upstream = async {
            loop {
                let n = peer.recv(&mut buf).await?;
                activity.send_replace(tokio::time::Instant::now());
                if let Err(err) = out.frame_into(&target, &buf[..n], &mut framed) {
                    if out.mode == PacketEncoding::Trojan
                        && err.kind() == io::ErrorKind::InvalidInput
                    {
                        continue;
                    }
                    return Err(err);
                }
                if writer.write_all(&framed).await.is_err() {
                    return Ok::<_, io::Error>(());
                }
            }
        };
        let downstream = async {
            loop {
                let packet = match input.read(&mut reader).await {
                    Ok(Some(packet)) => packet,
                    Ok(None) => return Ok(false),
                    Err(err) if err.kind() == io::ErrorKind::InvalidData => return Err(err),
                    Err(_) => return Ok(true),
                };
                activity.send_replace(tokio::time::Instant::now());
                peer.send(&packet).await?;
            }
        };
        tokio::select! {
            biased;
            result = downstream => if !result? { return Ok(()) },
            result = upstream => result?,
        }
        let Some(client) = &reconnect else {
            return Ok(());
        };
        drop((reader, writer));
        // Redial once, only on the next local datagram. A failed write may
        // already have reached the remote, so never replay the old packet.
        let n = peer.recv(&mut buf).await?;
        activity.send_replace(tokio::time::Instant::now());
        stream = client.dial(CMD_MUX, &target).await?;
        out.named = false;
        out.frame_into(&target, &buf[..n], &mut framed)?;
        stream.write_all(&framed).await?;
    }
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
