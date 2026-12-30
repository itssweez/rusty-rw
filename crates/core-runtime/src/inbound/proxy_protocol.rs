//! Mandatory PROXY headers for TCP listeners behind a trusted load balancer.
//! Consume only the header, leaving the original TCP stream for TLS or splice.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const MAX_LINE: usize = 107;

pub(super) async fn source(
    stream: &mut TcpStream,
    peer: SocketAddr,
    enabled: bool,
) -> Option<SocketAddr> {
    if !enabled {
        return Some(peer);
    }
    match tokio::time::timeout(Duration::from_secs(5), read_header(stream)).await {
        Ok(Ok(addr)) => Some(addr),
        _ => {
            crate::logging::debug(format_args!("missing or invalid PROXY header from {peer}"));
            None
        }
    }
}

pub(super) async fn connect_fallback(
    target: &core_config::validate::FallbackTarget,
) -> io::Result<super::AnyStream> {
    if let Some(port) = target.port {
        let socket = TcpStream::connect((target.server.as_str(), port)).await?;
        socket.set_nodelay(true)?;
        return Ok(Box::new(socket));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut path = target.server.as_bytes().to_vec();
        if path.starts_with(b"@@") {
            // Xray's HAProxy-compatible abstract address occupies all of sun_path.
            path.remove(0);
            path.resize(108, 0);
        }
        if path.starts_with(b"@") {
            path[0] = 0;
        }
        let socket = tokio::net::UnixStream::connect(std::ffi::OsStr::from_bytes(&path)).await?;
        Ok(Box::new(socket))
    }
    #[cfg(not(unix))]
    Err(io::Error::other("Unix sockets are unavailable"))
}

pub(super) async fn write_header(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    version: u8,
    peer: SocketAddr,
    local: SocketAddr,
) -> io::Result<()> {
    let (src, dst) = (peer.ip().to_canonical(), local.ip().to_canonical());
    let family = match (src, dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => "TCP4",
        (IpAddr::V6(_), IpAddr::V6(_)) => "TCP6",
        _ => return Err(invalid()),
    };
    if version == 1 {
        let line = format!(
            "PROXY {family} {src} {dst} {} {}\r\n",
            peer.port(),
            local.port()
        );
        return stream.write_all(line.as_bytes()).await;
    }
    let mut header = Vec::with_capacity(52);
    header.extend_from_slice(SIGNATURE);
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            header.extend_from_slice(&[0x21, 0x11, 0, 12]);
            header.extend_from_slice(&src.octets());
            header.extend_from_slice(&dst.octets());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            header.extend_from_slice(&[0x21, 0x21, 0, 36]);
            header.extend_from_slice(&src.octets());
            header.extend_from_slice(&dst.octets());
        }
        _ => return Err(invalid()),
    }
    header.extend_from_slice(&peer.port().to_be_bytes());
    header.extend_from_slice(&local.port().to_be_bytes());
    stream.write_all(&header).await
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY header")
}

async fn read_header(stream: &mut TcpStream) -> io::Result<SocketAddr> {
    let mut prefix = [0; 12];
    stream.read_exact(&mut prefix).await?;
    if &prefix == SIGNATURE {
        return read_v2(stream).await;
    }
    if !prefix.starts_with(b"PROXY TCP") {
        return Err(invalid());
    }
    let mut line = [0; MAX_LINE];
    line[..prefix.len()].copy_from_slice(&prefix);
    let mut len = prefix.len();
    while len < MAX_LINE {
        // Peek so a coalesced ClientHello stays on the socket.
        let n = stream.peek(&mut line[len..]).await?;
        if n == 0 {
            break;
        }
        let end = line[len..len + n].iter().position(|b| *b == b'\n');
        let next = len + end.map_or(n, |i| i + 1);
        stream.read_exact(&mut line[len..next]).await?;
        len = next;
        if end.is_some() {
            return parse_v1(&line[..len]).ok_or_else(invalid);
        }
    }
    Err(invalid())
}

fn parse_v1(line: &[u8]) -> Option<SocketAddr> {
    let line = std::str::from_utf8(line).ok()?.strip_suffix("\r\n")?;
    let mut fields = line.strip_prefix("PROXY ")?.split(' ');
    let v4 = match fields.next()? {
        "TCP4" => true,
        "TCP6" => false,
        _ => return None,
    };
    let src: IpAddr = fields.next()?.parse().ok()?;
    let dst: IpAddr = fields.next()?.parse().ok()?;
    let port = |s: &str| {
        if s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u16>().ok()
    };
    let source_port = port(fields.next()?)?;
    port(fields.next()?)?;
    if fields.next().is_some() || src.is_ipv4() != v4 || dst.is_ipv4() != v4 {
        return None;
    }
    Some(SocketAddr::new(src, source_port))
}

pub(super) async fn unix_source(stream: &mut tokio::net::UnixStream) -> io::Result<SocketAddr> {
    let mut line = [0; MAX_LINE];
    stream.read_exact(&mut line[..12]).await?;
    if &line[..12] == SIGNATURE {
        return read_v2(stream).await;
    }
    if line.starts_with(b"PROXY TCP") {
        // UnixStream has no peek. Stop at LF to leave the handshake intact.
        for i in 12..MAX_LINE {
            line[i] = stream.read_u8().await?;
            if line[i] == b'\n' {
                return parse_v1(&line[..=i]).ok_or_else(invalid);
            }
        }
    }
    Err(invalid())
}

async fn read_v2(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<SocketAddr> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[2], header[3]]) as usize;
    // Only PROXY commands carrying addresses for TCP streams.
    let addr_len = match (header[0], header[1]) {
        (0x21, 0x11) => 12,
        (0x21, 0x21) => 36,
        _ => return Err(invalid()),
    };
    if !(addr_len..=4096).contains(&len) {
        return Err(invalid());
    }
    let mut payload = vec![0; len];
    stream.read_exact(&mut payload).await?;
    let mut tlvs = &payload[addr_len..];
    while !tlvs.is_empty() {
        let [_, hi, lo, rest @ ..] = tlvs else {
            return Err(invalid());
        };
        let size = u16::from_be_bytes([*hi, *lo]) as usize;
        tlvs = rest.get(size..).ok_or_else(invalid)?;
    }
    let ip = if addr_len == 12 {
        IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&payload[..4]).unwrap()))
    } else {
        IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&payload[..16]).unwrap(),
        ))
    };
    let port = u16::from_be_bytes([payload[addr_len - 4], payload[addr_len - 3]]);
    Ok(SocketAddr::new(ip, port))
}
