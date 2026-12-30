use std::io;
use std::sync::Arc;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::inbound::{AnyStream, Target};

pub(crate) fn server_endpoint(
    obj: &serde_json::Map<String, Value>,
    at: &str,
) -> anyhow::Result<(String, u16)> {
    let server = obj
        .get("server")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("{at}: missing server"))?
        .to_string();
    let port = obj
        .get("server_port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| anyhow::anyhow!("{at}: missing server_port"))?;
    Ok((server, port))
}

fn credentials(obj: &serde_json::Map<String, Value>) -> Option<(String, String)> {
    let username = obj.get("username").and_then(Value::as_str)?;
    let password = obj.get("password").and_then(Value::as_str)?;
    Some((username.to_string(), password.to_string()))
}

/// SOCKS, Shadowsocks and Trojan use the same address block.
pub(crate) fn put_target(out: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    match target {
        Target::Ip(addr) => match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        },
        Target::Domain(host, _) => {
            out.push(0x03);
            let raw = host.as_bytes();
            if raw.len() > 255 {
                return Err(io::Error::other("domain too long"));
            }
            out.push(raw.len() as u8);
            out.extend_from_slice(raw);
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    Ok(())
}

pub(crate) fn encode_target(target: &Target) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    put_target(&mut out, target)?;
    Ok(out)
}

/// socks outbound; `version` is 4 or 5 (5 by default), as in the reference.
pub struct Socks {
    server: String,
    port: u16,
    version: u8,
    credentials: Option<(String, String)>,
    pub(crate) handshake: u32,
    pub dial: crate::outbound::dial::DialOptions,
}

impl Socks {
    pub fn build(obj: &serde_json::Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        let version = match obj.get("version").and_then(Value::as_str) {
            None | Some("") => 5,
            Some("4") => 4,
            Some("5") => 5,
            Some(other) => anyhow::bail!("{at}: unknown socks version {other:?}"),
        };
        let (server, port) = server_endpoint(obj, at)?;
        Ok(Self {
            server,
            port,
            version,
            credentials: credentials(obj),
            handshake: crate::clash_state::policy::Limits::default().handshake,
            dial: crate::outbound::dial::DialOptions::parse(obj)?,
        })
    }

    pub async fn connect(&self, target: &Target) -> io::Result<AnyStream> {
        let mut stream = self
            .dial
            .connect_stream(&self.server, self.port, None, &[])
            .await?;
        if self.version == 4 {
            self.connect_v4(&mut stream, target).await?;
        } else {
            self.request_v5(&mut stream, Some(target)).await?;
        }
        Ok(stream)
    }

    /// SOCKS4/4a: the reference resolves the destination locally
    /// (`resolve: version == Version4`) and sends the IPv4 form; the 4a
    /// extension (a domain behind a 0.0.0.x address) is used when a name has
    /// no usable address.
    async fn connect_v4(&self, stream: &mut AnyStream, target: &Target) -> io::Result<()> {
        let request = match target {
            Target::Ip(addr) => socks4_request(target, Some(socks4_addr(addr.ip())?), None),
            Target::Domain(host, _) => socks4_request(target, resolve_ipv4(host).await, Some(host)),
        }?;
        stream.write_all(&request).await?;
        let mut reply = [0u8; 8];
        stream.read_exact(&mut reply).await?;
        if reply[1] != 0x5a {
            return Err(io::Error::other(format!(
                "socks4 connect failed: {}",
                reply[1]
            )));
        }
        Ok(())
    }

    async fn request_v5(
        &self,
        stream: &mut AnyStream,
        target: Option<&Target>,
    ) -> io::Result<Target> {
        if self.handshake == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let timeout = std::time::Duration::from_secs(self.handshake.into());
        tokio::time::timeout(timeout, async {
            self.handshake_v5(stream).await?;
            if let Some(target) = target {
                let mut request = vec![0x05, 0x01, 0x00];
                request.extend_from_slice(&encode_target(target)?);
                stream.write_all(&request).await?;
            } else {
                // 0.0.0.0:0 asks the server for its default UDP relay.
                stream
                    .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
            }
            read_socks5_reply(stream).await
        })
        .await?
    }

    /// Method negotiation and, when the server asks for it, username/password
    /// auth. Shared by CONNECT and UDP ASSOCIATE.
    async fn handshake_v5(&self, stream: &mut AnyStream) -> io::Result<()> {
        let methods: &[u8] = if self.credentials.is_some() {
            &[0x02]
        } else {
            &[0x00]
        };
        stream.write_all(&[0x05, methods.len() as u8]).await?;
        stream.write_all(methods).await?;
        let mut auth = [0u8; 2];
        stream.read_exact(&mut auth).await?;
        if auth[0] != 0x05 {
            return Err(io::Error::other("bad socks version from server"));
        }
        match auth[1] {
            0x00 => {}
            0x02 => {
                let Some((username, password)) = &self.credentials else {
                    return Err(io::Error::other("server requires auth"));
                };
                if username.len() > 255 || password.len() > 255 {
                    return Err(io::Error::other("credentials too long"));
                }
                let mut sub = vec![0x01, username.len() as u8];
                sub.extend_from_slice(username.as_bytes());
                sub.push(password.len() as u8);
                sub.extend_from_slice(password.as_bytes());
                stream.write_all(&sub).await?;
                let mut verdict = [0u8; 2];
                stream.read_exact(&mut verdict).await?;
                if verdict[1] != 0x00 {
                    return Err(io::Error::other("socks auth rejected"));
                }
            }
            _ => return Err(io::Error::other("no acceptable auth method")),
        }

        Ok(())
    }

    /// SOCKS5 UDP ASSOCIATE: the control connection names a relay endpoint and
    /// every datagram then carries its own `[RSV RSV FRAG][addr][port]` header.
    /// SOCKS4 has no datagram support at all.
    pub async fn connect_udp(&self, target: &Target) -> io::Result<tokio::net::UdpSocket> {
        if self.version == 4 {
            return Err(io::Error::other("socks4 has no udp support"));
        }
        let address = encode_target(target)?;
        let mut control = self
            .dial
            .connect_stream(&self.server, self.port, None, &[])
            .await?;
        let bound = self.request_v5(&mut control, None).await?;
        // A wildcard BND.ADDR names the SOCKS server itself.
        let relay = match bound {
            Target::Ip(addr) if addr.ip().is_unspecified() => {
                self.dial.proxy_target(&self.server, addr.port()).await?
            }
            other => other,
        };
        let socket = self.dial.connect_datagram(&relay).await?;
        let (local, peer) = crate::outbound::quic::udp_loopback_pair().await?;
        // the control connection has to stay open for the whole session
        let control_task = tokio::spawn(async move {
            let mut control = control;
            let mut sink = [0u8; 1];
            while let Ok(n) = control.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });

        let out_socket = std::sync::Arc::new(peer);
        let in_socket = std::sync::Arc::clone(&out_socket);
        let socket = std::sync::Arc::new(socket);
        let out_relay = std::sync::Arc::clone(&socket);
        let in_relay = std::sync::Arc::clone(&socket);
        let idle = std::time::Duration::from_secs(300);
        let in_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok(Ok(n)) = tokio::time::timeout(idle, in_relay.recv(&mut buf)).await else {
                    break;
                };
                if n < 4 || buf[2] != 0 {
                    // a fragment the relay did not reassemble
                    continue;
                }
                let Ok((_, offset)) = crate::inbound::shadowsocks::decode_target(&buf[3..n]) else {
                    continue;
                };
                if out_socket.send(&buf[3 + offset..n]).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            let mut datagram = Vec::with_capacity(64_000);
            datagram.extend_from_slice(&[0, 0, 0]);
            datagram.extend_from_slice(&address);
            let header_len = datagram.len();
            loop {
                let Ok(Ok(n)) = tokio::time::timeout(idle, in_socket.recv(&mut buf)).await else {
                    break;
                };
                datagram.truncate(header_len);
                datagram.extend_from_slice(&buf[..n]);
                if out_relay.send(&datagram).await.is_err() {
                    break;
                }
            }
            in_task.abort();
            control_task.abort();
        });
        Ok(local)
    }
}

/// The SOCKS4 address field: a plain IPv4 address, or the 0.0.0.1 marker with
/// the hostname appended when the name could not be resolved.
fn socks4_request(
    target: &Target,
    address: Option<std::net::Ipv4Addr>,
    hostname: Option<&str>,
) -> io::Result<Vec<u8>> {
    let mut request = vec![0x04, 0x01];
    request.extend_from_slice(&target.port().to_be_bytes());
    match address {
        Some(address) => request.extend_from_slice(&address.octets()),
        None => {
            let hostname = hostname.unwrap_or_default();
            if hostname.is_empty() {
                return Err(io::Error::other("socks4 needs an address or a name"));
            }
            if hostname.len() > 255 {
                return Err(io::Error::other("domain too long"));
            }
            request.extend_from_slice(&[0, 0, 0, 1]);
            request.extend_from_slice(hostname.as_bytes());
        }
    }
    request.push(0x00);
    Ok(request)
}

fn socks4_addr(ip: std::net::IpAddr) -> io::Result<std::net::Ipv4Addr> {
    match ip {
        std::net::IpAddr::V4(v4) => Ok(v4),
        // a mapped address keeps the SOCKS4 encoding possible
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .ok_or_else(|| io::Error::other("socks4 cannot reach an IPv6 destination")),
    }
}

/// A/AAAA lookup for the SOCKS4 destination; `None` when only a name is known.
async fn resolve_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let service = crate::dns::current()?;
    let addresses = service.resolve(host).await.ok()?;
    addresses.into_iter().find_map(|address| match address {
        std::net::IpAddr::V4(v4) => Some(v4),
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    })
}

/// http outbound: CONNECT tunnel, optionally wrapped in TLS.
pub struct HttpOut {
    server: String,
    port: u16,
    credentials: Option<(String, String)>,
    headers: String,
    tls: Option<Arc<crate::tls_client::TlsOptions>>,
    pub dial: crate::outbound::dial::DialOptions,
}

impl HttpOut {
    pub fn build(obj: &serde_json::Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        let (server, port) = server_endpoint(obj, at)?;
        let tls = crate::tls_client::TlsOptions::from_outbound(obj, &server, at)?;
        Ok(Self {
            server,
            port,
            credentials: credentials(obj),
            headers: String::new(),
            tls: tls.map(Arc::new),
            dial: crate::outbound::dial::DialOptions::parse(obj)?,
        })
    }

    pub(crate) fn set_connect_headers(&mut self, headers: &Value, at: &str) -> anyhow::Result<()> {
        use std::fmt::Write as _;
        let fields = headers
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}.headers: expected an object"))?;
        let mut seen = std::collections::HashSet::new();
        let mut encoded = String::new();
        for (name, value) in fields {
            let key = http::HeaderName::try_from(name.as_str())
                .map_err(|_| anyhow::anyhow!("{at}.headers: invalid header name"))?;
            anyhow::ensure!(
                !matches!(
                    key.as_str(),
                    "host"
                        | "proxy-authorization"
                        | "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "proxy-connection"
                        | "upgrade"
                        | "trailer"
                ) && seen.insert(key),
                "{at}.headers: duplicate or reserved CONNECT header"
            );
            let value = value
                .as_str()
                .filter(|v| http::HeaderValue::try_from(*v).is_ok())
                .ok_or_else(|| anyhow::anyhow!("{at}.headers: invalid header value"))?;
            write!(encoded, "{name}: {value}\r\n")?;
        }
        self.headers = encoded;
        Ok(())
    }

    pub async fn connect(&self, target: &Target) -> io::Result<AnyStream> {
        let mut stream = self
            .dial
            .connect_stream(&self.server, self.port, self.tls.as_deref(), &[b"http/1.1"])
            .await?;
        let authority = match target {
            Target::Ip(addr) => addr.to_string(),
            Target::Domain(host, port) => format!("{host}:{port}"),
        };
        if authority.contains(char::is_whitespace) || authority.contains('\0') {
            return Err(io::Error::other("invalid CONNECT authority"));
        }
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        request.push_str(&self.headers);
        if let Some((username, password)) = &self.credentials {
            use std::fmt::Write as _;
            let raw = format!("{username}:{password}");
            let encoded = base64_std(raw.as_bytes());
            let _ = write!(request, "Proxy-Authorization: Basic {encoded}\r\n");
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await?;
        let mut response = Vec::with_capacity(128);
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await?;
            response.push(byte[0]);
            if response.ends_with(b"\r\n\r\n") {
                break;
            }
            if response.len() > 16 * 1024 {
                return Err(io::Error::other("http proxy response too large"));
            }
        }
        let head = String::from_utf8_lossy(&response);
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or_default();
        if !status.starts_with('2') {
            return Err(io::Error::other(format!("http proxy refused: {status}")));
        }
        Ok(stream)
    }
}

pub(crate) fn base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Reads a SOCKS5 reply head and returns the bound address.
async fn read_socks5_reply(stream: &mut AnyStream) -> io::Result<Target> {
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(io::Error::other("bad socks version from server"));
    }
    if head[1] != 0x00 {
        return Err(io::Error::other(format!(
            "socks request failed: {}",
            head[1]
        )));
    }
    crate::inbound::proxy::read_target(stream).await
}
