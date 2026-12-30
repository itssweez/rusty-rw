use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::Instant;

use crate::clash_state;
use crate::inbound::udp::{DEFAULT_UDP_TIMEOUT, DatagramFrame, Reply, StopHub, UdpHub};
use crate::inbound::{
    ClientConn, Target, dial_tracked, drive_authenticated, network_includes_udp, pump_conn_tracked,
    require_u16, socks_failure_reply, socks_success_reply,
};
use crate::logging;
use crate::route::{ConnContext, Decision, Router};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flavor {
    Mixed,
    Http,
}

impl Flavor {
    fn name(self) -> &'static str {
        match self {
            Flavor::Mixed => "mixed",
            Flavor::Http => "http",
        }
    }
}

/// HTTP listener, also serving SOCKS4/4a/5 in mixed mode.
pub struct Mixed {
    connections: super::Connections,
    listener: Arc<TcpListener>,
    proxy_protocol: bool,
    tag: String,
    users: Arc<Vec<(String, String)>>,
    tls: Option<Arc<super::tls::ServerTls>>,
    router: Arc<Router>,
    udp: bool,
    flavor: Flavor,
}

pub(super) fn accounts(obj: &serde_json::Map<String, Value>) -> Vec<(String, String)> {
    obj.get("users")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|u| {
                    let username = u.get("username")?.as_str()?.to_string();
                    let password = u.get("password")?.as_str()?.to_string();
                    Some((username, password))
                })
                .collect()
        })
        .unwrap_or_default()
}

impl Mixed {
    pub async fn bind(obj: &Value, router: Arc<Router>) -> anyhow::Result<Self> {
        Self::bind_as(obj, router, Flavor::Mixed).await
    }

    pub async fn bind_as(obj: &Value, router: Arc<Router>, flavor: Flavor) -> anyhow::Result<Self> {
        Self::bind_with(obj, router, flavor, &mut Default::default())
    }

    pub(crate) fn bind_with(
        obj: &Value,
        router: Arc<Router>,
        flavor: Flavor,
        sockets: &mut super::Sockets,
    ) -> anyhow::Result<Self> {
        let tls = if flavor == Flavor::Http {
            super::tls::ServerTls::from_inbound(obj, "inbound[http]")?
        } else {
            None
        };
        let obj = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("inbound: must be an object"))?;
        let tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or(flavor.name());
        let at = format!("inbound[{tag}]");
        let port = require_u16(obj, "listen_port", &at)?;
        let host = obj
            .get("listen")
            .and_then(Value::as_str)
            .unwrap_or("127.0.0.1");
        let ip: IpAddr = host
            .parse()
            .map_err(|_| anyhow::anyhow!("{at}: invalid listen address {host:?}"))?;
        let listener = sockets.tcp(SocketAddr::new(ip, port), obj)?;
        let users = accounts(obj);
        logging::info(format_args!(
            "inbound {}[{tag}] listening at {ip}:{port}",
            flavor.name()
        ));
        Ok(Self {
            connections: sockets.sessions.connections(),
            listener,
            proxy_protocol: obj
                .get("proxy_protocol")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            tag: tag.to_string(),
            users: Arc::new(users),
            tls,
            router,
            udp: network_includes_udp(obj),
            flavor,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn serve(self) {
        let mut connections = self.connections.lock().await;
        loop {
            match self.listener.accept().await {
                Ok((mut stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    let router = Arc::clone(&self.router);
                    let users = Arc::clone(&self.users);
                    let tls = self.tls.clone();
                    let tag = self.tag.clone();
                    let udp = self.udp;
                    let flavor = self.flavor;
                    let proxy_protocol = self.proxy_protocol;
                    while connections.try_join_next().is_some() {}
                    connections.spawn(async move {
                        let Some(peer) =
                            super::proxy_protocol::source(&mut stream, peer, proxy_protocol).await
                        else {
                            return;
                        };
                        let result = if let Some(tls) = tls {
                            let local = stream.local_addr().unwrap_or(peer);
                            async {
                                let stream = tls.accept_from(stream, Some((peer, local))).await?;
                                let client = ClientConn::framed(Box::new(stream), local);
                                http(client, None, peer, &tag, &users, &router).await
                            }
                            .await
                        } else {
                            handle_conn(stream, peer, &tag, &users, &router, udp, flavor).await
                        };
                        if let Err(err) = result {
                            logging::debug(format_args!("mixed[{tag}] {peer}: {err}"));
                        }
                    });
                }
                Err(err) => {
                    super::serve_stalled(&format!("mixed[{}] accept", self.tag), &err).await;
                }
            }
        }
    }
}

fn http_socks_deadline(tag: &str) -> Instant {
    let limits = clash_state::policy::limits_for(Some(tag), None);
    Instant::now() + std::time::Duration::from_secs(limits.handshake.into())
}

async fn handle_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: &str,
    users: &[(String, String)],
    router: &Arc<Router>,
    udp: bool,
    flavor: Flavor,
) -> io::Result<()> {
    let deadline = http_socks_deadline(tag);
    match super::before(deadline, stream.read_u8()).await? {
        0x05 if flavor == Flavor::Mixed => {
            socks5(stream, peer, tag, users, router, udp, deadline).await
        }
        0x04 if flavor == Flavor::Mixed => socks4(stream, peer, tag, users, router, deadline).await,
        0x04 | 0x05 => Err(io::Error::other("socks request on an http inbound")),
        byte => {
            http(
                ClientConn::http(stream),
                Some((byte, deadline)),
                peer,
                tag,
                users,
                router,
            )
            .await
        }
    }
}

/// SOCKS4 / SOCKS4a CONNECT: `[4][1][port:2][ip:4][userid]\0`, and for 4a an ip
/// of `0.0.0.x` followed by `[domain]\0`. The reply is `[0][code][port:2][ip:4]`
/// with 90 for granted and 91 for rejected, written once the upstream is up.
/// With users configured the userid has to name a user whose password is empty,
/// because SOCKS4 has nowhere to put one (the reference verifies `(userid, "")`).
async fn socks4(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: &str,
    users: &[(String, String)],
    router: &Arc<Router>,
    deadline: Instant,
) -> io::Result<()> {
    const GRANTED: u8 = 90;
    const REJECTED: u8 = 91;
    let mut head = [0u8; 7];
    super::before(deadline, stream.read_exact(&mut head)).await?;
    // best effort: the client may be gone already
    async fn reject(stream: &mut TcpStream) {
        let _ = stream.write_all(&[0u8, REJECTED, 0, 0, 0, 0, 0, 0]).await;
    }
    if head[0] != 1 {
        reject(&mut stream).await;
        return Err(io::Error::other("only CONNECT is supported"));
    }
    let port = u16::from_be_bytes([head[1], head[2]]);
    let ip = [head[3], head[4], head[5], head[6]];
    let userid = super::before(deadline, read_cstring(&mut stream)).await?;
    let domain = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
        Some(super::before(deadline, read_cstring(&mut stream)).await?)
    } else {
        None
    };
    let mut auth_user = None;
    if !users.is_empty() {
        let name = String::from_utf8_lossy(&userid).into_owned();
        if !users.iter().any(|(u, p)| *u == name && p.is_empty()) {
            reject(&mut stream).await;
            return Err(io::Error::other("auth failed"));
        }
        auth_user = Some(name);
    }
    let target = match domain {
        Some(host) => Target::Domain(
            String::from_utf8(host).map_err(|_| io::Error::other("bad domain"))?,
            port,
        ),
        None => Target::Ip(SocketAddr::new(IpAddr::V4(ip.into()), port)),
    };
    let granted = [0u8, GRANTED, head[1], head[2], ip[0], ip[1], ip[2], ip[3]];

    // no lazy SOCKS5 reply on this connection: the reply is ours to write
    let mut client = ClientConn::http(stream);
    let mut ctx = ConnContext::new(tag, peer, target, "tcp");
    ctx.local = client.local;
    ctx.auth_user = auth_user;
    let inner = router.inner();
    let decision = match inner.route_walk(Some(&mut client), &mut ctx).await {
        Ok(decision) => decision,
        Err(err) => {
            let _ = client
                .write_all(&[0u8, REJECTED, head[1], head[2], ip[0], ip[1], ip[2], ip[3]])
                .await;
            return Err(err);
        }
    };
    match decision {
        Decision::HijackDns => {
            client.write_all(&granted).await?;
            super::serve_dns(client, &ctx, router, inner).await
        }
        Decision::Outbound(idx) => match dial_tracked(router, inner, &ctx, idx).await {
            Ok((conn, tracker)) => {
                client.write_all(&granted).await?;
                logging::info(format_args!(
                    "socks[{tag}] {peer} CONNECT {}",
                    ctx.destination
                ));
                pump_conn_tracked(client, conn, &ctx.sniff_prefix, Some(&tracker)).await
            }
            Err(err) => {
                let _ = client
                    .write_all(&[0u8, REJECTED, head[1], head[2], ip[0], ip[1], ip[2], ip[3]])
                    .await;
                Err(err)
            }
        },
    }
}

/// A NUL-terminated field of a SOCKS4 request, without the NUL. Capped, because
/// the peer controls how long it runs.
async fn read_cstring(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    const MAX: usize = 1024;
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        if byte[0] == 0 {
            return Ok(out);
        }
        if out.len() >= MAX {
            return Err(io::Error::other("socks4 field too long"));
        }
        out.push(byte[0]);
    }
}

async fn socks5(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: &str,
    users: &[(String, String)],
    router: &Arc<Router>,
    udp: bool,
    deadline: Instant,
) -> io::Result<()> {
    let (target, auth_user) =
        super::before(deadline, socks5_request(&mut stream, users, udp)).await?;
    let Some(target) = target else {
        return socks_udp_associate(stream, peer, tag, router, auth_user).await;
    };
    let local = stream.local_addr()?;
    let client = ClientConn::socks(stream, socks_success_reply(local));
    drive_authenticated(client, peer, target, tag, router, auth_user).await
}

async fn socks5_request(
    stream: &mut TcpStream,
    users: &[(String, String)],
    udp: bool,
) -> io::Result<(Option<Target>, Option<String>)> {
    let mut nmethods = [0u8; 1];
    stream.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; usize::from(nmethods[0])];
    stream.read_exact(&mut methods).await?;

    let auth_ok = if users.is_empty() {
        methods.contains(&0x00)
    } else {
        methods.contains(&0x02)
    };
    if !auth_ok {
        stream.write_all(&[0x05, 0xFF]).await?;
        return Err(io::Error::other("no acceptable auth method"));
    }

    let mut auth_user: Option<String> = None;
    if users.is_empty() {
        stream.write_all(&[0x05, 0x00]).await?;
    } else {
        stream.write_all(&[0x05, 0x02]).await?;
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x01 {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err(io::Error::other("unsupported auth subnegotiation"));
        }
        let mut username = vec![0u8; usize::from(head[1])];
        stream.read_exact(&mut username).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut password = vec![0u8; usize::from(plen[0])];
        stream.read_exact(&mut password).await?;
        let ok = users.iter().any(|(u, p)| {
            u.as_bytes() == username.as_slice() && p.as_bytes() == password.as_slice()
        });
        stream.write_all(&[0x01, u8::from(!ok)]).await?;
        if !ok {
            return Err(io::Error::other("auth failed"));
        }
        auth_user = String::from_utf8(username).ok();
    }

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(io::Error::other("bad socks version in request"));
    }
    if head[1] == 0x03 {
        // UDP ASSOCIATE — the requested address is only a client hint; the
        // relay replies from its own socket and reads the real source from
        // each datagram (reference socks inbound `ListenPacket`).
        consume_socks_addr(stream, head[3]).await?;
        if !udp {
            stream.write_all(&socks_failure_reply(0x07)).await?;
            return Err(io::Error::other("udp not enabled in network field"));
        }
        return Ok((None, auth_user));
    }
    if head[1] != 0x01 {
        stream.write_all(&socks_failure_reply(0x07)).await?;
        return Err(io::Error::other("only CONNECT is supported"));
    }
    let target = match head[3] {
        0x01 => {
            let mut raw = [0u8; 6];
            stream.read_exact(&mut raw).await?;
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]));
            let port = u16::from_be_bytes([raw[4], raw[5]]);
            Target::Ip(SocketAddr::new(ip, port))
        }
        0x04 => {
            let mut raw = [0u8; 18];
            stream.read_exact(&mut raw).await?;
            let ip = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&raw[0..16]).expect("fixed slice"),
            ));
            let port = u16::from_be_bytes([raw[16], raw[17]]);
            Target::Ip(SocketAddr::new(ip, port))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut host = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut host).await?;
            let mut port_raw = [0u8; 2];
            stream.read_exact(&mut port_raw).await?;
            let host = String::from_utf8(host).map_err(|_| io::Error::other("bad domain"))?;
            Target::Domain(host, u16::from_be_bytes(port_raw))
        }
        _ => {
            stream
                .write_all(&crate::inbound::socks_failure_reply(0x08))
                .await?;
            return Err(io::Error::other("unsupported address type"));
        }
    };

    Ok((Some(target), auth_user))
}

/// Consume a SOCKS5 address (ATYP + addr + port) from the control stream;
/// the ASSOCIATE hint is informational only (reference socks inbound).
async fn consume_socks_addr(stream: &mut TcpStream, atyp: u8) -> io::Result<()> {
    match atyp {
        0x01 => {
            let mut raw = [0u8; 6];
            stream.read_exact(&mut raw).await?;
        }
        0x04 => {
            let mut raw = [0u8; 18];
            stream.read_exact(&mut raw).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut rest).await?;
        }
        _ => {
            stream.write_all(&socks_failure_reply(0x08)).await?;
            return Err(io::Error::other("unsupported address type"));
        }
    }
    Ok(())
}

/// Each SOCKS5 UDP association owns its flows until the TCP control
/// connection closes (RFC 1928 §7).
async fn socks_udp_associate(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: &str,
    router: &Arc<Router>,
    auth_user: Option<String>,
) -> io::Result<()> {
    let local = stream.local_addr()?;
    let relay = Arc::new(UdpSocket::bind(SocketAddr::new(local.ip(), 0)).await?);
    let relay_addr = relay.local_addr()?;
    let bnd_ip = if local.ip().is_unspecified() {
        peer.ip()
    } else {
        local.ip()
    };
    let bnd = SocketAddr::new(bnd_ip, relay_addr.port());
    stream.write_all(&socks_success_reply(bnd)).await?;
    logging::info(format_args!("mixed[{tag}] UDP ASSOCIATE relay {bnd}"));

    let owner = StopHub(UdpHub::with_metadata(
        Arc::clone(router),
        DEFAULT_UDP_TIMEOUT,
        DatagramFrame::Socks,
        auth_user,
        Some(local),
        None,
    ));
    let hub = &owner.0;
    let client_ip = peer.ip().to_canonical();
    let packets = async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match relay.recv_from(&mut buf).await {
                Ok((_, source)) if source.ip().to_canonical() != client_ip => continue,
                Ok((n, source)) => match parse_socks_udp_datagram(&buf[..n]) {
                    Some((target, offset)) => {
                        if let Err(err) = hub
                            .handle_target(
                                Reply::Socket(Arc::downgrade(&relay)),
                                source,
                                &target,
                                &buf[offset..n],
                                tag,
                            )
                            .await
                        {
                            logging::debug(format_args!("mixed[{tag}] udp relay {source}: {err}"));
                        }
                    }
                    None => logging::debug(format_args!(
                        "mixed[{tag}] udp relay: invalid datagram ({n}B)"
                    )),
                },
                Err(err) => {
                    logging::debug(format_args!("mixed[{tag}] udp relay recv: {err}"));
                    return;
                }
            }
        }
    };
    let control = async {
        let mut byte = [0u8; 1];
        while matches!(stream.read(&mut byte).await, Ok(1)) {}
    };
    tokio::select! {
        _ = packets => {}
        _ = control => {}
    }
    Ok(())
}

/// `[RSV][RSV][FRAG][ATYP][ADDR][PORT][payload]` → (destination, payload
/// offset). Routing selects the resolver.
fn parse_socks_udp_datagram(data: &[u8]) -> Option<(Target, usize)> {
    let (target, used) = super::shadowsocks::decode_target(data.strip_prefix(&[0, 0, 0])?).ok()?;
    let target = match target {
        Target::Domain(host, port) => {
            if host.is_empty() || host.contains(char::REPLACEMENT_CHARACTER) {
                return None;
            }
            host.parse()
                .map(|ip| Target::Ip(SocketAddr::new(ip, port)))
                .unwrap_or(Target::Domain(host, port))
        }
        ip => ip,
    };
    Some((target, used + 3))
}

/// Hop-by-hop headers removed before forwarding (RFC 9110 §7.6.1 +
/// reference `removeHopByHopHeaders`).
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub(super) async fn http(
    mut stream: ClientConn,
    first: Option<(u8, Instant)>,
    peer: SocketAddr,
    tag: &str,
    users: &[(String, String)],
    router: &Arc<Router>,
) -> io::Result<()> {
    let (first_byte, deadline) = match first {
        Some(first) => first,
        None => {
            let deadline = http_socks_deadline(tag);
            (super::before(deadline, stream.read_u8()).await?, deadline)
        }
    };
    let head = super::before(deadline, read_http_head(&mut stream, first_byte)).await?;
    let mut head = String::from_utf8_lossy(&head).into_owned();
    loop {
        let auth_user = proxy_auth_user(&head, users);
        if !users.is_empty() && auth_user.is_none() {
            stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"tachyon\"\r\n\
                      Content-Length: 0\r\n\r\n",
                )
                .await?;
            return Err(io::Error::other("proxy auth failed"));
        }

        let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
        if parts
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("CONNECT"))
        {
            let authority = parts.next().unwrap_or_default();
            return http_connect(stream, peer, tag, router, authority, auth_user).await;
        }

        let Some(mut request) = parse_request_line(&head) else {
            stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        };
        let target = to_target(&request.host, request.port);
        let mut ctx = ConnContext::new(tag, peer, target, "tcp");
        ctx.protocol = Some("http".to_string());
        ctx.domain = Some(request.host.clone());
        ctx.local = stream.local;
        ctx.auth_user = auth_user;
        let inner = router.inner();
        ctx.http_attrs = inner.http_attrs(head.as_bytes());
        let decision = inner.route_walk::<ClientConn>(None, &mut ctx).await?;
        let Decision::Outbound(idx) = decision else {
            stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Err(io::Error::other(
                "hijack-dns not supported for http forward",
            ));
        };
        // A kick must also stop the Shadowsocks relay behind the HTTP stream.
        let mut tasks = crate::TaskGuard::default();
        let (mut conn, tracker) = match dial_tracked(router, inner, &ctx, idx).await {
            Ok((conn, tracker)) => (conn.into_plain_with(Some(&mut tasks))?, tracker),
            Err(err) => {
                logging::debug(format_args!(
                    "mixed[{tag}] {peer} dial {}: {err}",
                    ctx.destination
                ));
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(err);
            }
        };
        logging::info(format_args!(
            "mixed[{tag}] {peer} HTTP {} {}{}",
            request.method, ctx.destination, request.path
        ));
        let close = tracker.close_signal();
        loop {
            let next = tokio::select! {
                _ = close.wait() => return Ok(()),
                _ = tracker.inactive(tracker.limits.idle) => return Ok(()),
                result = http_forward(&mut stream, &mut conn, &tracker, &request, &head) => result?,
            };
            let Some(next) = next else {
                return Ok(());
            };
            head = String::from_utf8_lossy(&next).into_owned();
            // Re-route when the next request belongs to a different host or account.
            let Some(parsed) = parse_request_line(&head) else {
                break;
            };
            if ctx.http_attrs.is_some()
                || parsed.host != request.host
                || parsed.port != request.port
                || proxy_auth_user(&head, users) != ctx.auth_user
            {
                break;
            }
            request = parsed;
        }
    }
}

async fn http_connect(
    mut stream: ClientConn,
    peer: SocketAddr,
    tag: &str,
    router: &Arc<Router>,
    authority: &str,
    auth_user: Option<String>,
) -> io::Result<()> {
    let Some((host, port)) = authority.rsplit_once(':') else {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(io::Error::other("CONNECT without port"));
    };
    let port: u16 = port.parse().map_err(|_| io::Error::other("bad port"))?;
    let target = if host.parse::<IpAddr>().is_ok() {
        Target::Ip(SocketAddr::new(host.parse().expect("checked"), port))
    } else {
        Target::Domain(host.to_string(), port)
    };

    // Reference serves the 200 before route/dial; a later failure just closes.
    stream
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;

    drive_authenticated(stream, peer, target, tag, router, auth_user).await
}

/// Forward one absolute-form request and read the next header if the connection stays open.
async fn http_forward(
    stream: &mut ClientConn,
    conn: &mut crate::inbound::AnyStream,
    tracker: &clash_state::ConnHandle,
    request: &ParsedRequest,
    head: &str,
) -> io::Result<Option<Vec<u8>>> {
    // The header was read before we knew which outbound to charge.
    tracker.add_upload(head.len() as u64);
    let mut client = super::Counted {
        inner: stream,
        tracker,
    };
    let body = read_exact_body(&mut client, content_length(head)).await?;
    let keep = request_wants_keep_alive(&request.version, head);
    let rewritten = rewrite_request(
        &request.method,
        &request.path,
        &request.version,
        head,
        &body,
        keep,
    );
    conn.write_all(&rewritten).await?;

    let (resp_head, resp_body_len, resp_chunked) = match read_response_head(conn).await {
        Ok(v) => v,
        Err(_) => {
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(None);
        }
    };
    client.write_all(&resp_head).await?;
    if resp_chunked {
        forward_chunked(conn, &mut client).await?;
    } else if let Some(len) = resp_body_len {
        copy_exact(conn, &mut client, len).await?;
    } else {
        tokio::io::copy(conn, &mut client).await?;
        return Ok(None);
    }
    if !keep || !response_keep_alive(&String::from_utf8_lossy(&resp_head)) {
        return Ok(None);
    }
    Ok(read_http_head_any(stream).await.ok())
}

struct ParsedRequest {
    method: String,
    host: String,
    port: u16,
    path: String,
    version: String,
}

fn parse_request_line(head: &str) -> Option<ParsedRequest> {
    let request_line = head.lines().next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let uri = parts.next()?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let (host, port, path) = parse_forward_uri(&uri)?;
    Some(ParsedRequest {
        method,
        host,
        port,
        path,
        version,
    })
}

fn to_target(host: &str, port: u16) -> Target {
    if let Ok(ip) = host.parse::<IpAddr>() {
        Target::Ip(SocketAddr::new(ip, port))
    } else {
        Target::Domain(host.to_string(), port)
    }
}

async fn copy_exact<S, D>(src: &mut S, dst: &mut D, mut left: u64) -> io::Result<()>
where
    S: tokio::io::AsyncRead + Unpin,
    D: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 16 * 1024];
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let n = src.read(&mut buf[..want]).await?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).await?;
        left -= n as u64;
    }
    Ok(())
}

/// `http`/`ws` absolute-form URI → (host, port, path); default port 80;
/// path defaults to `/` (reference `forwardDestination`).
fn parse_forward_uri(uri: &str) -> Option<(String, u16, String)> {
    let rest = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("ws://"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() => (h.to_string(), p.parse().ok()?),
        Some((h, _)) => (h.to_string(), 80),
        None => (authority.to_string(), 80),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path))
}

fn content_length(head: &str) -> u64 {
    for line in head.lines() {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            return value.trim().parse::<u64>().unwrap_or(0);
        }
    }
    0
}

fn request_wants_keep_alive(version: &str, head: &str) -> bool {
    let connection = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("connection")
            .then(|| value.trim().to_ascii_lowercase())
    });
    if version.eq_ignore_ascii_case("HTTP/1.0") {
        connection
            .as_deref()
            .is_some_and(|v| v.contains("keep-alive"))
    } else {
        connection.as_deref() != Some("close")
    }
}

fn response_keep_alive(resp_head: &str) -> bool {
    for line in resp_head.lines() {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("connection")
        {
            return !value.trim().eq_ignore_ascii_case("close");
        }
    }
    true
}

fn rewrite_request(
    method: &str,
    path: &str,
    version: &str,
    head: &str,
    body: &[u8],
    keep_alive: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + body.len() + 64);
    out.extend_from_slice(format!("{method} {path} {version}\r\n").as_bytes());
    let mut connection_set = false;
    for line in head.lines().skip(1) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let name = line.split(':').next().unwrap_or("").trim();
        if name.eq_ignore_ascii_case("connection") {
            connection_set = true;
        }
        if HOP_BY_HOP.contains(&name.to_ascii_lowercase().as_str()) {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !connection_set {
        if keep_alive {
            out.extend_from_slice(b"Connection: keep-alive\r\n");
        } else {
            out.extend_from_slice(b"Connection: close\r\n");
        }
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    out.extend_from_slice(body);
    out
}

async fn read_http_head(stream: &mut ClientConn, first_byte: u8) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [first_byte];
    loop {
        head.extend_from_slice(&byte);
        if head.len() > 16 * 1024 {
            return Err(io::Error::other("http header too large"));
        }
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
        if stream.read_exact(&mut byte).await.is_err() {
            if head.is_empty() {
                return Err(io::Error::other("empty http head"));
            }
            return Ok(head);
        }
    }
}

async fn read_http_head_any<S>(stream: &mut S) -> io::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            if head.is_empty() {
                return Err(io::Error::other("eof"));
            }
            return Ok(head);
        }
        head.extend_from_slice(&byte);
        if head.len() > 16 * 1024 {
            return Err(io::Error::other("http header too large"));
        }
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
}

async fn read_exact_body<S>(stream: &mut S, len: u64) -> io::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut body = Vec::new();
    if len == 0 {
        return Ok(body);
    }
    let mut buf = vec![0u8; 16 * 1024];
    while (body.len() as u64) < len {
        let want = ((len - body.len() as u64) as usize).min(buf.len());
        let n = stream.read(&mut buf[..want]).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    Ok(body)
}

async fn read_response_head<S>(stream: &mut S) -> io::Result<(Vec<u8>, Option<u64>, bool)>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::other("eof in response head"));
        }
        head.extend_from_slice(&byte);
        if head.len() > 64 * 1024 {
            return Err(io::Error::other("response head too large"));
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut content_len = None;
    let mut chunked = false;
    for line in text.lines() {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_len = value.trim().parse::<u64>().ok();
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    Ok((head, content_len, chunked))
}

async fn forward_chunked<S, D>(src: &mut S, dst: &mut D) -> io::Result<()>
where
    S: tokio::io::AsyncRead + Unpin,
    D: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Forward every byte of the chunked body until the terminating 0-chunk.
    // Chunk framing is preserved verbatim (we never re-frame).
    let mut buf = vec![0u8; 16 * 1024];
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            dst.write_all(&pending).await?;
            return Ok(());
        }
        pending.extend_from_slice(&buf[..n]);
        dst.write_all(&buf[..n]).await?;
        // Look for the terminator only when it could plausibly be present.
        if pending.windows(5).any(|w| w == b"0\r\n\r\n") {
            // May be a false positive inside payload; require it at a
            // position that follows only CRLF-delimited chunk boundaries.
            // For parity with reference (raw pump until upstream closes the
            // message) we only stop if the last 5 bytes are the terminator.
            if pending.ends_with(b"0\r\n\r\n") {
                return Ok(());
            }
        }
        // Cap scan window so we do not grow unbounded on long streams.
        if pending.len() > 64 * 1024 {
            pending.drain(..pending.len() - 8 * 1024);
        }
    }
}

fn proxy_auth_user(head_text: &str, users: &[(String, String)]) -> Option<String> {
    if users.is_empty() {
        return None;
    }
    let value = head_text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("proxy-authorization")
            .then(|| value.trim())
    })?;
    let (scheme, b64) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = crate::outbound::shadowsocks::crypto::decode_base64_std(b64.trim()).ok()?;
    let (user, password) = std::str::from_utf8(&raw).ok()?.split_once(':')?;
    users
        .iter()
        .find(|(u, p)| u == user && p == password)
        .map(|(u, _)| u.clone())
}
