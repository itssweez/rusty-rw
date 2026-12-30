//! Server inbounds for the proxy protocols (F5): accept, authenticate, and hand
//! the connection to the router the way the reference's `newConnectionEx` does.
//!
//! The request heads are the mirror image of what our own outbounds write, so
//! the test for each of them is our client against our server over a real
//! socket -- no fixture, no mock.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use core_config::validate::Fallbacks;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::handshake_deadline;
use super::tls::ServerTls;
use super::transport::Transport;
use super::udp::{DatagramFrame, relay_stream_datagrams};
use crate::inbound::{AnyStream, AnyWrite, ClientConn, Target, drive_authenticated, parse_listen};
use crate::logging;
use crate::outbound::packet::TROJAN_UDP;
use crate::outbound::vless_enc::ServerInstance;
use crate::route::Router;

/// Request command bytes (`vmess.CommandTCP` and friends).
pub(crate) const COMMAND_TCP: u8 = 0x01;
pub(crate) const COMMAND_UDP: u8 = 0x02;
/// trojan numbers its mux command 0x7f (`transport/trojan/protocol.go`).
pub(crate) const COMMAND_MUX: u8 = 0x7f;

/// VLESS command 3 carries Xray Mux.Cool/XUDP, not sing-mux H2MUX.
const VLESS_COMMAND_MUX: u8 = 0x03;

/// The answer head the server puts in front of the first payload: version and
/// addons length, both zero (`serverConn.Write`).
const RESPONSE_HEAD: [u8; 2] = [0x00, 0x00];

pub(crate) type UserUpdate = Box<dyn FnOnce() + Send>;
enum UserChange<'a> {
    Replace,
    Patch {
        removed: Vec<Value>,
        added: &'a mut Vec<Value>,
    },
}
type Prepare = dyn Fn(&Value, UserChange<'_>) -> anyhow::Result<UserUpdate> + Send + Sync;

/// The runtime serializes changes. Prepare all affected tables before publishing any.
pub(crate) struct UserTable(Box<Prepare>);

impl UserTable {
    pub(super) fn new<T, K, V>(
        sender: &watch::Sender<T>,
        parse: fn(&Value, &str) -> anyhow::Result<T>,
        users: fn(&T) -> &HashMap<K, V>,
        users_mut: fn(&mut T) -> &mut HashMap<K, V>,
    ) -> Self
    where
        T: Send + Sync + 'static,
        K: Eq + std::hash::Hash + Send + 'static,
        V: PartialEq + Send + 'static,
    {
        let sender = sender.clone();
        Self(Box::new(move |obj, change| {
            let at = obj.get("tag").and_then(Value::as_str).unwrap_or("inbound");
            let sender = sender.clone();
            let UserChange::Patch { removed, added } = change else {
                let next = parse(obj, at)?;
                return Ok(Box::new(move || {
                    sender.send_replace(next);
                }));
            };

            // Parse only the changed users with the same per-listener defaults.
            let mut subset = Value::Object(Default::default());
            for field in ["method", "password", "default_flow"] {
                if let Some(value) = obj.get(field) {
                    subset[field] = value.clone();
                }
            }
            let mut parse_batch = |batch: Vec<Value>| -> anyhow::Result<_> {
                if batch.is_empty() {
                    return Ok(HashMap::new());
                }
                subset["users"] = Value::Array(batch);
                let mut parsed = parse(&subset, at)?;
                Ok(std::mem::take(users_mut(&mut parsed)))
            };
            let removed = parse_batch(removed)?;
            let added_table = parse_batch(std::mem::take(added))?;
            if !added_table.is_empty() {
                *added = std::mem::take(subset["users"].as_array_mut().unwrap());
            }
            let added = added_table;
            {
                let table = sender.borrow();
                let current = users(&table);
                for (key, old) in &removed {
                    anyhow::ensure!(current.get(key) == Some(old), "{at}: stale user credential");
                }
                // Validate against the keys left after *all* removals, allowing swaps.
                for key in added.keys() {
                    anyhow::ensure!(
                        !current.contains_key(key) || removed.contains_key(key),
                        "{at}: duplicate user credential"
                    );
                }
            }
            Ok(Box::new(move || {
                sender.send_if_modified(|table| {
                    let current = users_mut(table);
                    for key in removed.keys() {
                        current.remove(key);
                    }
                    current.extend(added);
                    // New authentications use borrow(). Pure additions revoke nothing,
                    // so there is no need to wake every active connection.
                    !removed.is_empty()
                });
            }))
        }))
    }

    pub(crate) fn prepare(&self, obj: &Value) -> anyhow::Result<UserUpdate> {
        (self.0)(obj, UserChange::Replace)
    }

    pub(crate) fn prepare_patch(
        &self,
        inbound: &Value,
        removed: Vec<Value>,
        added: &mut Vec<Value>,
    ) -> anyhow::Result<UserUpdate> {
        crate::panel::clients(inbound, added, "inbounds")?;
        (self.0)(inbound, UserChange::Patch { removed, added })
    }
}

type VlessUsers = HashMap<[u8; 16], User>;
type TrojanUsers = HashMap<[u8; KEY_LENGTH], String>;

/// One configured user: the name the reference logs, and the secret it checks.
#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub name: String,
    pub uuid: [u8; 16],
    /// `flow`, empty when the user does not ask for Vision
    pub flow: String,
}

impl User {
    pub(super) fn route(&self) -> u16 {
        u16::from_be_bytes([self.uuid[6], self.uuid[7]])
    }
}

pub(crate) fn check_users(obj: &Value, at: &str) -> anyhow::Result<()> {
    if obj["type"] == "vmess" {
        super::vmess::check_users(obj, at)?;
    } else if obj["type"] == "vless" {
        vless_users(obj, at)?;
    } else {
        trojan_users(obj, at)?;
    }
    Ok(())
}

fn vless_users(obj: &Value, at: &str) -> anyhow::Result<VlessUsers> {
    let list = obj
        .get("users")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("{at}: missing users"))?;
    if list.is_empty() && !crate::managed::serves_local_reality(obj) {
        anyhow::bail!("{at}: users is required and must not be empty");
    }
    let mut out = HashMap::with_capacity(list.len());
    for (index, entry) in list.iter().enumerate() {
        let name = entry
            .get("email")
            .or_else(|| entry.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let raw = entry
            .get("id")
            .or_else(|| entry.get("uuid"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}.users[{index}]: missing uuid"))?;
        // the reference turns anything `uuid.FromString` refuses into a UUIDv5
        // of the raw string, so the same fallback belongs here
        let uuid = crate::outbound::vmess::kdf::parse_uuid(raw)
            .map_err(|e| anyhow::anyhow!("{at}.users[{index}]: {e}"))?;
        let user = User {
            name: if name.is_empty() {
                index.to_string()
            } else {
                name
            },
            uuid,
            flow: entry
                .get("flow")
                .or_else(|| obj.get("default_flow"))
                .and_then(Value::as_str)
                .filter(|flow| *flow != "none")
                .unwrap_or_default()
                .to_string(),
        };
        if out.insert(uuid, user).is_some() {
            anyhow::bail!("{at}.users[{index}]: duplicate uuid");
        }
    }
    Ok(out)
}

#[derive(Clone)]
enum Frontend {
    Raw,
    Transport(Arc<Transport>),
    Fallback(Arc<Fallbacks>),
}

/// Inspect only a plausible HTTP/1 request line. Keep all bytes even when
/// the line is incomplete so the default backend sees the original stream.
async fn fallback_path(stream: &mut AnyStream, prefix: &mut Vec<u8>) -> io::Result<Option<String>> {
    const PREFIXES: &[&[u8]] = &[
        b"GET /",
        b"POST /",
        b"PUT /",
        b"HEAD /",
        b"OPTIONS /",
        b"PATCH /",
        b"DELETE /",
    ];
    const LIMIT: usize = 4096;
    while PREFIXES
        .iter()
        .any(|m| prefix.starts_with(m) || m.starts_with(prefix))
    {
        if let Some(end) = prefix.iter().position(|b| *b == b'\n') {
            let Ok(line) = std::str::from_utf8(&prefix[..end]) else {
                return Ok(None);
            };
            let mut parts = line.trim_end_matches('\r').split(' ');
            let path = parts.nth(1).unwrap_or_default();
            if path.starts_with('/')
                && matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1"))
                && parts.next().is_none()
            {
                return Ok(Some(path.split('?').next().unwrap().to_owned()));
            }
            break;
        }
        if prefix.len() >= LIMIT
            || stream
                .take((LIMIT - prefix.len()) as u64)
                .read_buf(prefix)
                .await?
                == 0
        {
            break;
        }
    }
    Ok(None)
}

/// Read at most the version and UUID or Trojan password hash. Once the
/// credential matches, malformed protocol data must not reach a backend.
async fn fallback(
    mut stream: AnyStream,
    targets: &Fallbacks,
    peer: SocketAddr,
    local: SocketAddr,
    size: usize,
    deadline: tokio::time::Instant,
    accepts: impl Fn(&[u8]) -> bool,
) -> io::Result<Option<AnyStream>> {
    let protocol = super::stream_alpn(&stream)
        .and_then(|p| std::str::from_utf8(p).ok())
        .unwrap_or_default();
    let http1 = matches!(protocol, "" | "http/1.1" | "http/1.0");
    // Xray chooses the longest matching SNI fragment, then inherits
    // missing paths from the unnamed TLS and protocol defaults.
    let named = super::inbound_tls(&stream).and_then(|(name, _)| {
        let name = name.to_ascii_lowercase();
        targets.get(&name).or_else(|| {
            targets
                .iter()
                .filter(|(key, _)| !key.is_empty() && name.contains(key.as_str()))
                .max_by_key(|(key, _)| key.len())
                .map(|(_, rules)| rules)
        })
    });
    let default = targets.get("");
    let candidates = [
        named.and_then(|m| m.get(protocol)),
        named.and_then(|m| m.get("")),
        default.and_then(|m| m.get(protocol)),
        default.and_then(|m| m.get("")),
    ];
    if candidates.iter().all(Option::is_none) {
        return Ok(Some(stream));
    }
    let mut prefix = vec![0; size];
    let mut count = 0;
    while count < size {
        let n = super::before(deadline, stream.read(&mut prefix[count..])).await?;
        count += n;
        if count == 0 {
            return Ok(None);
        }
        if n == 0 || !accepts(&prefix[..count]) {
            prefix.truncate(count);
            let lookup = |path: &str| candidates.iter().flatten().find_map(|m| m.get(path));
            let mut target = lookup("");
            if http1
                && candidates
                    .iter()
                    .flatten()
                    .any(|m| m.len() > 1 || !m.contains_key(""))
            {
                let path = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    fallback_path(&mut stream, &mut prefix),
                )
                .await
                .unwrap_or(Ok(None))?;
                if let Some(path) = path {
                    target = lookup(&path).or(target);
                }
            }
            let Some(target) = target else {
                return Ok(None);
            };
            let mut backend = super::proxy_protocol::connect_fallback(target).await?;
            if target.xver != 0 {
                super::proxy_protocol::write_header(&mut backend, target.xver, peer, local).await?;
            }
            backend.write_all(&prefix).await?;
            let limits = crate::clash_state::policy::limits_for(None, None);
            super::copy_bidirectional_pooled(&mut stream, &mut backend, limits).await?;
            return Ok(None);
        }
    }
    Ok(Some(Box::new(super::mux::PrefixedStream::new(
        prefix, stream,
    ))))
}

#[derive(Clone)]
pub(crate) struct Settings {
    pub(super) tls: Option<Arc<ServerTls>>,
    pub(super) mask: Option<Arc<crate::finalmask::TcpMask>>,
    frontend: Frontend,
    pub(super) proxy_protocol: bool,
    decryption: Option<Arc<ServerInstance>>,
}

pub(crate) fn uses_kcp(obj: &Value) -> bool {
    obj["transport"]["type"] == "kcp"
}

pub(crate) fn uses_h3(obj: &Value) -> bool {
    let alpn = &obj["tls"]["alpn"];
    obj["transport"]["type"] == "xhttp"
        && (alpn == "h3"
            || alpn
                .as_array()
                .is_some_and(|v| v.len() == 1 && v[0] == "h3"))
}

impl Settings {
    pub(crate) fn build(
        obj: &Value,
        at: &str,
        previous: Option<(&Value, &Self)>,
    ) -> anyhow::Result<Self> {
        // Keep split XHTTP sessions and VLESS tickets across unrelated changes.
        let targets = core_config::validate::inbound_fallbacks(obj.as_object().unwrap(), at)
            .map_err(anyhow::Error::msg)?;
        let frontend = if uses_kcp(obj) {
            anyhow::ensure!(
                matches!(obj["type"].as_str(), Some("vless" | "trojan"))
                    && obj["tls"]["enabled"] != true
                    && obj["proxy_protocol"] != true,
                "{at}: mKCP requires VLESS or Trojan without TLS or PROXY protocol"
            );
            Frontend::Raw
        } else if !targets.is_empty() {
            Frontend::Fallback(Arc::new(targets))
        } else if let Some((old, settings)) = previous
            && matches!(settings.frontend, Frontend::Transport(_))
            && old["transport"] == obj["transport"]
        {
            settings.frontend.clone()
        } else if let Some(transport) = Transport::from_inbound(obj, at)? {
            Frontend::Transport(Arc::new(transport))
        } else {
            Frontend::Raw
        };
        let decryption = if let Some((old, settings)) = previous
            && old.get("decryption") == obj.get("decryption")
        {
            settings.decryption.clone()
        } else if obj["type"] == "vless" {
            ServerInstance::from_config(obj, at)?
        } else {
            None
        };
        if decryption.is_some() && matches!(frontend, Frontend::Fallback(_)) {
            anyhow::bail!("{at}: decryption does not support fallbacks");
        }
        let proxy_protocol = obj["proxy_protocol"] == true;
        let tls = if uses_h3(obj) {
            anyhow::ensure!(
                obj["tls"]["enabled"] == true
                    && obj["tls"]["reality"]["enabled"] != true
                    && !proxy_protocol
                    && matches!(frontend, Frontend::Transport(_)),
                "{at}: XHTTP h3 requires TLS without REALITY or PROXY protocol"
            );
            None
        } else if let Some((old, settings)) = previous
            && old["tls"] == obj["tls"]
            && old["transport"]["type"] == obj["transport"]["type"]
        {
            settings.tls.clone()
        } else {
            ServerTls::from_inbound(obj, at)?
        };
        Ok(Self {
            tls,
            mask: crate::finalmask::TcpMask::parse(obj.get("tcp_mask"))?,
            frontend,
            proxy_protocol,
            decryption,
        })
    }

    pub(super) fn transport(&self) -> Option<Arc<Transport>> {
        match &self.frontend {
            Frontend::Transport(transport) => Some(transport.clone()),
            _ => None,
        }
    }

    pub(super) fn h3_transport(&self) -> &Transport {
        let Frontend::Transport(transport) = &self.frontend else {
            unreachable!()
        };
        transport
    }
}

pub(super) async fn accept_masked(
    stream: tokio::net::TcpStream,
    mask: Arc<crate::finalmask::TcpMask>,
    tls: Option<Arc<ServerTls>>,
    peer: SocketAddr,
    local: SocketAddr,
) -> io::Result<AnyStream> {
    let stream = mask.wrap(Box::new(stream), true).await?;
    match tls {
        Some(tls) => Ok(Box::new(
            tls.accept_from(stream, Some((peer, local))).await?,
        )),
        None => Ok(stream),
    }
}

pub(super) enum Listener {
    Tcp(Arc<TcpListener>),
    Unix(Arc<tokio::net::UnixListener>),
    H3(super::transport::H3Listener),
    Kcp(crate::kcp::Listener),
}

impl Listener {
    pub(super) fn bind(
        obj: &Value,
        at: &str,
        sockets: &mut super::Sockets,
    ) -> anyhow::Result<Self> {
        if let Some(name) = obj["listen_unix"].as_str() {
            return Ok(Self::Unix(super::unix::bind(name, sockets)?));
        }
        let options = obj.as_object().unwrap();
        let addr = SocketAddr::from(parse_listen(options, at)?);
        if uses_kcp(obj) {
            let socket = sockets
                .udp(addr, options)
                .with_context(|| format!("{at}: bind {addr}"))?;
            return Ok(Self::Kcp(crate::kcp::Listener::new(
                socket,
                sockets,
                &obj["transport"],
            )?));
        }
        if uses_h3(obj) {
            return Ok(Self::H3(super::transport::H3Listener::bind(obj, addr, at)?));
        }
        Ok(Self::Tcp(
            sockets
                .tcp(addr, options)
                .with_context(|| format!("{at}: bind {addr}"))?,
        ))
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(listener) => listener.local_addr(),
            Self::Unix(_) => Ok(super::unix::ADDRESS),
            Self::H3(h3) => h3.local_addr(),
            Self::Kcp(kcp) => kcp.local_addr(),
        }
    }

    pub(super) fn shutdown_endpoint(&self) -> Option<crate::QuicEndpoint> {
        match self {
            Self::Tcp(_) | Self::Unix(_) | Self::Kcp(_) => None,
            Self::H3(h3) => Some(h3.shutdown_endpoint()),
        }
    }
}

// JoinSet retains completed task allocations until joined. Reap them even
// when a burst of connections ends and no new client arrives.
async fn accept_tcp(
    listener: &TcpListener,
    connections: &mut JoinSet<()>,
) -> io::Result<(TcpStream, SocketAddr)> {
    loop {
        tokio::select! {
            stream = listener.accept() => return stream,
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

/// A vless server inbound: the request head is
/// `[version][uuid][addonsLen][addons][command][addr][port]`.
pub struct Vless {
    connections: super::Connections,
    listener: Listener,
    pub(crate) settings: watch::Sender<Settings>,
    tag: String,
    router: Arc<Router>,
    users: watch::Sender<VlessUsers>,
}

impl Vless {
    pub(crate) fn users(&self) -> UserTable {
        UserTable::new(&self.users, vless_users, |t| t, |t| t)
    }

    pub async fn bind(obj: &Value, router: Arc<Router>) -> anyhow::Result<Self> {
        Self::bind_with(obj, router, &mut Default::default())
    }

    pub(crate) fn bind_with(
        obj: &Value,
        router: Arc<Router>,
        sockets: &mut super::Sockets,
    ) -> anyhow::Result<Self> {
        let object = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("inbound: must be an object"))?;
        let tag = object
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("vless")
            .to_string();
        let at = format!("inbound[{tag}]");
        let users = sockets.sessions.users(|| vless_users(obj, &at))?;
        let settings = sockets.settings(obj, &at)?;
        let listener = Listener::bind(obj, &at, sockets)?;
        Ok(Self {
            connections: sockets.sessions.connections(),
            listener,
            settings,
            tag,
            router,
            users,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub(crate) fn shutdown_endpoint(&self) -> Option<crate::QuicEndpoint> {
        self.listener.shutdown_endpoint()
    }

    pub async fn serve(self) {
        let process = |stream, peer, local| {
            serve_vless(
                stream,
                Frontend::Raw,
                self.settings.borrow().decryption.clone(),
                (peer, local),
                self.users.subscribe(),
                self.tag.clone(),
                self.router.clone(),
            )
        };
        let listener = match self.listener {
            Listener::Tcp(listener) => listener,
            Listener::Unix(listener) => {
                return super::unix::serve(
                    listener,
                    self.connections,
                    self.settings,
                    move |stream, peer, settings| {
                        serve_vless(
                            stream,
                            settings.frontend,
                            settings.decryption,
                            (peer, super::unix::ADDRESS),
                            self.users.subscribe(),
                            self.tag.clone(),
                            self.router.clone(),
                        )
                    },
                )
                .await;
            }
            Listener::H3(h3) => return h3.serve(&self.settings, process).await,
            Listener::Kcp(kcp) => return kcp.serve(&self.router, process).await,
        };
        let mut connections = self.connections.lock().await;
        loop {
            match accept_tcp(&listener, &mut connections).await {
                Ok((mut stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    let users = self.users.subscribe();
                    let tag = self.tag.clone();
                    let router = Arc::clone(&self.router);
                    let Settings {
                        tls,
                        mask,
                        frontend,
                        proxy_protocol,
                        decryption,
                    } = self.settings.borrow().clone();
                    connections.spawn(async move {
                        let Some(peer) =
                            super::proxy_protocol::source(&mut stream, peer, proxy_protocol).await
                        else {
                            return;
                        };
                        // The socket's own address is read here because a TLS
                        // stream is handed over where the socket was, and
                        // nothing downstream can ask it again.
                        let local = stream.local_addr().unwrap_or(peer);
                        let result = match (mask, tls) {
                            (Some(mask), tls) => {
                                match accept_masked(stream, mask, tls, peer, local).await {
                                    Ok(stream) => {
                                        serve_vless(
                                            stream,
                                            frontend,
                                            decryption,
                                            (peer, local),
                                            users,
                                            tag,
                                            router,
                                        )
                                        .await
                                    }
                                    Err(err) => Err(err),
                                }
                            }
                            (None, Some(tls)) => {
                                match tls.accept_from(stream, Some((peer, local))).await {
                                    Ok(stream) => {
                                        serve_vless(
                                            stream,
                                            frontend,
                                            decryption,
                                            (peer, local),
                                            users,
                                            tag,
                                            router,
                                        )
                                        .await
                                    }
                                    Err(err) => Err(err),
                                }
                            }
                            (None, None) => {
                                serve_vless(
                                    stream,
                                    frontend,
                                    decryption,
                                    (peer, local),
                                    users,
                                    tag,
                                    router,
                                )
                                .await
                            }
                        };
                        if let Err(err) = result {
                            logging::debug(format_args!("vless {peer}: {err}"));
                        }
                    });
                }
                Err(err) => {
                    super::serve_stalled("vless accept", &err).await;
                }
            }
        }
    }
}

/// One connection: read the request, check the user, route it.
/// Take the transport off the front of the connection, if the listener has one,
/// then hand what is left to the protocol. TLS first: the handshake is inside it.
async fn serve_vless<S>(
    stream: S,
    frontend: Frontend,
    decryption: Option<Arc<ServerInstance>>,
    (peer, local): (SocketAddr, SocketAddr),
    users: watch::Receiver<VlessUsers>,
    tag: String,
    router: Arc<Router>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // With no transport the concrete type is kept: boxing it here would cost the
    // relay the `Any` downcast it does to find a bare TcpStream and splice the two
    // directions instead of copying them. Measured on vless, eight streams:
    // 0.39 -> 0.78 CPU-s/GiB, with the latency unchanged, so only the CPU split
    // ever saw it.
    match frontend {
        Frontend::Raw => match decryption {
            Some(server) => {
                let stream = server.handshake(Box::new(stream)).await?;
                handle_vless(
                    stream,
                    peer,
                    local,
                    users,
                    tag,
                    router,
                    handshake_deadline(),
                )
                .await
            }
            None => {
                handle_vless(
                    stream,
                    peer,
                    local,
                    users,
                    tag,
                    router,
                    handshake_deadline(),
                )
                .await
            }
        },
        Frontend::Fallback(targets) => {
            let deadline = handshake_deadline();
            let Some(stream) =
                fallback(Box::new(stream), &targets, peer, local, 17, deadline, |p| {
                    p[0] == 0 && (p.len() < 17 || users.borrow().contains_key(&p[1..]))
                })
                .await?
            else {
                return Ok(());
            };
            handle_vless(stream, peer, local, users, tag, router, deadline).await
        }
        Frontend::Transport(transport) => {
            let stream = Box::new(stream) as AnyStream;
            let accepted = transport.accept(stream).await.map_err(io::Error::other)?;
            // A gRPC connection carries a session per stream and drives itself
            // while waiting for the next, so its sessions run as tasks; every
            // other transport carries exactly one, awaited here. The session's
            // own error is logged where it happens, so the outer log only ever
            // sees the connection's.
            crate::inbound::transport::serve_sessions(accepted, move |stream, forwarded| {
                let peer = forwarded.unwrap_or(peer);
                let users = users.clone();
                let tag = tag.clone();
                let router = router.clone();
                let decryption = decryption.clone();
                async move {
                    let result = async {
                        let stream = match decryption {
                            Some(server) => server.handshake(stream).await?,
                            None => stream,
                        };
                        handle_vless(
                            stream,
                            peer,
                            local,
                            users,
                            tag,
                            router,
                            handshake_deadline(),
                        )
                        .await
                    }
                    .await;
                    if let Err(err) = result {
                        logging::debug(format_args!("vless {peer}: {err}"));
                    }
                }
            })
            .await
        }
    }
}

async fn handle_vless<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    mut users: watch::Receiver<VlessUsers>,
    tag: String,
    router: Arc<Router>,
    deadline: tokio::time::Instant,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (user, command, destination, flow) =
        super::before(deadline, read_request(&mut stream, &users)).await?;
    let mux_users = (command == VLESS_COMMAND_MUX).then(|| users.clone());
    let sing_mux = command == COMMAND_MUX || crate::inbound::mux::is_mux_target(&destination);
    // A mux session can start new streams after login. End the whole session
    // when its credential is removed or transferred to another account.
    let relay = async {
        if flow != user.flow {
            return Err(io::Error::other(format!(
                "flow mismatch: expected {}, but got {}",
                if user.flow.is_empty() {
                    "none"
                } else {
                    &user.flow
                },
                if flow.is_empty() { "none" } else { &flow }
            )));
        }
        if flow == "xtls-rprx-vision" && command == COMMAND_UDP {
            return Err(io::Error::other(
                "xtls-rprx-vision flow does not support UDP",
            ));
        }
        if let Some(mux_users) = mux_users {
            stream.write_all(&RESPONSE_HEAD).await?;
            let framed: AnyStream = if flow == "xtls-rprx-vision" {
                Box::new(crate::outbound::vision::VisionStream::new(
                    Box::new(stream),
                    user.uuid,
                ))
            } else {
                Box::new(stream)
            };
            return mux_cool::serve(
                framed,
                peer,
                local,
                &tag,
                &router,
                mux_cool::Carrier::Vless(&mux_users, &user),
            )
            .await;
        }
        if command == COMMAND_UDP {
            // The answer head goes out in front of the first datagram, not in
            // front of a payload that may never come: `serverPacketConn` writes it
            // on the first `WriteTo`, and a client waiting for it before its first
            // read would otherwise wait forever.
            stream.write_all(&RESPONSE_HEAD).await?;
            let (reader, writer) = tokio::io::split(stream);
            return relay_stream_datagrams(
                reader,
                Arc::new(tokio::sync::Mutex::new(Box::new(writer) as AnyWrite)),
                peer,
                destination,
                &tag,
                &router,
                user.name.clone(),
                (local, Some(user.route())),
            )
            .await;
        }
        if sing_mux {
            logging::info(format_args!("vless [{}] inbound mux session", user.name));
            stream.write_all(&RESPONSE_HEAD).await?;
            return crate::inbound::mux::serve_mux(
                Box::new(stream),
                peer,
                local,
                &tag,
                &router,
                user.name.clone(),
            )
            .await;
        }
        if command != COMMAND_TCP {
            return Err(io::Error::other(format!(
                "command {command} is not implemented by this server"
            )));
        }
        logging::info(format_args!(
            "vless [{}] inbound connection to {destination}",
            user.name
        ));
        // The reference writes `[version][addonsLen]` lazily, in front of the first
        // payload the client reads. Writing it here instead puts the same two bytes
        // in the socket buffer, which a client cannot tell apart -- except when the
        // route below fails, and then a close is what it sees either way.
        stream.write_all(&RESPONSE_HEAD).await?;
        // Only a TCP downlink can start with the destination's ServerHello.
        let framed: AnyStream = if flow == "xtls-rprx-vision" {
            Box::new(crate::outbound::vision::VisionStream::server(
                Box::new(stream),
                user.uuid,
            ))
        } else {
            Box::new(stream)
        };
        let mut client = ClientConn::framed(framed, local);
        client.vless_route = Some(user.route());
        drive_authenticated(
            client,
            peer,
            destination,
            &tag,
            &router,
            Some(user.name.clone()),
        )
        .await
    };
    tokio::select! {
        biased;
        _ = users.wait_for(|table| table.get(&user.uuid) != Some(&user)) => Ok(()),
        _ = crate::clash_state::carrier_kicked(&user.name, peer.ip()), if command != COMMAND_TCP || sing_mux => Ok(()),
        result = relay => result,
    }
}

pub(crate) mod mux_cool;

/// trojan server inbound: the request is
/// `[56-byte SHA224 hex][CRLF][command][atyp][addr][port][CRLF]`, which is
/// `trojan.Service.NewConnection` byte for byte -- 56 bytes of key, the CRLF
/// skipped, the command, `M.SocksaddrSerializer` for the destination, then the
/// trailing CRLF. There is no answer head at all.
pub struct Trojan {
    connections: super::Connections,
    listener: Listener,
    pub(crate) settings: watch::Sender<Settings>,
    tag: String,
    router: Arc<Router>,
    /// SHA224 hex of each password, keyed by those bytes
    keys: watch::Sender<TrojanUsers>,
}

/// `KeyLength`: SHA224 in hex is 56 bytes.
const KEY_LENGTH: usize = 56;

fn trojan_users(obj: &Value, at: &str) -> anyhow::Result<TrojanUsers> {
    let list = obj
        .get("users")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("{at}: missing users"))?;
    if list.is_empty() {
        anyhow::bail!("{at}: users is required and must not be empty");
    }
    let mut keys = TrojanUsers::with_capacity(list.len());
    for (index, entry) in list.iter().enumerate() {
        let password = entry
            .get("password")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}.users[{index}]: missing password"))?;
        // `UpdateUsers` refuses a password another user already has
        let hash = password_hash(password);
        let mut key = [0u8; KEY_LENGTH];
        key.copy_from_slice(hash.as_bytes());
        if let Some(name) = keys.insert(
            key,
            entry
                .get("email")
                .or_else(|| entry.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        ) {
            anyhow::bail!("{at}: password used by {name} (users[{index}])");
        }
    }
    Ok(keys)
}

impl Trojan {
    pub(crate) fn users(&self) -> UserTable {
        UserTable::new(&self.keys, trojan_users, |t| t, |t| t)
    }

    pub async fn bind(obj: &Value, router: Arc<Router>) -> anyhow::Result<Self> {
        Self::bind_with(obj, router, &mut Default::default())
    }

    pub(crate) fn bind_with(
        obj: &Value,
        router: Arc<Router>,
        sockets: &mut super::Sockets,
    ) -> anyhow::Result<Self> {
        let object = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("inbound: must be an object"))?;
        let tag = object
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("trojan")
            .to_string();
        let at = format!("inbound[{tag}]");
        let keys = sockets.sessions.users(|| trojan_users(obj, &at))?;
        let settings = sockets.settings(obj, &at)?;
        let listener = Listener::bind(obj, &at, sockets)?;
        Ok(Self {
            connections: sockets.sessions.connections(),
            listener,
            settings,
            tag,
            router,
            keys,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub(crate) fn shutdown_endpoint(&self) -> Option<crate::QuicEndpoint> {
        self.listener.shutdown_endpoint()
    }

    pub async fn serve(self) {
        let process = |stream, peer, local| {
            serve_trojan(
                stream,
                Frontend::Raw,
                peer,
                local,
                self.keys.subscribe(),
                self.tag.clone(),
                self.router.clone(),
            )
        };
        let listener = match self.listener {
            Listener::Tcp(listener) => listener,
            Listener::Unix(listener) => {
                return super::unix::serve(
                    listener,
                    self.connections,
                    self.settings,
                    move |stream, peer, settings| {
                        serve_trojan(
                            stream,
                            settings.frontend,
                            peer,
                            super::unix::ADDRESS,
                            self.keys.subscribe(),
                            self.tag.clone(),
                            self.router.clone(),
                        )
                    },
                )
                .await;
            }
            Listener::Kcp(kcp) => return kcp.serve(&self.router, process).await,
            Listener::H3(h3) => return h3.serve(&self.settings, process).await,
        };
        let mut connections = self.connections.lock().await;
        loop {
            match accept_tcp(&listener, &mut connections).await {
                Ok((mut stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    let keys = self.keys.subscribe();
                    let tag = self.tag.clone();
                    let router = Arc::clone(&self.router);
                    let Settings {
                        tls,
                        mask,
                        frontend,
                        proxy_protocol,
                        ..
                    } = self.settings.borrow().clone();
                    connections.spawn(async move {
                        let Some(peer) =
                            super::proxy_protocol::source(&mut stream, peer, proxy_protocol).await
                        else {
                            return;
                        };
                        let local = stream.local_addr().unwrap_or(peer);
                        let result = match (mask, tls) {
                            (Some(mask), tls) => {
                                match accept_masked(stream, mask, tls, peer, local).await {
                                    Ok(stream) => {
                                        serve_trojan(
                                            stream, frontend, peer, local, keys, tag, router,
                                        )
                                        .await
                                    }
                                    Err(err) => Err(err),
                                }
                            }
                            (None, Some(tls)) => match tls
                                .accept_from(stream, Some((peer, local)))
                                .await
                            {
                                Ok(stream) => {
                                    serve_trojan(stream, frontend, peer, local, keys, tag, router)
                                        .await
                                }
                                Err(err) => Err(err),
                            },
                            (None, None) => {
                                serve_trojan(stream, frontend, peer, local, keys, tag, router).await
                            }
                        };
                        if let Err(err) = result {
                            logging::debug(format_args!("trojan {peer}: {err}"));
                        }
                    });
                }
                Err(err) => {
                    super::serve_stalled("trojan accept", &err).await;
                }
            }
        }
    }
}

/// SHA224 of the password, hex, lowercase -- what the trojan protocol sends.
/// The client side builds the same string in `outbound::secure::Trojan::build`.
pub(crate) fn password_hash(password: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha224::digest(password.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The same two steps for trojan, in the same order.
async fn serve_trojan<S>(
    stream: S,
    frontend: Frontend,
    peer: SocketAddr,
    local: SocketAddr,
    keys: watch::Receiver<TrojanUsers>,
    tag: String,
    router: Arc<Router>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match frontend {
        Frontend::Raw => {
            handle_trojan(stream, peer, local, keys, tag, router, handshake_deadline()).await
        }
        Frontend::Fallback(targets) => {
            let deadline = handshake_deadline();
            let Some(stream) = fallback(
                Box::new(stream),
                &targets,
                peer,
                local,
                KEY_LENGTH,
                deadline,
                |p| {
                    p.iter().all(u8::is_ascii_hexdigit)
                        && (p.len() < KEY_LENGTH || keys.borrow().contains_key(p))
                },
            )
            .await?
            else {
                return Ok(());
            };
            handle_trojan(stream, peer, local, keys, tag, router, deadline).await
        }
        Frontend::Transport(transport) => {
            let stream = Box::new(stream) as AnyStream;
            let accepted = transport.accept(stream).await.map_err(io::Error::other)?;
            // Same shape as vless above: a gRPC connection hands out a session
            // per stream over a connection that outlives them, everything else
            // exactly one session. Session errors log in their own closure.
            crate::inbound::transport::serve_sessions(accepted, move |stream, forwarded| {
                let peer = forwarded.unwrap_or(peer);
                let keys = keys.clone();
                let tag = tag.clone();
                let router = router.clone();
                async move {
                    if let Err(err) =
                        handle_trojan(stream, peer, local, keys, tag, router, handshake_deadline())
                            .await
                    {
                        logging::debug(format_args!("trojan {peer}: {err}"));
                    }
                }
            })
            .await
        }
    }
}

async fn handle_trojan<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    mut keys: watch::Receiver<TrojanUsers>,
    tag: String,
    router: Arc<Router>,
    deadline: tokio::time::Instant,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (key, name, command, destination) =
        super::before(deadline, read_trojan_request(&mut stream, &keys)).await?;
    let sing_mux = command == COMMAND_MUX || crate::inbound::mux::is_mux_target(&destination);
    let relay = async {
        if command == TROJAN_UDP {
            return relay_addressed_udp(
                stream,
                peer,
                local,
                &tag,
                router,
                name.clone(),
                DatagramFrame::Trojan,
            )
            .await;
        }
        if sing_mux {
            logging::info(format_args!("trojan [{name}] inbound mux session"));
            return crate::inbound::mux::serve_mux(
                Box::new(stream),
                peer,
                local,
                &tag,
                &router,
                name.clone(),
            )
            .await;
        }
        if command != COMMAND_TCP {
            return Err(io::Error::other(format!(
                "command {command} is not implemented by this server"
            )));
        }
        logging::info(format_args!(
            "trojan [{name}] inbound connection to {destination}"
        ));
        let framed: AnyStream = Box::new(stream);
        drive_authenticated(
            ClientConn::framed(framed, local),
            peer,
            destination,
            &tag,
            &router,
            Some(name.clone()),
        )
        .await
    };
    tokio::select! {
        biased;
        _ = keys.wait_for(|table| table.get(&key) != Some(&name)) => Ok(()),
        _ = crate::clash_state::carrier_kicked(&name, peer.ip()), if command != COMMAND_TCP || sing_mux => Ok(()),
        result = relay => result,
    }
}

pub(super) async fn relay_uot(
    mut stream: AnyStream,
    peer: SocketAddr,
    local: SocketAddr,
    tag: &str,
    router: Arc<Router>,
    user: &str,
    v2: bool,
) -> io::Result<()> {
    if v2 {
        let (connect, target) = super::before(handshake_deadline(), async {
            let mode = stream.read_u8().await?;
            if mode > 1 {
                return Err(io::Error::other("invalid UoT mode"));
            }
            Ok((mode == 1, read_target(&mut stream).await?))
        })
        .await?;
        if connect {
            let (reader, writer) = tokio::io::split(stream);
            return relay_stream_datagrams(
                reader,
                Arc::new(tokio::sync::Mutex::new(Box::new(writer))),
                peer,
                target,
                tag,
                &router,
                user.to_owned(),
                (local, None),
            )
            .await;
        }
    }
    relay_addressed_udp(
        stream,
        peer,
        local,
        tag,
        router,
        user.to_owned(),
        DatagramFrame::Uot,
    )
    .await
}

/// The association header is only a hint. Each datagram names its own destination.
async fn relay_addressed_udp<S>(
    stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    tag: &str,
    router: Arc<Router>,
    user: String,
    frame: DatagramFrame,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use super::udp::{CarrierActivity, Reply, StopHub, UdpHub};
    use std::time::Duration;

    let seconds = crate::clash_state::policy::limits_for(Some(tag), Some(&user)).idle;
    if seconds == 0 {
        return Ok(());
    }
    let idle = Duration::from_secs(seconds.into());
    let (mut reader, writer) = tokio::io::split(stream);
    let activity = CarrierActivity::default();
    let (failed, closed) = tokio::sync::oneshot::channel();
    let writer = Arc::new(tokio::sync::Mutex::new((
        Box::new(writer) as AnyWrite,
        Some(failed),
    )));
    let hub = StopHub(UdpHub::with_metadata(
        router,
        Duration::ZERO,
        frame,
        Some(user),
        Some(local),
        None,
    ));
    let relay = async {
        let mut payload = Vec::new();
        loop {
            let target = if frame == DatagramFrame::Uot {
                let atyp = match reader.read_u8().await? {
                    0 => 1,
                    1 => 3,
                    2 => 2,
                    _ => return Err(io::Error::other("invalid UoT address type")),
                };
                let addr = read_addr(&mut reader, atyp).await?;
                let target = addr.with_port(reader.read_u16().await?);
                payload.resize(usize::from(reader.read_u16().await?), 0);
                reader.read_exact(&mut payload).await?;
                target
            } else {
                read_trojan_packet(&mut reader, &mut payload).await?
            };
            activity.update();
            let reply = Reply::Addressed {
                writer: writer.clone(),
                activity: activity.clone(),
            };
            if let Err(err) = hub
                .0
                .handle_target(reply, peer, &target, &payload, tag)
                .await
            {
                logging::debug(format_args!("{frame:?} udp {peer}: {err}"));
            }
        }
    };
    tokio::select! {
        biased;
        _ = closed => Err(io::ErrorKind::BrokenPipe.into()),
        result = relay => result,
        _ = activity.idle(idle) => Ok(()),
    }
}

pub(crate) async fn read_trojan_packet(
    stream: &mut (impl AsyncRead + Unpin),
    payload: &mut Vec<u8>,
) -> io::Result<Target> {
    let target = read_target(stream).await?;
    if let Target::Domain(host, _) = &target
        && (host.is_empty() || host.len() > 255 || host.contains(char::REPLACEMENT_CHARACTER))
    {
        return Err(io::Error::other("invalid Trojan UDP domain"));
    }
    let len = stream.read_u16().await?;
    skip_crlf(stream).await?;
    payload.resize(usize::from(len), 0);
    stream.read_exact(payload).await?;
    Ok(target)
}

async fn read_trojan_request<S>(
    stream: &mut S,
    keys: &watch::Receiver<TrojanUsers>,
) -> io::Result<([u8; KEY_LENGTH], String, u8, Target)>
where
    S: AsyncRead + Unpin,
{
    let mut key = [0u8; KEY_LENGTH];
    // the reference reads exactly KeyLength bytes and calls a short one a bad
    // request, so a truncated head must not reach the lookup
    match stream.read_exact(&mut key).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            return Err(io::Error::other("bad request size"));
        }
        Err(err) => return Err(err),
    }
    let name = keys
        .borrow()
        .get(&key)
        .ok_or_else(|| io::Error::other("bad request"))?
        .clone();
    skip_crlf(stream).await?;
    let mut command = [0u8; 1];
    stream.read_exact(&mut command).await?;
    if !matches!(command[0], COMMAND_TCP | TROJAN_UDP | COMMAND_MUX) {
        return Err(io::Error::other(format!("unknown command {}", command[0])));
    }
    let destination = read_target(stream).await?;
    skip_crlf(stream).await?;
    Ok((key, name, command[0], destination))
}

async fn skip_crlf<S>(stream: &mut S) -> io::Result<()>
where
    S: AsyncRead + Unpin,
{
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(io::Error::other("skip crlf"));
    }
    Ok(())
}

/// `[version][uuid][addonsLen][addons][command][addr][port]`, and the addons
/// block that carries the flow (`readAddons`: `(1<<3)|2` then a uvarint length).
async fn read_request<S>(
    stream: &mut S,
    users: &watch::Receiver<VlessUsers>,
) -> io::Result<(User, u8, Target, String)>
where
    S: AsyncRead + Unpin,
{
    let mut version = [0u8; 1];
    stream.read_exact(&mut version).await?;
    if version[0] != 0 {
        return Err(io::Error::other(format!("unknown version: {}", version[0])));
    }
    let mut uuid = [0u8; 16];
    stream.read_exact(&mut uuid).await?;
    let mut addons_len = [0u8; 1];
    stream.read_exact(&mut addons_len).await?;
    let mut flow = String::new();
    if addons_len[0] > 0 {
        let mut addons = vec![0u8; addons_len[0] as usize];
        stream.read_exact(&mut addons).await?;
        flow = read_addons(&addons)?;
    }
    let mut command = [0u8; 1];
    stream.read_exact(&mut command).await?;
    let user = users
        .borrow()
        .get(&uuid)
        .ok_or_else(|| io::Error::other("unknown UUID"))?
        .clone();
    // CommandRvs has no target. Managed accounts cannot register a portal.
    if command[0] == crate::outbound::packet::CMD_RVS {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Command 3 ends the VLESS header; its destinations are inside mux frames.
    let destination = if command[0] == VLESS_COMMAND_MUX {
        Target::Domain("v1.mux.cool".to_string(), 0)
    } else {
        read_vless_target(stream).await?
    };
    Ok((user, command[0], destination, flow))
}

fn read_addons(addons: &[u8]) -> io::Result<String> {
    let mut at = 0usize;
    let mut flow = String::new();
    while at < addons.len() {
        let header = addons[at];
        at += 1;
        match header & 0x07 {
            2 => {
                let (len, used) = read_uvarint(&addons[at..])?;
                at += used;
                let end = at + len as usize;
                let bytes = addons
                    .get(at..end)
                    .ok_or_else(|| io::Error::other("addon field is truncated"))?;
                // field 1 is the flow; field 2 is the seed for the AEAD modes we
                // do not speak
                if header >> 3 == 1 {
                    flow = String::from_utf8_lossy(bytes).to_string();
                }
                at = end;
            }
            _ => return Err(io::Error::other(format!("unknown addon proto: {header}"))),
        }
    }
    Ok(flow)
}

fn read_uvarint(bytes: &[u8]) -> io::Result<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (index, byte) in bytes.iter().enumerate() {
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
        shift += 7;
        if shift >= 64 {
            return Err(io::Error::other("varint is too long"));
        }
    }
    Err(io::Error::other("varint is truncated"))
}

/// The address block in the socks shape, `[atyp][addr][port]`, which is what
/// trojan's `M.SocksaddrSerializer` writes.
pub(crate) async fn read_target<S>(stream: &mut S) -> io::Result<Target>
where
    S: AsyncRead + Unpin,
{
    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await?;
    // Trojan uses SOCKS address types (1/3/4); the shared reader uses
    // VLESS/VMess types (1/2/3). Translate only at the Trojan boundary.
    let addr_type = match atyp[0] {
        0x01 => 0x01,
        0x03 => 0x02,
        0x04 => 0x03,
        other => return Err(io::Error::other(format!("unknown address type: {other}"))),
    };
    let addr = read_addr(stream, addr_type).await?;
    Ok(addr.with_port(read_port(stream).await?))
}

/// The vless destination block is `[port][atyp][addr]`: `vmess.AddressSerializer`
/// is the port-first serializer, and both the reference's vless client and ours
/// write it that way. It is not the socks shape, and a server that reads one as
/// the other is invisible until a third party's client arrives -- which is how
/// this one shipped: our own client failed against our own server, and the test
/// was green because its hand-written client repeated the mistake.
async fn read_vless_target<S>(stream: &mut S) -> io::Result<Target>
where
    S: AsyncRead + Unpin,
{
    let port = read_port(stream).await?;
    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await?;
    let addr = read_addr(stream, atyp[0]).await?;
    Ok(addr.with_port(port))
}

enum Addr {
    V4([u8; 4]),
    V6([u8; 16]),
    Domain(String),
}

impl Addr {
    fn with_port(self, port: u16) -> Target {
        match self {
            Addr::V4(octets) => Target::Ip(SocketAddr::from((octets, port))),
            Addr::V6(octets) => Target::Ip(SocketAddr::from((octets, port))),
            Addr::Domain(host) => Target::Domain(host, port),
        }
    }
}

async fn read_addr<S>(stream: &mut S, atyp: u8) -> io::Result<Addr>
where
    S: AsyncRead + Unpin,
{
    match atyp {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Ok(Addr::V4(octets))
        }
        0x02 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            stream.read_exact(&mut host).await?;
            Ok(Addr::Domain(String::from_utf8_lossy(&host).into_owned()))
        }
        0x03 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Ok(Addr::V6(octets))
        }
        other => Err(io::Error::other(format!("unknown address type: {other}"))),
    }
}

async fn read_port<S>(stream: &mut S) -> io::Result<u16>
where
    S: AsyncRead + Unpin,
{
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(u16::from_be_bytes(port))
}
