//! Xray Realm negotiates a peer on the transport's UDP socket. Only the client
//! reads that socket here, before handing it back to the transport.
mod http;
mod wire;

use self::http::Client;
use self::wire::Punch;
use crate::outbound::dial::DialOptions;
use crate::panel::fields;
use ::http::uri::Authority;
use anyhow::{Context, ensure};
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Duration, Instant, MissedTickBehavior, interval, sleep, timeout};

const MAX_ADDRS: usize = 32;
const MAX_PUNCHES: usize = 32;
const STUN_TIMEOUT: Duration = Duration::from_secs(4);
const STUN_CACHE: Duration = Duration::from_secs(10);
const PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
const PUNCH_INTERVAL: Duration = Duration::from_millis(100);

pub(crate) struct Realm {
    client: Client,
    stun: Vec<String>,
    v6: Option<bool>,
}

pub(crate) struct Server {
    link: Arc<Link<'static>>,
    // The background task uses a weak reference so DELETE cannot delay rebinding.
    _socket: Arc<UdpSocket>,
    _stop: oneshot::Sender<()>,
}

impl std::fmt::Debug for Realm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Realm").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmServer").finish_non_exhaustive()
    }
}

impl Server {
    pub(crate) fn input(&self, packet: &[u8], peer: SocketAddr) -> bool {
        self.link.input(packet, peer)
    }
}

// QUIC can keep serving established connections after a port stops accepting.
// Only advertise it to Realm while new connections can reach it.
#[derive(Debug)]
pub(crate) struct Registration {
    realm: Arc<Realm>,
    socket: Arc<UdpSocket>,
    pub(crate) server: Mutex<Option<Server>>,
}

impl Registration {
    pub(crate) fn new(realm: Arc<Realm>, socket: UdpSocket) -> Arc<Self> {
        Arc::new(Self {
            realm,
            socket: Arc::new(socket),
            server: Mutex::new(None),
        })
    }

    pub(crate) fn set_accepting(&self, accepting: bool) {
        let mut server = self.server.lock().unwrap();
        if accepting {
            server.get_or_insert_with(|| self.realm.serve(self.socket.clone()));
        } else {
            *server = None;
        }
    }
}

impl Realm {
    pub(crate) fn parse(settings: &Value, at: &str) -> anyhow::Result<Self> {
        fields(
            settings,
            &["url", "stunServers", "tlsConfig", "ipMode", "portMapping"],
            at,
        )?;
        let v6 = match settings.get("ipMode") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_str().map(str::to_ascii_lowercase).as_deref() {
                Some("" | "dual") => None,
                Some("v4") => Some(false),
                Some("v6") => Some(true),
                _ => anyhow::bail!("{at}.ipMode"),
            },
        };
        if let Some(mapping) = settings.get("portMapping").filter(|v| !v.is_null()) {
            let at = &format!("{at}.portMapping");
            fields(mapping, &["enabled", "timeout", "lifetime"], at)?;
            ensure!(
                mapping
                    .get("enabled")
                    .is_none_or(|v| v.as_bool() == Some(false)),
                "{at}.enabled: gateway port mapping is unsupported"
            );
            for name in ["timeout", "lifetime"] {
                ensure!(
                    mapping
                        .get(name)
                        .is_none_or(|v| v.as_i64().is_some_and(|n| n >= 0)),
                    "{at}.{name}"
                );
            }
        }
        let servers = settings["stunServers"]
            .as_array()
            .filter(|s| (1..=MAX_ADDRS).contains(&s.len()))
            .with_context(|| format!("{at}.stunServers: expected 1..={MAX_ADDRS} servers"))?;
        let mut stun = Vec::new();
        for (i, server) in servers.iter().enumerate() {
            let invalid = || format!("{at}.stunServers[{i}]: expected host:port");
            let s = server.as_str().with_context(invalid)?;
            let addr = s.parse::<Authority>().with_context(invalid)?;
            ensure!(
                !addr.host().is_empty()
                    && !s.contains('@')
                    && addr.port_u16().is_some_and(|p| p > 0)
                    && (!s.contains('[') || s.parse::<SocketAddr>().is_ok()),
                "{}",
                invalid()
            );
            stun.push(s.to_owned());
        }
        Ok(Self {
            client: Client::parse(settings, at)?,
            stun,
            v6,
        })
    }

    pub(crate) fn bind_address(&self, source: Option<IpAddr>) -> io::Result<(IpAddr, bool)> {
        if let Some(ip) = source {
            let ip = ip.to_canonical();
            if self.v6.is_some_and(|v6| v6 != ip.is_ipv6()) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "Realm ipMode conflicts with the UDP source address",
                ));
            }
            return Ok((ip, false));
        }
        Ok(match self.v6 {
            Some(false) => (Ipv4Addr::UNSPECIFIED.into(), false),
            mode => (Ipv6Addr::UNSPECIFIED.into(), mode.is_none()),
        })
    }

    pub(crate) fn ipv6_unavailable(err: &io::Error) -> bool {
        #[cfg(unix)]
        if matches!(
            err.raw_os_error(),
            Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENOPROTOOPT)
        ) {
            return true;
        }
        matches!(
            err.kind(),
            io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
        )
    }

    fn dial_address(
        &self,
        dial: &DialOptions,
        source: Option<IpAddr>,
    ) -> io::Result<(IpAddr, bool)> {
        let configured = match (dial.inet4_bind_address, dial.inet6_bind_address) {
            (Some(v4), Some(v6)) => {
                let use_v6 = source.map(|ip| ip.to_canonical().is_ipv6()).or(self.v6);
                Some(if use_v6 == Some(false) { v4 } else { v6 })
            }
            (v4, v6) => v4.or(v6),
        };
        if let (Some(ip), Some(bind)) = (source, configured)
            && ip.to_canonical() != bind.to_canonical()
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "Realm: conflicting UDP source addresses",
            ));
        }
        self.bind_address(source.or(configured))
    }

    pub(crate) async fn dial(
        &self,
        dial: &DialOptions,
        source: Option<IpAddr>,
    ) -> io::Result<(UdpSocket, SocketAddr)> {
        if dial.detour.is_some() || dial.hop.is_some() {
            return Err(io::Error::other("Realm requires a direct connection"));
        }
        let (ip, dual) = self.dial_address(dial, source)?;
        let bind = |ip, dual| {
            crate::outbound::quic::bind_udp_with(SocketAddr::new(ip, 0), dial, dual, Some(ip))
        };
        let socket = match bind(ip, dual) {
            Err(err) if dual && Self::ipv6_unavailable(&err) => {
                bind(Ipv4Addr::UNSPECIFIED.into(), false)?
            }
            result => result?,
        };
        let socket = UdpSocket::from_std(socket)?;
        let peer = self.connect(&socket).await?;
        Ok((socket, peer))
    }

    pub(crate) fn serve(self: &Arc<Self>, socket: Arc<UdpSocket>) -> Server {
        let link = Arc::new(Link::new(Socket::Server(Arc::downgrade(&socket))));
        let (stop, closed) = oneshot::channel();
        tokio::spawn(self.clone().run(link.clone(), closed));
        Server {
            link,
            _socket: socket,
            _stop: stop,
        }
    }

    pub(crate) async fn connect(&self, socket: &UdpSocket) -> io::Result<SocketAddr> {
        let link = Link::new(Socket::Client(socket));
        let negotiate = async {
            let locals = self.discover(&link).await?;
            let punch = Punch::new()?;
            let peers = self
                .client
                .connect(&locals, &punch.nonce, &punch.obfs)
                .await?;
            let peer = link.punch(punch, candidates(&locals, peers)?).await?;
            Ok(wire_addr(peer, socket.local_addr()?.is_ipv6()))
        };
        tokio::pin!(negotiate);
        let mut packet = [0; 4096];
        loop {
            tokio::select! {
                biased;
                result = &mut negotiate => return result,
                received = socket.recv_from(&mut packet) => {
                    let (len, peer) = received?;
                    link.input(&packet[..len], peer);
                }
            }
        }
    }

    async fn discover(&self, link: &Link<'_>) -> io::Result<Vec<SocketAddr>> {
        let local = link.socket.local_addr()?;
        let mut locals = Vec::new();
        let (tx, mut rx) = mpsc::channel(MAX_ADDRS);
        let collection = async {
            let mut sent = Vec::new();
            for host in &self.stun {
                let Ok(addrs) = tokio::net::lookup_host(host).await else {
                    continue;
                };
                let Some(addr) = addrs.map(canonical).find(|&a| {
                    usable(a)
                        && self.v6.is_none_or(|v6| a.is_ipv6() == v6)
                        && (a.is_ipv6() == local.is_ipv6()
                            || local.is_ipv6() && local.ip().is_unspecified())
                        && !sent.contains(&a)
                }) else {
                    continue;
                };
                let request = wire::binding()?;
                let id = request[8..20].try_into().unwrap();
                link.inbox
                    .lock()
                    .unwrap()
                    .stun
                    .insert(addr, (id, tx.clone()));
                if link.socket.send(&request, addr).await.is_ok() {
                    sent.push(addr);
                } else {
                    link.inbox.lock().unwrap().stun.remove(&addr);
                }
            }
            drop(tx);
            while let Some(addr) = rx.recv().await {
                locals.push(addr);
            }
            Ok::<_, io::Error>(())
        };
        let result = timeout(STUN_TIMEOUT, collection).await;
        link.inbox.lock().unwrap().stun.clear();
        if let Ok(result) = result {
            result?;
        }
        // A later DNS lookup may have timed out after earlier probes succeeded.
        while let Ok(addr) = rx.try_recv() {
            locals.push(addr);
        }
        locals.sort_unstable();
        locals.dedup();
        if locals.is_empty() {
            return Err(io::Error::other("Realm: no STUN addresses"));
        }
        Ok(locals)
    }

    async fn run(self: Arc<Self>, link: Arc<Link<'static>>, mut closed: oneshot::Receiver<()>) {
        let mut backoff = Duration::from_secs(1);
        loop {
            let register = async {
                let locals = self.discover(&link).await?;
                let (sid, ttl) = self.client.register(&locals).await?;
                Ok::<_, io::Error>((locals, sid, ttl))
            };
            let result = tokio::select! {
                _ = &mut closed => return,
                result = register => result,
            };
            match result {
                Ok((locals, sid, ttl)) => {
                    let session = Arc::new(Session {
                        realm: self.clone(),
                        link: link.clone(),
                        sid,
                        cache: tokio::sync::Mutex::new((Instant::now(), locals.into())),
                    });
                    let stopped = tokio::select! {
                        _ = &mut closed => true,
                        _ = session.heartbeat(ttl) => false,
                        _ = session.events() => false,
                    };
                    if stopped {
                        let _ =
                            timeout(Duration::from_secs(2), self.client.deregister(&session.sid))
                                .await;
                        return;
                    }
                    *link.inbox.lock().unwrap() = Inbox::default();
                    backoff = Duration::from_secs(1);
                }
                Err(err) => crate::logging::warn(format_args!(
                    "Realm registration failed ({:?})",
                    err.kind()
                )),
            }
            tokio::select! {
                _ = &mut closed => return,
                _ = sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }
}

fn canonical(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr
        && let Some(ip) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::new(ip.into(), v6.port());
    }
    addr
}

fn wire_addr(peer: SocketAddr, ipv6: bool) -> SocketAddr {
    match peer {
        SocketAddr::V4(v4) if ipv6 => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        _ => peer,
    }
}

fn usable(addr: SocketAddr) -> bool {
    addr.port() != 0
        && !addr.ip().is_unspecified()
        && !addr.ip().is_multicast()
        && !matches!(addr.ip(), IpAddr::V4(ip) if ip.is_broadcast())
}

// Only rendezvous-provided endpoints participate. Do not guess extra ports.
fn candidates(locals: &[SocketAddr], mut peers: Vec<SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    if peers.len() > MAX_ADDRS {
        return Err(io::Error::other("Realm: too many peers"));
    }
    for peer in &mut peers {
        *peer = canonical(*peer);
    }
    peers.retain(|p| usable(*p) && locals.iter().any(|a| a.is_ipv4() == p.is_ipv4()));
    peers.sort_unstable();
    peers.dedup();
    if peers.is_empty() {
        return Err(io::Error::other("Realm: no compatible peers"));
    }
    Ok(peers)
}

enum Socket<'a> {
    Client(&'a UdpSocket),
    Server(Weak<UdpSocket>),
}

impl Socket<'_> {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Client(socket) => socket.local_addr(),
            Self::Server(socket) => socket
                .upgrade()
                .ok_or(io::ErrorKind::NotConnected)?
                .local_addr(),
        }
    }

    async fn send(&self, packet: &[u8], peer: SocketAddr) -> io::Result<()> {
        let owned;
        let socket = match self {
            Self::Client(socket) => *socket,
            Self::Server(socket) => {
                owned = socket.upgrade().ok_or(io::ErrorKind::NotConnected)?;
                &owned
            }
        };
        let peer = wire_addr(peer, socket.local_addr()?.is_ipv6());
        socket.send_to(packet, peer).await?;
        Ok(())
    }
}

#[derive(Default)]
struct Inbox {
    stun: HashMap<SocketAddr, ([u8; 12], mpsc::Sender<SocketAddr>)>,
    punches: Vec<Attempt>,
}

struct Attempt {
    punch: Punch,
    peers: Arc<[SocketAddr]>,
    reply: oneshot::Sender<(SocketAddr, bool)>,
}

struct Link<'a> {
    socket: Socket<'a>,
    inbox: Mutex<Inbox>,
}

impl<'a> Link<'a> {
    fn new(socket: Socket<'a>) -> Self {
        Self {
            socket,
            inbox: Mutex::default(),
        }
    }

    fn input(&self, packet: &[u8], peer: SocketAddr) -> bool {
        let peer = canonical(peer);
        let mut inbox = self.inbox.lock().unwrap();
        if let Some((id, _)) = inbox.stun.get(&peer)
            && packet.get(8..20) == Some(id.as_slice())
            && let Some(mapped) = wire::mapped(packet)
            && mapped.is_ipv4() == peer.is_ipv4()
            && usable(mapped)
        {
            let (_, tx) = inbox.stun.remove(&peer).unwrap();
            let _ = tx.try_send(mapped);
            return true;
        }
        for (i, attempt) in inbox.punches.iter().enumerate() {
            if attempt.peers.contains(&peer)
                && let Some(ack) = attempt.punch.decode(packet)
            {
                let _ = inbox.punches.swap_remove(i).reply.send((peer, ack));
                return true;
            }
        }
        false
    }

    async fn punch(&self, punch: Punch, peers: Vec<SocketAddr>) -> io::Result<SocketAddr> {
        let peers: Arc<[SocketAddr]> = peers.into();
        let (reply, mut rx) = oneshot::channel();
        {
            let mut inbox = self.inbox.lock().unwrap();
            if inbox.punches.len() >= MAX_PUNCHES
                || inbox.punches.iter().any(|a| a.punch.nonce == punch.nonce)
            {
                return Err(io::Error::other("Realm: duplicate or excess punch"));
            }
            inbox.punches.push(Attempt {
                punch: punch.clone(),
                peers: peers.clone(),
                reply,
            });
        }
        let exchange = async {
            let mut timer = interval(PUNCH_INTERVAL);
            timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    result = &mut rx => {
                        let (peer, ack) = result.map_err(|_| io::ErrorKind::Interrupted)?;
                        if !ack {
                            self.socket.send(&punch.encode(true)?, peer).await?;
                        }
                        return Ok(peer);
                    }
                    _ = timer.tick() => {
                        for &peer in peers.iter() {
                            let _ = self.socket.send(&punch.encode(false)?, peer).await;
                        }
                    }
                }
            }
        };
        let result = timeout(PUNCH_TIMEOUT, exchange).await;
        drop(rx);
        self.inbox
            .lock()
            .unwrap()
            .punches
            .retain(|a| !a.reply.is_closed());
        result?
    }
}

struct Session {
    realm: Arc<Realm>,
    link: Arc<Link<'static>>,
    sid: String,
    cache: tokio::sync::Mutex<(Instant, Arc<[SocketAddr]>)>,
}

fn invalid_session(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
    )
}

impl Session {
    async fn locals(&self) -> Arc<[SocketAddr]> {
        let mut cache = self.cache.lock().await;
        if cache.0.elapsed() >= STUN_CACHE {
            if let Ok(addrs) = self.realm.discover(&self.link).await {
                cache.1 = addrs.into();
            }
            cache.0 = Instant::now();
        }
        cache.1.clone()
    }

    async fn heartbeat(&self, mut ttl: u32) {
        let mut last = Instant::now();
        let mut announced = self.locals().await;
        loop {
            let lifetime = Duration::from_secs(if ttl == 0 { 30 } else { ttl.into() });
            sleep(lifetime / 2).await;
            let locals = self.locals().await;
            let changed = if announced == locals {
                &[][..]
            } else {
                &locals[..]
            };
            match self.realm.client.heartbeat(&self.sid, changed).await {
                Ok(next) => {
                    announced = locals;
                    last = Instant::now();
                    if next != 0 {
                        ttl = next;
                    }
                }
                Err(err) if invalid_session(&err) || last.elapsed() >= lifetime => return,
                Err(_) => {}
            }
        }
    }

    async fn events(self: &Arc<Self>) {
        let mut active = JoinSet::new();
        let mut backoff = Duration::from_secs(1);
        loop {
            let mut stream = match self.realm.client.events(&self.sid).await {
                Ok(stream) => stream,
                Err(err) if invalid_session(&err) => return,
                Err(_) => {
                    sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            while let Ok((peers, nonce, obfs)) = stream.next().await {
                backoff = Duration::from_secs(1);
                while active.try_join_next().is_some() {}
                if active.len() >= MAX_PUNCHES || peers.is_empty() || peers.len() > MAX_ADDRS {
                    continue;
                }
                let Ok(punch) = Punch::parse(nonce, obfs) else {
                    continue;
                };
                let session = self.clone();
                active.spawn(async move {
                    let locals = session.locals().await;
                    let Ok(peers) = candidates(&locals, peers) else {
                        return;
                    };
                    let _ = session
                        .realm
                        .client
                        .respond(&session.sid, &punch.nonce, &locals)
                        .await;
                    let _ = session.link.punch(punch, peers).await;
                });
            }
            sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }
}
