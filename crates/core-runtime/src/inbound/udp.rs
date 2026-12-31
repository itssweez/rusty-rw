//! Shared UDP packet path for inbounds: a small NAT-like
//! session table keyed by (source, destination) that either hijacks DNS
//! (one exchange per datagram) or forwards through a connected outbound UDP
//! socket with an idle-timeout reverse reader (reference `udpnat.Service`).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use portable_atomic::AtomicU64;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, oneshot};
use tokio::task::AbortHandle;

use crate::clash_state::{CloseSignal, ConnHandle};
use crate::dns::QueryMeta;
use crate::inbound::{AnyWrite, Target};
use crate::logging;
use crate::outbound::block::Block;
use crate::route::{ConnContext, Decision, Outbound, Router, UdpDial};

/// Idle timeout for an outbound UDP flow (sing-box `C.UDPTimeout` family;
/// route-options `udp_timeout` is applied per-flow when present).
pub(crate) const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(120);
pub(super) const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Xray samples the whole carrier once per interval, independently of its UDP flows.
#[derive(Default, Clone)]
pub(crate) struct CarrierActivity(Arc<AtomicBool>);

impl CarrierActivity {
    pub(super) fn update(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub(super) async fn idle(&self, interval: Duration) {
        loop {
            tokio::time::sleep(interval).await;
            if !self.0.swap(false, Ordering::Relaxed) {
                return;
            }
        }
    }
}

pub(crate) struct Drain {
    pub released: oneshot::Sender<()>,
    pub idle: oneshot::Sender<()>,
}

// Drop the TCP accept future before acknowledging the move. The UDP half
// keeps its original socket and serves only flows it already owns.
pub(super) async fn serve_pair(
    tcp: impl Future<Output = ()>,
    udp: impl Future<Output = ()>,
    request: oneshot::Receiver<Drain>,
    retire: &Notify,
) {
    tokio::pin!(udp);
    let request = tokio::select! {
        Ok(request) = request => request,
        _ = tcp => return,
        _ = &mut udp => return,
    };
    retire.notify_one();
    let _ = request.released.send(());
    udp.await;
    let _ = request.idle.send(());
    // The owner joins the listener after its last flow expires.
    std::future::pending::<()>().await;
}

type FlowKey = (SocketAddr, SocketAddr);

/// Packets held back while the outbound socket is not writable. The old
/// code spent one `to_vec()` plus one `tokio::spawn` per packet here, which
/// turns a temporary full send buffer into a task-and-memory avalanche.
/// Now one writer task drains a bounded backlog and the newest packet is
/// dropped at the cap -- a UDP proxy loses datagrams under pressure anyway,
/// the difference is only whether it also loses its budget.
pub(super) const UDP_BACKLOG_MAX: usize = 64;

/// A stream of denied destinations must not grow the session table unboundedly.
/// Above this threshold discard the datagram without caching its decision.
pub(super) const DISCARD_CACHE_LIMIT: usize = 1024;

/// How many datagrams a flow may hold while a QUIC ClientHello comes
/// together. A post-quantum hello takes two; past this it is not coming.
const MAX_SNIFF_DATAGRAMS: usize = 8;

/// What [`UdpHub::open_flow`] made of a flow's datagrams so far.
enum Opened {
    Flow(Arc<Flow>),
    /// the sniff wants another datagram; route anyway after this long
    Wait(Duration),
}

struct Flow {
    tracker: ConnHandle,
    kind: FlowKind,
    last_ms: AtomicU64,
    timeout: Duration,
    vmess_mux: bool,
    /// datagrams `try_send` refused; drained in order by the writer task
    backlog: Mutex<VecDeque<Vec<u8>>>,
    /// exactly one writer task is (or will be) draining `backlog`
    writing: AtomicBool,
}

enum FlowKind {
    /// `action: hijack-dns` — stateless per-query exchange.
    Dns {
        outbound: Option<Arc<str>>,
        meta: Box<QueryMeta>,
    },
    /// Connected outbound socket + reverse pump to the client.
    Outbound { sock: Arc<UdpSocket> },
    /// Freedom also has a fixed deadline that traffic cannot extend.
    Discard { deadline: Option<Instant> },
}

impl Flow {
    fn closed(&self) -> bool {
        self.tracker.is_closed() || matches!(self.kind, FlowKind::Discard { .. }) && !self.active()
    }

    fn active(&self) -> bool {
        // VMess tasks own the timer. A cancelled reverse task drops its socket.
        if self.vmess_mux {
            return match &self.kind {
                FlowKind::Outbound { sock } => Arc::strong_count(sock) > 1,
                _ => true,
            };
        }
        self.idle() < self.timeout
            && !matches!(self.kind, FlowKind::Discard { deadline: Some(at) } if Instant::now() >= at)
    }

    fn uploaded(&self, n: usize) {
        self.tracker.add_upload(n as u64);
    }

    fn touch(&self) {
        self.last_ms.store(now_ms(), Ordering::Relaxed);
    }

    fn idle(&self) -> Duration {
        let last = self.last_ms.load(Ordering::Relaxed);
        Duration::from_millis(now_ms().saturating_sub(last))
    }

    async fn mux_timeout(&self) {
        if let FlowKind::Discard { deadline: Some(at) } = self.kind {
            tokio::time::sleep_until(at.into()).await;
            return;
        }
        if self.timeout.is_zero() {
            return;
        }
        // DNS and silent blackhole sample activity. The first packet counts.
        let mut previous = None;
        loop {
            tokio::time::sleep(self.timeout).await;
            if let Some(ms) = previous.replace(now_ms())
                && self.last_ms.load(Ordering::Relaxed) < ms
            {
                return;
            }
        }
    }

    /// Hold a datagram the socket would not take and make sure one writer
    /// task will send it. The swap only wins when no writer is running, so
    /// there is never a second one; the writer's own re-check covers the
    /// race where it exits between this push and that swap.
    fn hold_back(self: &Arc<Self>, payload: &[u8]) {
        {
            let mut backlog = self.backlog.lock().expect("backlog");
            if backlog.len() < UDP_BACKLOG_MAX {
                backlog.push_back(payload.to_vec());
            }
        }
        if !self.writing.swap(true, Ordering::AcqRel) {
            let flow = Arc::clone(self);
            tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = flow.tracker.wait_closed() => {}
                    _ = flow.drain_backlog() => {}
                }
            });
        }
    }

    /// Send the backlog in order; release the flag once empty, re-checking
    /// once so a push that raced the release cannot be stranded with no
    /// writer looking at it.
    async fn drain_backlog(&self) {
        'drain: loop {
            loop {
                let next = self.backlog.lock().expect("backlog").pop_front();
                let Some(pkt) = next else {
                    break;
                };
                if self.closed() {
                    return;
                }
                if let FlowKind::Outbound { sock } = &self.kind {
                    match tokio::time::timeout(self.timeout, sock.send(&pkt)).await {
                        Ok(Ok(n)) => self.uploaded(n),
                        _ => break 'drain,
                    }
                }
            }
            self.writing.store(false, Ordering::Release);
            if self.backlog.lock().expect("backlog").is_empty() {
                return;
            }
            if self.writing.swap(true, Ordering::AcqRel) {
                // a pusher beat us to the flag and spawned its own writer
                return;
            }
            // we reclaimed the racing push ourselves
        }
        self.writing.store(false, Ordering::Release);
    }
}

static START_EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

pub(crate) fn now_ms() -> u64 {
    let epoch = START_EPOCH.get_or_init(Instant::now);
    epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

/// How a reply datagram is framed before it goes back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum DatagramFrame {
    /// the bare payload (direct inbound)
    Raw,
    /// a SOCKS5 UDP relay header in front of it (mixed inbound)
    Socks,
    /// `[len:u16][payload]`, which is what `vmess.Service`'s `serverPacketConn`
    /// reads and writes for the UDP command
    LengthPrefixed,
    /// `[SOCKS address][len:u16][CRLF][payload]`
    Trojan,
    /// sing UoT legacy and v2 packet mode, address before the length.
    Uot,
    /// `[atyp][addr][port][payload]` (Shadowsocks AEAD UDP payload)
    Shadowsocks,
    /// `[len:u16][address][port][payload]` (PacketAddr mode in sing-box / v2fly)
    PacketAddr,
    /// Xray Mux.Cool Keep/Data reply, addressed by its session ID.
    Xudp(u16),
}

impl DatagramFrame {
    fn frame_into(self, target: &Target, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        out.clear();
        match self {
            DatagramFrame::Raw => out.extend_from_slice(payload),
            DatagramFrame::Socks | DatagramFrame::Shadowsocks => {
                if self == DatagramFrame::Socks {
                    out.extend_from_slice(&[0; 3]);
                }
                crate::outbound::proxy::put_target(out, target)?;
                out.extend_from_slice(payload);
            }
            DatagramFrame::Trojan => {
                crate::outbound::packet::put_trojan_packet(out, target, payload)?
            }
            DatagramFrame::LengthPrefixed | DatagramFrame::Uot => {
                if self == DatagramFrame::Uot {
                    crate::outbound::uot::put_target(out, target)?;
                }
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
            DatagramFrame::PacketAddr => {
                out.extend_from_slice(&[0; 2]);
                crate::outbound::packet::put_addr_port(out, target)?;
                out.extend_from_slice(payload);
                let len = u16::try_from(out.len() - 2).map_err(|_| io::ErrorKind::InvalidInput)?;
                out[..2].copy_from_slice(&len.to_be_bytes());
            }
            DatagramFrame::Xudp(id) => {
                out.extend_from_slice(&[0; 2]);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&[2, 1, 2]); // Keep, Data, UDP
                crate::outbound::packet::put_addr_port(out, target)?;
                out[7..].rotate_right(2);
                let len = (out.len() - 2) as u16;
                out[..2].copy_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
        }
        Ok(())
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub(crate) struct TunReply {
    pub src: SocketAddr,
    pub dest: SocketAddr,
    pub payload: Vec<u8>,
}

type AddressedWriter = (AnyWrite, Option<oneshot::Sender<()>>);

/// Where a reply datagram goes: back out of a socket the client is reading
/// from, down a stream it is reading a length-prefixed sequence off, or back to
/// the TUN interface.
#[derive(Clone)]
pub(crate) enum Reply {
    /// Weak on purpose: a session task that outlives its inbound must not be
    /// what holds the listening socket open, or the next `bind` after a
    /// reload gets `EADDRINUSE` (issue #5). The inbound owns the only strong
    /// handle, so aborting `serve` closes the port.
    Socket(Weak<UdpSocket>),
    Stream(Arc<tokio::sync::Mutex<AnyWrite>>),
    VmessMux {
        writer: Arc<tokio::sync::Mutex<AnyWrite>>,
        ended: tokio::sync::mpsc::Sender<(u16, Weak<UdpHub>, bool)>,
    },
    Addressed {
        writer: Arc<tokio::sync::Mutex<AddressedWriter>>,
        activity: CarrierActivity,
    },
    Xudp(super::xudp::ReturnPath),
    Hysteria(tokio::sync::mpsc::Sender<(String, Vec<u8>)>),
    #[allow(dead_code)]
    Tun {
        sender: tokio::sync::mpsc::Sender<TunReply>,
    },
    Shadowsocks2022(Arc<super::shadowsocks::udp2022::Response>),
    Shadowsocks {
        socket: Weak<UdpSocket>,
        method: crate::outbound::shadowsocks::crypto::Method,
        master_key: Arc<Vec<u8>>,
    },
}

/// A weak reply handle that is still backed by a socket.
fn live(socket: &Weak<UdpSocket>) -> io::Result<Arc<UdpSocket>> {
    socket
        .upgrade()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "udp socket is gone"))
}

impl Reply {
    async fn send(
        &self,
        framed: &mut [u8],
        source: SocketAddr,
        remote: &Target,
    ) -> std::io::Result<()> {
        match self {
            Reply::Socket(socket) => live(socket)?.send_to(framed, source).await.map(|_| ()),
            Reply::Xudp(path) => path.send(framed).await,
            Reply::Stream(writer) | Reply::VmessMux { writer, .. } => {
                writer.lock().await.write_all(framed).await
            }
            Reply::Addressed { writer, activity } => {
                // A partial frame corrupts the shared stream for every destination.
                let mut writer = writer.lock().await;
                let (stream, signal) = &mut *writer;
                let Some(failed) = signal.take() else {
                    return Err(io::ErrorKind::BrokenPipe.into());
                };
                if let Err(err) = stream.write_all(framed).await {
                    let _ = failed.send(());
                    return Err(err);
                }
                *signal = Some(failed);
                activity.update();
                Ok(())
            }
            Reply::Hysteria(sender) => sender
                .send((remote.to_string(), framed.to_vec()))
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe.into()),
            Reply::Tun { sender } => {
                let Target::Ip(src) = remote else {
                    return Err(io::Error::other("tun: expected IP reply"));
                };
                sender
                    .send(TunReply {
                        src: *src,
                        dest: source,
                        payload: framed.to_vec(),
                    })
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "tun reply channel closed")
                    })
            }
            Reply::Shadowsocks2022(session) => session.send(framed).await,
            Reply::Shadowsocks {
                socket,
                method,
                master_key,
            } => {
                let socket = live(socket)?;
                let mut packet = Vec::new();
                crate::outbound::shadowsocks::crypto::seal_datagram(
                    *method,
                    master_key,
                    &[],
                    framed,
                    &mut packet,
                )?;
                socket.send_to(&packet, source).await.map(|_| ())
            }
        }
    }
}

#[derive(Default)]
struct HubTasks {
    sweep: Option<AbortHandle>,
    flows: Vec<AbortHandle>,
}

#[derive(Default)]
struct Destinations {
    names: HashMap<Arc<Target>, SocketAddr>,
    next: u32,
}

pub(super) struct TargetKey {
    pub(super) addr: SocketAddr,
    // Pin the mapping across the gap between lookup and opening the flow.
    _name: Option<Arc<Target>>,
}

pub(crate) struct UdpHub {
    pub(super) local: Option<SocketAddr>,
    vless_route: Option<u16>,
    auth_user: Option<String>,
    router: Arc<Router>,
    flows: RwLock<HashMap<FlowKey, Arc<Flow>>>,
    destinations: std::sync::OnceLock<Mutex<Destinations>>,
    /// First packets for one tuple share an initialization gate, so a burst
    /// cannot create multiple proxy sessions whose idle tasks race each other.
    opening: Mutex<HashMap<FlowKey, Weak<tokio::sync::Mutex<()>>>>,
    /// Datagrams of flows not routed yet because a packet sniff asked for
    /// more, in arrival order. Touched only under the flow's opening gate.
    held: Mutex<HashMap<FlowKey, Vec<Vec<u8>>>>,
    tasks: Mutex<HubTasks>,
    flow_cleanup: Arc<Notify>,
    stream_changed: Notify,
    timeout: Duration,
    /// how replies are framed before they go back
    frame: DatagramFrame,
}

impl Drop for UdpHub {
    fn drop(&mut self) {
        self.stop();
    }
}

impl UdpHub {
    pub fn new(router: Arc<Router>, timeout: Duration, frame: DatagramFrame) -> Arc<Self> {
        Self::authenticated(router, timeout, frame, None)
    }

    pub fn authenticated(
        router: Arc<Router>,
        timeout: Duration,
        frame: DatagramFrame,
        auth_user: Option<String>,
    ) -> Arc<Self> {
        Self::with_metadata(router, timeout, frame, auth_user, None, None)
    }

    pub(super) fn with_metadata(
        router: Arc<Router>,
        timeout: Duration,
        frame: DatagramFrame,
        auth_user: Option<String>,
        local: Option<SocketAddr>,
        vless_route: Option<u16>,
    ) -> Arc<Self> {
        let hub = Arc::new(Self {
            local,
            vless_route,
            auth_user,
            router,
            flows: RwLock::new(HashMap::new()),
            destinations: Default::default(),
            opening: Mutex::new(HashMap::new()),
            held: Mutex::new(HashMap::new()),
            tasks: Mutex::default(),
            flow_cleanup: Arc::new(Notify::new()),
            stream_changed: Notify::new(),
            timeout: if timeout.is_zero() {
                // VLESS, VMess and Mux.Cool use the routed policy in open_flow.
                match frame {
                    DatagramFrame::LengthPrefixed | DatagramFrame::Xudp(_) => Duration::MAX,
                    _ => DEFAULT_UDP_TIMEOUT,
                }
            } else {
                timeout
            },
            frame,
        });
        let cleanup = Arc::clone(&hub.flow_cleanup);
        let sweeper = Arc::downgrade(&hub);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(SWEEP_INTERVAL) => {}
                    _ = cleanup.notified() => {}
                }
                let Some(sweeper) = sweeper.upgrade() else {
                    return; // the connection this hub belongs to is gone
                };
                sweeper.sweep().await;
            }
        });
        hub.tasks.lock().expect("hub tasks").sweep = Some(task.abort_handle());
        hub
    }

    fn track_flow_task(&self, task: AbortHandle) -> io::Result<()> {
        let mut tasks = self.tasks.lock().expect("hub tasks");
        // A pending dial may finish while the carrier is being stopped.
        if tasks.sweep.is_none() {
            task.abort();
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        tasks.flows.retain(|task| !task.is_finished());
        tasks.flows.push(task);
        Ok(())
    }

    /// Release per-flow reply sockets when a transparent listener is stopped.
    pub fn stop(&self) {
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        for task in tasks.sweep.into_iter().chain(tasks.flows) {
            task.abort();
        }
        self.flows
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.held.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    async fn sweep(&self) {
        let mut flows = self.flows.write().expect("flows");
        flows.retain(|_, flow| {
            if flow.vmess_mux && !matches!(flow.kind, FlowKind::Outbound { .. }) {
                // The timer owns removal even on a kick. Reclaim cancelled tasks.
                Arc::strong_count(flow) > 1
            } else {
                flow.active() && !flow.tracker.is_closed()
            }
        });
        if let Some(destinations) = self.destinations.get() {
            let mut destinations = destinations.lock().expect("destinations");
            if !destinations.names.is_empty() {
                let mut live: std::collections::HashSet<_> = flows.keys().map(|k| k.1).collect();
                // A pending sniff can move between held and opening during a sweep.
                let held = self.held.lock().expect("held");
                live.extend(held.keys().map(|k| k.1));
                live.extend(
                    self.opening
                        .lock()
                        .expect("opening")
                        .iter()
                        .filter(|(_, gate)| gate.strong_count() > 0)
                        .map(|(key, _)| key.1),
                );
                destinations
                    .names
                    .retain(|name, key| Arc::strong_count(name) > 1 || live.contains(key));
            }
        }
    }

    /// Fast path for the receive loops: an already-open outbound flow is fed
    /// straight from the reader — `try_send` with no copy and no per-packet
    /// task. Returns `false` when the flow is unknown (or is a DNS hijack,
    /// which needs the async exchange), and the caller should fall back to
    /// spawning the full [`UdpHub::handle`].
    pub fn try_existing(&self, source: SocketAddr, dest: SocketAddr, payload: &[u8]) -> bool {
        let flow = self
            .flows
            .read()
            .expect("flows")
            .get(&(source, dest))
            .filter(|flow| !flow.closed())
            .cloned();
        let Some(flow) = flow else {
            return false;
        };
        let sock = match &flow.kind {
            FlowKind::Outbound { sock } => sock,
            FlowKind::Dns { .. } => return false,
            FlowKind::Discard { .. } => {
                flow.uploaded(payload.len());
                flow.touch();
                return true;
            }
        };
        // while a writer is draining the backlog, new packets go behind it:
        // a lucky try_send must not overtake the queued datagrams
        if flow.writing.load(Ordering::Acquire) {
            flow.hold_back(payload);
            flow.touch();
            return true;
        }
        match sock.try_send(payload) {
            Ok(n) => {
                flow.uploaded(n);
                flow.touch();
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                flow.hold_back(payload);
                flow.touch();
                true
            }
            Err(err) => {
                logging::debug(format_args!("udp fast path send: {err}"));
                flow.touch();
                true
            }
        }
    }

    /// Handle one datagram received from `source` toward `dest`, and answer it
    /// through `reply`.
    pub async fn handle(
        self: &Arc<Self>,
        reply: Reply,
        source: SocketAddr,
        dest: SocketAddr,
        payload: &[u8],
        tag: &str,
    ) -> std::io::Result<()> {
        self.handle_routed(reply, source, dest, payload, tag, &Target::Ip(dest))
            .await
    }

    /// A scope ID cannot occur on the wire. It keeps names on the same port distinct
    /// without resolving them before routing chooses the outbound.
    pub(super) fn target_key(&self, target: &Target) -> io::Result<Option<TargetKey>> {
        let (host, port) = match target {
            Target::Ip(addr) => {
                return Ok(Some(TargetKey {
                    addr: *addr,
                    _name: None,
                }));
            }
            Target::Domain(host, port) => (host, port),
        };
        if host.is_empty() || host.len() > 255 || host.contains(char::REPLACEMENT_CHARACTER) {
            return Err(io::Error::other("invalid UDP domain"));
        }
        let mut table = self
            .destinations
            .get_or_init(Default::default)
            .lock()
            .expect("destinations");
        if let Some((name, addr)) = table.names.get_key_value(target) {
            return Ok(Some(TargetKey {
                addr: *addr,
                _name: Some(name.clone()),
            }));
        }
        if table.names.len() >= DISCARD_CACHE_LIMIT {
            // Drop this datagram without closing the multiplexed session.
            return Ok(None);
        }
        table.next = table
            .next
            .checked_add(1)
            .ok_or_else(|| io::Error::other("UDP destination IDs exhausted"))?;
        let key = SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::UNSPECIFIED,
            *port,
            0,
            table.next,
        ));
        let name = Arc::new(target.clone());
        table.names.insert(name.clone(), key);
        Ok(Some(TargetKey {
            addr: key,
            _name: Some(name),
        }))
    }

    pub(super) async fn handle_target(
        self: &Arc<Self>,
        reply: Reply,
        source: SocketAddr,
        target: &Target,
        payload: &[u8],
        tag: &str,
    ) -> io::Result<()> {
        let Some(key) = self.target_key(target)? else {
            return Ok(());
        };
        if self.try_existing(source, key.addr, payload) {
            return Ok(());
        }
        self.handle_routed(reply, source, key.addr, payload, tag, target)
            .await
    }

    /// The local flow key is independent of the destination used for routing and replies.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_routed(
        self: &Arc<Self>,
        reply: Reply,
        source: SocketAddr,
        dest: SocketAddr,
        payload: &[u8],
        tag: &str,
        target: &Target,
    ) -> std::io::Result<()> {
        let key = (source, dest);
        let active = || {
            self.flows
                .read()
                .expect("flows")
                .get(&key)
                .filter(|flow| !flow.closed())
                .cloned()
        };
        let flow = match active() {
            Some(flow) => {
                flow.touch();
                flow
            }
            None => {
                let _gate = self.gate(key).lock_owned().await;
                if let Some(existing) = active() {
                    existing.touch();
                    existing
                } else {
                    let mut held = self
                        .held
                        .lock()
                        .expect("held")
                        .remove(&key)
                        .unwrap_or_default();
                    let first = held.is_empty();
                    // Borrow the current datagram unless the sniffer needs to keep it.
                    let mut views = [payload; MAX_SNIFF_DATAGRAMS];
                    for (slot, packet) in views.iter_mut().zip(&held) {
                        *slot = packet;
                    }
                    let packets = &views[..=held.len()];
                    let force = packets.len() == MAX_SNIFF_DATAGRAMS;
                    match self
                        .open_flow(reply.clone(), source, dest, tag, target, packets, force)
                        .await?
                    {
                        Opened::Wait(timeout) => {
                            held.push(payload.to_vec());
                            self.held.lock().expect("held").insert(key, held);
                            if first {
                                self.route_held_after(key, timeout, reply, tag, target)?;
                            }
                            return Ok(());
                        }
                        Opened::Flow(flow) => {
                            // the held ones go first; this datagram goes below
                            for earlier in &held {
                                self.deliver(&flow, reply.clone(), source, target, earlier, tag)
                                    .await?;
                            }
                            flow
                        }
                    }
                }
            }
        };
        self.deliver(&flow, reply, source, target, payload, tag)
            .await
    }

    /// The opening gate of one tuple: first datagrams share it, so a burst
    /// cannot create multiple proxy sessions whose idle tasks race each other.
    fn gate(&self, key: FlowKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut opening = self.opening.lock().expect("opening");
        opening.retain(|_, gate| gate.strong_count() != 0);
        match opening.get(&key).and_then(Weak::upgrade) {
            Some(gate) => gate,
            None => {
                let gate = Arc::new(tokio::sync::Mutex::new(()));
                opening.insert(key, Arc::downgrade(&gate));
                gate
            }
        }
    }

    async fn deliver(
        &self,
        flow: &Flow,
        reply: Reply,
        source: SocketAddr,
        target: &Target,
        payload: &[u8],
        tag: &str,
    ) -> std::io::Result<()> {
        // Even a zero-delay Freedom block has already consumed this datagram.
        if flow.tracker.is_closed() {
            return Ok(());
        }
        let (outbound, meta) = match &flow.kind {
            FlowKind::Discard { .. } => {
                flow.uploaded(payload.len());
                return Ok(());
            }
            FlowKind::Outbound { sock } => {
                flow.uploaded(sock.send(payload).await?);
                return Ok(());
            }
            FlowKind::Dns { outbound, meta } => (outbound.as_deref(), meta),
        };
        flow.uploaded(payload.len());
        let dns = crate::dns::current()
            .ok_or_else(|| std::io::Error::other("hijack-dns: dns service not configured"))?;
        let response = tokio::select! {
            biased;
            _ = flow.tracker.wait_closed() => return Ok(()),
            result = dns.exchange_outbound(outbound, target, meta, payload) => result?,
        };
        let Some(mut resp) = response else {
            return Ok(());
        };
        logging::debug(format_args!(
            "udp hijack-dns {tag} {source} -> {target}: {}B reply",
            resp.len()
        ));
        let bytes = resp.len();
        match self.frame {
            DatagramFrame::Raw => {}
            DatagramFrame::LengthPrefixed => crate::dns::codec::prefix_length(&mut resp)?,
            DatagramFrame::Xudp(id) if flow.vmess_mux => {
                // Xray's DNS writer supplies no UDP endpoint for a Keep reply.
                let [hi, lo] = id.to_be_bytes();
                let [a, b] = u16::try_from(bytes)
                    .map_err(|_| io::Error::other("dns: response too large"))?
                    .to_be_bytes();
                resp.resize(bytes + 8, 0);
                resp.copy_within(..bytes, 8);
                resp[..8].copy_from_slice(&[0, 4, hi, lo, 2, 1, a, b]);
            }
            frame => {
                let mut framed = Vec::new();
                frame.frame_into(target, &resp, &mut framed)?;
                resp = framed;
            }
        }
        reply.send(&mut resp, source, target).await?;
        flow.tracker.add_download(bytes as u64);
        Ok(())
    }

    /// The rest of a split ClientHello may never come: once the sniff
    /// timeout runs out, route the flow on what it has and send what it held.
    fn route_held_after(
        self: &Arc<Self>,
        key: FlowKey,
        timeout: Duration,
        reply: Reply,
        tag: &str,
        target: &Target,
    ) -> io::Result<()> {
        let hub = Arc::downgrade(self);
        let tag = tag.to_string();
        let target = target.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            let Some(hub) = hub.upgrade() else {
                return;
            };
            let (source, dest) = key;
            let _gate = hub.gate(key).lock_owned().await;
            // a later datagram may have completed the sniff meanwhile
            let Some(held) = hub.held.lock().expect("held").remove(&key) else {
                return;
            };
            let views: Vec<_> = held.iter().map(Vec::as_slice).collect();
            let flow = match hub
                .open_flow(reply.clone(), source, dest, &tag, &target, &views, true)
                .await
            {
                Ok(Opened::Flow(flow)) => flow,
                Ok(Opened::Wait(_)) => return,
                Err(err) => {
                    logging::debug(format_args!("udp {tag} {source}: {err}"));
                    return;
                }
            };
            for datagram in &held {
                if let Err(err) = hub
                    .deliver(&flow, reply.clone(), source, &target, datagram, &tag)
                    .await
                {
                    logging::debug(format_args!("udp {tag} {source}: {err}"));
                    return;
                }
            }
        });
        self.track_flow_task(task.abort_handle())
    }

    /// Route a new flow by its datagrams so far and open it. `force` routes
    /// even when the sniff would rather see another datagram.
    #[allow(clippy::too_many_arguments)]
    async fn open_flow(
        self: &Arc<Self>,
        reply: Reply,
        source: SocketAddr,
        dest: SocketAddr,
        tag: &str,
        target: &Target,
        datagrams: &[&[u8]],
        force: bool,
    ) -> std::io::Result<Opened> {
        let key = (source, dest);
        let mut ctx = ConnContext::new(tag, source, target.clone(), "udp");
        ctx.auth_user = self.auth_user.clone();
        let inner = self.router.inner();
        ctx.local = self.local;
        ctx.vless_route = self.vless_route;
        let decision = inner.route_packet(&mut ctx, datagrams).await?;
        if !force && ctx.sniff_error == Some(crate::route::SniffError::NeedMore) {
            return Ok(Opened::Wait(
                ctx.sniff_timeout
                    .unwrap_or(crate::route::rule::DEFAULT_SNIFF_TIMEOUT),
            ));
        }
        logging::debug(format_args!(
            "udp {tag} {source} -> {} => {:?}",
            ctx.destination, decision
        ));
        let (outbound, member) = match decision {
            Decision::HijackDns => (None, None),
            Decision::Outbound(idx) => {
                self.router.check_route(&inner)?;
                let (outbound, member) = inner.resolve_peer(idx)?;
                (Some(outbound), member)
            }
        };
        let mut meta = super::clash_meta(&ctx, &inner, decision, member);
        let transport_timeout = ctx.udp_timeout.unwrap_or(self.timeout);
        let mut timeout = transport_timeout;
        // VMess already samples the user timer across the entire Mux carrier.
        let vmess_mux = matches!(reply, Reply::VmessMux { .. });
        if outbound.is_some() || vmess_mux {
            // Dialing a proxy starts its bridge before the local flow is registered.
            let idle = crate::clash_state::policy::route_idle(&meta, vmess_mux);
            timeout = timeout.min(Duration::from_secs(idle.into()));
        }
        let dial = if let Some(outbound) = outbound {
            if timeout.is_zero()
                && !(vmess_mux
                    && matches!(
                        outbound,
                        Outbound::Freedom(_) | Outbound::Block(Block::Silent)
                    ))
            {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let target = if ctx.udp_disable_domain_unmapping == Some(false)
                && let Some(orig) = &ctx.origin_destination
            {
                orig
            } else {
                &ctx.destination
            };
            let dial = Box::pin(outbound.connect_udp_flow(target, ctx.inbound.as_deref()));
            let dial = crate::outbound::packet::UDP_BRIDGE_TIMEOUT
                .scope(timeout, dial)
                .await?;
            if let (UdpDial::Socket(sock), Outbound::Direct(_) | Outbound::Freedom(_)) =
                (&dial, outbound)
                && (matches!(target, Target::Domain(..))
                    || matches!(
                        meta.context
                            .as_ref()
                            .and_then(|ctx| ctx.freedom_redirect.as_deref()),
                        Some(Target::Domain(..))
                    ))
            {
                meta.peer = sock.peer_addr().ok();
            }
            Some(dial)
        } else {
            None
        };
        let socket = matches!(dial, Some(UdpDial::Socket(_) | UdpDial::Tunnel(..)));
        let cleanup = (!socket && !vmess_mux).then(|| Arc::clone(&self.flow_cleanup));
        let blocked = matches!(dial, Some(UdpDial::Blocked(_)));
        let tracker = ConnHandle::open_with_cleanup(meta, cleanup, blocked);
        self.router.check_route(&inner)?;
        if tracker.limits.idle == 0 && (!vmess_mux || socket) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if !vmess_mux {
            timeout = timeout.min(Duration::from_secs(tracker.limits.idle.into()));
        } else if matches!(dial, Some(UdpDial::Blocked(_) | UdpDial::Blackhole)) {
            // Both discard handlers run before Xray starts any outbound policy timer.
            timeout = transport_timeout;
        }
        let mux_timer = match &reply {
            Reply::VmessMux { ended, .. } if !socket => Some(ended.clone()),
            _ => None,
        };
        let kind = match dial {
            None => FlowKind::Dns {
                outbound: ctx.dns_outbound,
                meta: Box::new(QueryMeta {
                    inbound: ctx.inbound,
                    source: Some(source.ip()),
                    network: Some("udp".to_string()),
                }),
            },
            Some(UdpDial::Blocked(delay)) => FlowKind::Discard {
                deadline: Some(Instant::now() + delay),
            },
            Some(UdpDial::Blackhole) => {
                timeout = timeout.min(crate::outbound::block::idle());
                FlowKind::Discard { deadline: None }
            }
            Some(dial) => {
                let reply_target = match (&dial, target) {
                    (UdpDial::Tunnel(_, peer), Target::Domain(..)) => Target::Ip(*peer),
                    // Xray encodes numeric hosts as IPs in XUDP replies, after routing.
                    (_, Target::Domain(host, port))
                        if matches!(self.frame, DatagramFrame::Xudp(_)) =>
                    {
                        match host.parse() {
                            Ok(ip) => Target::Ip(SocketAddr::new(ip, *port)),
                            Err(_) => target.clone(),
                        }
                    }
                    _ => target.clone(),
                };
                let sock = dial.into_socket()?;
                let sock = Arc::new(sock);
                let task = spawn_reverse(
                    Some(tracker.close_signal()),
                    Arc::clone(&sock),
                    reply,
                    self.frame,
                    reply_target,
                    tag,
                    timeout,
                    vmess_mux && timeout < transport_timeout,
                    Arc::clone(self),
                    key,
                );
                self.track_flow_task(task)?;
                FlowKind::Outbound { sock }
            }
        };
        let flow = Arc::new(Flow {
            tracker,
            kind,
            last_ms: AtomicU64::new(now_ms()),
            timeout,
            vmess_mux,
            backlog: Mutex::new(VecDeque::new()),
            writing: AtomicBool::new(false),
        });
        let mut flows = self.flows.write().expect("flows");
        // A kick can arrive after registration and before publication in this hub.
        if !flow.closed()
            && (flows.len() < DISCARD_CACHE_LIMIT || !matches!(flow.kind, FlowKind::Discard { .. }))
        {
            flows.insert(key, Arc::clone(&flow));
            if let (Some(ended), DatagramFrame::Xudp(id)) = (mux_timer, self.frame) {
                let weak = Arc::downgrade(self);
                let flow = flow.clone();
                let task = tokio::spawn(async move {
                    tokio::select! {
                        _ = flow.tracker.wait_closed() => {}
                        _ = flow.mux_timeout() => {}
                    }
                    let Some(hub) = weak.upgrade() else { return };
                    {
                        let mut flows = hub.flows.write().expect("flows");
                        if flows.get(&key).is_none_or(|live| !Arc::ptr_eq(live, &flow)) {
                            return;
                        }
                        flows.remove(&key);
                    }
                    let error = matches!(flow.kind, FlowKind::Discard { .. });
                    if !error {
                        // Wake an outstanding DNS exchange before sending End.
                        crate::clash_state::close(flow.tracker.id());
                    }
                    if hub.is_idle() {
                        let _ = ended.send((id, weak, error)).await;
                    }
                });
                self.track_flow_task(task.abort_handle())?;
            }
        }
        if self.frame == DatagramFrame::LengthPrefixed {
            self.stream_changed.notify_one();
        }
        Ok(Opened::Flow(flow))
    }

    fn touch_flow(&self, key: FlowKey, socket: &Arc<UdpSocket>, n: usize) -> bool {
        let flows = self.flows.read().expect("flows");
        let Some(flow) = flows.get(&key) else {
            return false;
        };
        if let FlowKind::Outbound { sock } = &flow.kind
            && Arc::ptr_eq(sock, socket)
        {
            flow.tracker.add_download(n as u64);
            flow.touch();
            return true;
        }
        false
    }

    fn flow_is_active(&self, key: FlowKey, socket: &Arc<UdpSocket>, since: Option<u64>) -> bool {
        self.flows
            .read()
            .expect("flows")
            .get(&key)
            .is_some_and(|flow| {
                matches!(&flow.kind, FlowKind::Outbound {sock} if Arc::ptr_eq(sock, socket))
                    && match since {
                        Some(ms) => flow.last_ms.load(Ordering::Relaxed) >= ms,
                        None => flow.idle() < flow.timeout,
                    }
            })
    }

    pub fn is_idle(&self) -> bool {
        !self
            .flows
            .read()
            .expect("flows")
            .values()
            .any(|flow| flow.active())
    }

    pub fn has_active_flow(&self, source: SocketAddr, dest: SocketAddr) -> bool {
        self.flows
            .read()
            .expect("flows")
            .get(&(source, dest))
            .is_some_and(|flow| flow.active())
    }

    pub(super) fn mux_finished(&self) -> bool {
        // Keep a pending sniff from publishing a flow between the idle
        // check and the check of its opening gate. Same lock order as sweep.
        let flows = self.flows.read().expect("flows");
        !flows.values().any(|flow| flow.active())
            && self.held.lock().expect("held").is_empty()
            && self
                .opening
                .lock()
                .expect("opening")
                .values()
                .all(|gate| gate.strong_count() == 0)
    }

    fn remove_flow(&self, key: FlowKey, socket: &Arc<UdpSocket>) -> bool {
        let mut flows = self.flows.write().expect("flows");
        if flows.get(&key).is_some_and(
            |flow| matches!(&flow.kind, FlowKind::Outbound {sock} if Arc::ptr_eq(sock, socket)),
        ) {
            flows.remove(&key);
            if self.frame == DatagramFrame::LengthPrefixed {
                self.stream_changed.notify_one();
            }
            return true;
        }
        false
    }
}

pub(crate) struct StopHub(pub(crate) Arc<UdpHub>);

impl Drop for StopHub {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// The UDP command of a proxy-protocol server inbound: `[len:u16][payload]` in
/// both directions over the connection the client already opened, with every
/// datagram going to the destination its request head named.
///
/// `vmess.Service`'s `serverPacketConn` byte for byte -- a length, the payload,
/// and no address in either direction, because the head carried it. The
/// VLESS UDP command uses the same framing.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_stream_datagrams<S>(
    mut reader: S,
    writer: Arc<tokio::sync::Mutex<AnyWrite>>,
    source: SocketAddr,
    mut target: Target,
    tag: &str,
    router: &Arc<Router>,
    user: String,
    metadata: (SocketAddr, Option<u16>),
) -> std::io::Result<()>
where
    S: AsyncRead + Unpin,
{
    let seconds = crate::clash_state::policy::initial_stream_idle(tag, &user);
    if seconds == 0 {
        return Ok(());
    }
    // One destination per stream. A domain needs only a local key until routing.
    let dest = match &target {
        Target::Ip(addr) => *addr,
        Target::Domain(host, port) => {
            if host.is_empty() || host.contains(char::REPLACEMENT_CHARACTER) {
                return Err(io::Error::other("invalid UDP domain"));
            }
            if let Ok(ip) = host.parse() {
                let addr = SocketAddr::new(ip, *port);
                target = Target::Ip(addr);
                addr
            } else {
                SocketAddr::from(([0; 4], *port))
            }
        }
    };
    let hub = UdpHub::with_metadata(
        Arc::clone(router),
        Duration::ZERO,
        DatagramFrame::LengthPrefixed,
        Some(user),
        Some(metadata.0),
        metadata.1,
    );
    let _stop_hub = StopHub(Arc::clone(&hub));
    let reply = Reply::Stream(writer);
    let relay = async {
        // Read the prefix and payload together. Keep only the unfinished frame.
        let mut buf = Vec::with_capacity(1500);
        loop {
            if reader.read_buf(&mut buf).await? == 0 {
                return if buf.is_empty() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
            let mut start = 0;
            let mut missing = 0;
            while buf.len() - start >= 2 {
                let size = usize::from(u16::from_be_bytes([buf[start], buf[start + 1]]));
                let end = start + 2 + size;
                if end > buf.len() {
                    missing = end - buf.len();
                    break;
                }
                hub.handle_routed(
                    reply.clone(),
                    source,
                    dest,
                    &buf[start + 2..end],
                    tag,
                    &target,
                )
                .await?;
                start = end;
            }
            buf.drain(..start);
            // Reserve only for the remaining frame, at most a u16 payload and its prefix.
            buf.reserve_exact(missing);
        }
    };
    // This carrier has one destination. Once routed, its flow owns the timer.
    let idle = async {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(seconds.into())) => return,
            _ = hub.stream_changed.notified() => {}
        }
        loop {
            let flow = hub
                .flows
                .read()
                .expect("flows")
                .get(&(source, dest))
                .cloned();
            let Some(flow) = flow else { return };
            let mut remaining = flow.timeout.saturating_sub(flow.idle());
            if let FlowKind::Discard { deadline: Some(at) } = flow.kind {
                remaining = remaining.min(at.saturating_duration_since(Instant::now()));
            }
            if remaining.is_zero() {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(remaining) => {}
                _ = hub.stream_changed.notified() => {}
                _ = flow.tracker.wait_closed() => return,
            }
        }
    };
    tokio::select! {
        result = relay => result,
        _ = idle => Ok(()),
    }
}

/// The sing-mux packet path requires an address.
pub(crate) fn udp_destination(destination: &Target) -> std::io::Result<SocketAddr> {
    match destination {
        Target::Ip(addr) => Ok(*addr),
        Target::Domain(host, port) => {
            if let Ok(ip) = host.parse::<IpAddr>() {
                Ok(SocketAddr::new(ip, *port))
            } else {
                Err(std::io::Error::other(format!(
                    "the udp command names the destination in its head, and {host:?} is not an address"
                )))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_reverse(
    close: Option<CloseSignal>,
    outbound: Arc<UdpSocket>,
    reply: Reply,
    frame: DatagramFrame,
    target: Target,
    tag: &str,
    idle: Duration,
    sampled: bool,
    hub: Arc<UdpHub>,
    key: FlowKey,
) -> AbortHandle {
    let source = key.0;
    let tag = tag.to_string();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        // framing buffer for non-Raw frames, kept across datagrams so the
        // capacity survives; Raw replies borrow `buf` directly and never
        // touch it
        let mut out = Vec::new();
        let mut deadline = sampled.then(|| tokio::time::Instant::now() + idle);
        let mut previous = None;
        loop {
            let recv = outbound.recv(&mut buf);
            let receive = match deadline {
                Some(at) => tokio::time::timeout_at(at, recv),
                None => tokio::time::timeout(idle, recv),
            };
            let received = tokio::select! {
                biased;
                _ = async { if let Some(signal) = &close { signal.wait().await } }, if close.is_some() => {
                    break;
                }
                result = receive => result,
            };
            match received {
                Ok(Ok(n)) => {
                    // Both directions count as activity. A receive-only media
                    // flow must keep its established proxy/NAT session.
                    if !hub.touch_flow(key, &outbound, n) {
                        return;
                    }
                    let framed: &mut [u8] = if frame == DatagramFrame::Raw {
                        &mut buf[..n]
                    } else {
                        if frame.frame_into(&target, &buf[..n], &mut out).is_err() {
                            continue;
                        }
                        &mut out
                    };
                    if let Err(err) = reply.send(framed, source, &target).await {
                        logging::debug(format_args!("udp reverse {tag} {source}: {err}"));
                        break;
                    }
                }
                Ok(Err(err)) => {
                    logging::debug(format_args!("udp reverse {tag} {source}: {err}"));
                    break;
                }
                Err(_) => {
                    // The opening packet counts in the first interval. Subsequent
                    // samples include uploads and replies since the previous tick.
                    let since = if sampled {
                        deadline = Some(tokio::time::Instant::now() + idle);
                        let Some(ms) = previous.replace(now_ms()) else { continue };
                        Some(ms)
                    } else {
                        None
                    };
                    if !hub.flow_is_active(key, &outbound, since) {
                        break;
                    }
                }
            }
        }
        if hub.remove_flow(key, &outbound)
            && let (DatagramFrame::Xudp(id), Reply::VmessMux { ended, .. }) = (frame, reply)
            && hub.is_idle()
        {
            let _ = ended.send((id, Arc::downgrade(&hub), false)).await;
        }
    })
    .abort_handle()
}
