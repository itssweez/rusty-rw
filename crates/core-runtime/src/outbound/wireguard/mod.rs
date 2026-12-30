//! WireGuard endpoint and managed inbound.
//!
//! One stack task per endpoint owns a `smoltcp` interface over a virtual
//! device; TCP goes through smoltcp, UDP is wrapped into IPv4 packets
//! directly. Handshake/crypto lives in [`noise`]; timers and the transport
//! session follow <https://www.wireguard.com/protocol/>.

mod dns;
pub mod kernel;
pub mod noise;

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{
    ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken as PhyRxToken,
    TxToken as PhyTxToken,
};
use smoltcp::socket::tcp::State as TcpState;
use smoltcp::socket::tcp::{Socket as TcpSock, SocketBuffer as TcpBuffer};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

use crate::clash_state::journal;
use crate::finalmask::{DatagramMask, MaskTransport, Noise, UDP_SIZE, UdpHop};
use crate::inbound::udp::{DEFAULT_UDP_TIMEOUT, DatagramFrame, Reply, StopHub, TunReply, UdpHub};
use crate::inbound::{AnyStream, Target};
use crate::logging;
use crate::outbound::quic::udp_loopback_pair;
use crate::outbound::shadowsocks::crypto::decode_base64_std;
use crate::outbound::urltest::parse_duration;

const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
const REKEY_ATTEMPT_COUNT: u32 = 20;
const COOKIE_TTL: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const RESOLVE_RETRY: Duration = Duration::from_secs(30);

const DEFAULT_MTU: usize = 1408;
const DEFAULT_PORT: u16 = 51820;
const EPHEMERAL_BASE: u16 = 49152;

const SCRATCH_BUF: usize = 65_536;
const CMD_QUEUE: usize = 512;
const REPLY_QUEUE: usize = 256;
const PENDING_MAX: usize = 512;
const EGRESS_BUF_MAX: usize = 16 << 20;
const MAX_DATAGRAM: usize = 65_535;

/// Endpoint fields accepted by check but not honored by the runtime.
const IGNORED_FIELDS: &[&str] = &[
    "udp_mapping",
    "udp_filtering",
    "udp_nat_max",
    "workers",
    "routing_mark",
    "network_strategy",
    "reserved",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "netns",
];

fn jitter() -> Duration {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    Duration::from_millis(u16::from_le_bytes(b) as u64 % 333)
}

fn b64_key(value: &str, at: &str) -> anyhow::Result<[u8; 32]> {
    let raw = decode_base64_std(value).map_err(|e| anyhow::anyhow!("{at}: decode key: {e}"))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("{at}: key must be 32 bytes, got {}", v.len()))?;
    Ok(arr)
}

#[derive(Clone, Debug)]
struct PeerConfig {
    email: Option<String>,
    host: String,
    port: u16,
    public_key: [u8; 32],
    pre_shared_key: Option<[u8; 32]>,
    allowed_ips_v4: Vec<(u32, u8)>,
    allowed_ips_v6: Vec<(u128, u8)>,
    keepalive: Option<Duration>,
}

#[derive(Clone, Debug)]
pub(crate) struct WgConfig {
    tag: String,
    count_outbound: bool,
    private_key: [u8; 32],
    public_key: [u8; 32],
    listen_port: u16,
    reserved: [u8; 3],
    mask: Option<Arc<DatagramMask>>,
    mtu: usize,
    local_cidrs: Vec<IpCidr>,
    local_addr_v4: Option<Ipv4Addr>,
    local_addr_v6: Option<Ipv6Addr>,
    peers: Vec<PeerConfig>,
    udp_timeout: Duration,
}

/// `UdpOpen` completion: local port + reply stream.
type UdpReply = oneshot::Sender<Result<(UdpTx, mpsc::Receiver<bytes::Bytes>), String>>;

struct UdpTx {
    port: u16,
    cmd_tx: mpsc::Sender<Cmd>,
}

impl UdpTx {
    async fn send(&self, bytes: bytes::Bytes) -> io::Result<()> {
        self.cmd_tx
            .send(Cmd::UdpSend {
                port: self.port,
                bytes,
            })
            .await
            .map_err(|_| io::Error::other("wireguard: stack task stopped"))
    }
}

impl Drop for UdpTx {
    fn drop(&mut self) {
        // A cancelled DNS lookup must release its port even if the command queue is full.
        if let Err(mpsc::error::TrySendError::Full(close)) =
            self.cmd_tx.try_send(Cmd::UdpClose { port: self.port })
        {
            let tx = self.cmd_tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(close).await;
            });
        }
    }
}

enum Cmd {
    TcpConnect {
        id: u32,
        dst: SocketAddr,
        to_caller: mpsc::Sender<bytes::Bytes>,
        resp: oneshot::Sender<Result<(), String>>,
    },
    TcpData {
        id: u32,
        bytes: bytes::Bytes,
    },
    TcpClose {
        id: u32,
    },
    UdpOpen {
        target: SocketAddr,
        cmd_tx: mpsc::Sender<Cmd>,
        resp: UdpReply,
    },
    UdpSend {
        port: u16,
        bytes: bytes::Bytes,
    },
    UdpClose {
        port: u16,
    },
}

#[derive(Debug)]
struct WgShared {
    cmd_tx: mpsc::Sender<Cmd>,
    next_id: AtomicU32,
    waker: Arc<tokio::sync::Notify>,
}

/// WireGuard endpoint outbound (see module docs).
pub struct WireGuard {
    cfg: WgConfig,
    remote_dns: Option<dns::RemoteDns>,
    source: Option<crate::dns::transport::IpPrefix>,
    udp_hop: Option<Arc<UdpHop>>,
    system: bool,
    interface_name: Option<String>,
    #[allow(dead_code)]
    kernel_guard: AsyncMutex<Option<Arc<kernel::KernelWireGuard>>>,
    shared: AsyncMutex<Option<Arc<WgShared>>>,
    router: std::sync::OnceLock<Arc<crate::route::Router>>,
}

impl std::fmt::Debug for WireGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuard")
            .field("cfg", &self.cfg)
            .field("system", &self.system)
            .field("interface_name", &self.interface_name)
            .finish()
    }
}

impl WireGuard {
    pub fn build(obj: &Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        let system = obj.get("system").and_then(Value::as_bool).unwrap_or(false);
        let interface_name = obj
            .get("interface_name")
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .map(String::from);
        for f in IGNORED_FIELDS {
            if obj.get(*f).is_some_and(|v| !v.is_null()) {
                logging::warn(format_args!(
                    "wireguard endpoint {at}: {f} is not implemented yet (ignored)"
                ));
            }
        }

        let raw_priv = obj
            .get("private_key")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}: missing private key"))?;
        let private_key = b64_key(raw_priv, at)?;
        let public_key =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_key))
                .to_bytes();

        let listen_port = obj
            .get("listen_port")
            .and_then(Value::as_u64)
            .map(|v| v as u16)
            .unwrap_or(0);
        let mtu = obj
            .get("mtu")
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .filter(|v| *v > 0)
            .unwrap_or(DEFAULT_MTU);

        let mut local_cidrs = Vec::new();
        if let Some(Value::Array(list)) = obj.get("address") {
            for (i, entry) in list.iter().enumerate() {
                let raw = entry
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("{at}.address[{i}]: must be a string"))?;
                if let Ok(cidr) = raw.parse::<IpCidr>() {
                    local_cidrs.push(cidr);
                } else if let Ok(ip) = raw.parse::<Ipv4Addr>() {
                    local_cidrs.push(IpCidr::new(IpAddress::from(ip), 32));
                } else if let Ok(ip) = raw.parse::<Ipv6Addr>() {
                    local_cidrs.push(IpCidr::new(IpAddress::from(ip), 128));
                } else {
                    anyhow::bail!("{at}.address[{i}]: invalid address {raw:?}");
                }
            }
        }
        let mut local_addr_v4 = None;
        let mut local_addr_v6 = None;
        for c in &local_cidrs {
            anyhow::ensure!(
                c.address().is_unicast() || c.address().is_unspecified(),
                "{at}: invalid WireGuard interface address"
            );
            match c.address() {
                IpAddress::Ipv4(ip) => {
                    if local_addr_v4.is_none() {
                        local_addr_v4 = Some(ip);
                    }
                }
                IpAddress::Ipv6(ip) => {
                    if local_addr_v6.is_none() {
                        local_addr_v6 = Some(ip);
                    }
                }
            }
        }
        if local_addr_v4.is_none() && local_addr_v6.is_none() {
            anyhow::bail!("{at}: missing ip address");
        }

        let mut peers = Vec::new();
        if let Some(value) = obj.get("peers").or_else(|| obj.get("users"))
            && !matches!(value, Value::Null | Value::Object(_))
        {
            let list = value
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("{at}.peers: must be an array"))?;
            for (j, entry) in list.iter().enumerate() {
                if entry.is_null()
                    || entry.as_str().is_some_and(str::is_empty)
                    || entry.as_f64() == Some(0.0)
                {
                    continue;
                }
                let peer_at = format!("{at}.peers[{j}]");
                let peer = entry
                    .as_object()
                    .ok_or_else(|| anyhow::anyhow!("{peer_at}: must be an object"))?;
                let host = peer
                    .get("address")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let port = peer
                    .get("port")
                    .and_then(Value::as_u64)
                    .map(|v| v as u16)
                    .unwrap_or(DEFAULT_PORT);
                let raw_pub = peer
                    .get("public_key")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("{peer_at}: missing public key"))?;
                let public_key = b64_key(raw_pub, &peer_at)?;
                let pre_shared_key = match peer.get("pre_shared_key") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) if s.is_empty() => None,
                    Some(Value::String(s)) => Some(b64_key(s, &peer_at)?),
                    Some(_) => anyhow::bail!("{peer_at}.pre_shared_key: must be a string"),
                };
                let mut allowed_ips_v4 = Vec::new();
                let mut allowed_ips_v6 = Vec::new();
                if let Some(Value::Array(list)) = peer.get("allowed_ips") {
                    for (k, entry) in list.iter().enumerate() {
                        let raw = entry.as_str().ok_or_else(|| {
                            anyhow::anyhow!("{peer_at}.allowed_ips[{k}]: must be a string")
                        })?;
                        if let Ok(cidr) = raw.parse::<IpCidr>() {
                            match cidr.address() {
                                IpAddress::Ipv4(ip) => {
                                    let net = u32::from(ip);
                                    let bits = cidr.prefix_len();
                                    let net = if bits == 0 {
                                        0
                                    } else {
                                        net & (u32::MAX << (32 - bits))
                                    };
                                    allowed_ips_v4.push((net, bits));
                                }
                                IpAddress::Ipv6(ip) => {
                                    let net = u128::from(ip);
                                    let bits = cidr.prefix_len();
                                    let net = if bits == 0 {
                                        0
                                    } else {
                                        net & (u128::MAX << (128 - bits))
                                    };
                                    allowed_ips_v6.push((net, bits));
                                }
                            }
                        } else if let Ok(ip) = raw.parse::<Ipv4Addr>() {
                            allowed_ips_v4.push((u32::from(ip), 32));
                        } else if let Ok(ip) = raw.parse::<Ipv6Addr>() {
                            allowed_ips_v6.push((u128::from(ip), 128));
                        } else {
                            anyhow::bail!("{peer_at}.allowed_ips[{k}]: invalid prefix {raw:?}");
                        }
                    }
                } else if !obj.contains_key("users") {
                    anyhow::bail!("{peer_at}: missing allowed ips");
                }
                let keepalive = match peer.get("persistent_keepalive_interval") {
                    None | Some(Value::Null) => None,
                    Some(value) => {
                        let secs = value
                            .as_u64()
                            .filter(|n| *n <= u32::MAX as u64)
                            .ok_or_else(|| {
                                anyhow::anyhow!("{peer_at}.persistent_keepalive_interval")
                            })?;
                        (secs > 0).then(|| Duration::from_secs(secs))
                    }
                };
                peers.push(PeerConfig {
                    email: peer
                        .get("email")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    host,
                    port,
                    public_key,
                    pre_shared_key,
                    allowed_ips_v4,
                    allowed_ips_v6,
                    keepalive,
                });
            }
        }

        if obj.contains_key("users") {
            use std::collections::HashSet;
            anyhow::ensure!(private_key != [0; 32], "{at}: missing WireGuard secret key");
            let mut keys = HashSet::new();
            let mut v4 = HashSet::new();
            let mut v6 = HashSet::new();
            let secret = x25519_dalek::StaticSecret::from(private_key);
            for peer in peers.iter_mut().rev() {
                anyhow::ensure!(
                    peer.public_key != public_key
                        && keys.insert(peer.public_key)
                        && secret
                            .diffie_hellman(&peer.public_key.into())
                            .was_contributory(),
                    "{at}: invalid or repeated WireGuard peer"
                );
                // WireGuard gives an exact prefix to the last peer that installs it.
                // Use profile order for listeners, where Xray iterates an unordered map.
                peer.allowed_ips_v4.retain(|ip| v4.insert(*ip));
                peer.allowed_ips_v6.retain(|ip| v6.insert(*ip));
            }
        }
        let udp_timeout = parse_duration(obj.get("udp_timeout"), DEFAULT_UDP_TIMEOUT, at)?;
        let mask = obj
            .get("obfs")
            .map(|layers| {
                DatagramMask::parse(
                    layers,
                    obj.contains_key("users"),
                    MaskTransport::Wireguard(mtu),
                    at,
                )
            })
            .transpose()?;
        anyhow::ensure!(
            !system || mask.as_ref().is_none_or(|m| m.realm.is_none()),
            "{at}: Realm requires userspace WireGuard"
        );

        Ok(Self {
            cfg: WgConfig {
                tag: at.to_string(),
                count_outbound: false,
                private_key,
                public_key,
                listen_port,
                reserved: [0; 3],
                mask: mask.map(Arc::new),
                mtu,
                local_cidrs,
                local_addr_v4,
                local_addr_v6,
                peers,
                udp_timeout,
            },
            udp_hop: None,
            source: None,
            remote_dns: None,
            system,
            interface_name,
            kernel_guard: AsyncMutex::new(None),
            shared: AsyncMutex::new(None),
            router: std::sync::OnceLock::new(),
        })
    }

    pub fn attach_router(&self, router: Arc<crate::route::Router>) {
        if self.cfg.listen_port != 0 {
            let _ = self.router.set(router);
        }
    }

    pub(crate) fn set_outbound(
        &mut self,
        tag: &str,
        reserved: [u8; 3],
        source: Option<crate::dns::transport::IpPrefix>,
        remote_dns: Vec<IpAddr>,
    ) {
        if !tag.is_empty() {
            tag.clone_into(&mut self.cfg.tag);
            self.cfg.count_outbound = true;
        }
        self.cfg.reserved = reserved;
        self.source = source;
        self.remote_dns = Some(dns::RemoteDns::new(remote_dns));
    }

    pub(crate) fn set_udp_hop(&mut self, hop: UdpHop) {
        self.udp_hop = Some(Arc::new(hop));
    }

    pub(crate) async fn serve(self, socket: Arc<UdpSocket>, router: Arc<crate::route::Router>) {
        if let Some(mask) = &self.cfg.mask {
            mask.attach_router(&router);
        }
        set_wg_udp_socket_buffers(&socket);
        // The listener has no outbound command producer. Its task owns the stack.
        let (_tx, rx) = mpsc::channel(1);
        let waker = Arc::new(tokio::sync::Notify::new());
        if let Err(e) = run(
            Arc::new(self.cfg),
            (socket, None),
            None,
            None,
            rx,
            Some(router),
            waker,
        )
        .await
        {
            logging::error(format_args!("wireguard listener exited: {e}"));
        }
    }

    async fn shared(&self) -> io::Result<Arc<WgShared>> {
        let mut guard = self.shared.lock().await;
        if let Some(shared) = guard.as_ref() {
            return Ok(Arc::clone(shared));
        }
        let realm = self.cfg.mask.as_ref().and_then(|mask| mask.realm.as_ref());
        // Xray dials one udphop for the whole device using the first peer as its base.
        let hop = match &self.udp_hop {
            Some(policy) => Some(Hop::new(policy.clone(), &self.cfg.peers[0]).await?),
            None => None,
        };
        let source = self.source.map(|prefix| prefix.random_addr());
        let (ip, dual) = match (&hop, realm) {
            (Some(hop), _) => (
                super::dial::udp_source(hop.target, source)?,
                !hop.policy.local && hop.policy.mixed_ips(),
            ),
            (None, Some(realm)) => realm.bind_address(source)?,
            (None, None) => (source.unwrap_or(Ipv4Addr::UNSPECIFIED.into()), false),
        };
        let sock = match bind_socket(ip, self.cfg.listen_port, dual).await {
            Err(err)
                if dual
                    && realm.is_some()
                    && crate::finalmask::realm::Realm::ipv6_unavailable(&err) =>
            {
                bind_socket(Ipv4Addr::UNSPECIFIED.into(), self.cfg.listen_port, false).await
            }
            result => result,
        }
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "wireguard[{}]: bind udp port {}: {e}",
                    self.cfg.tag, self.cfg.listen_port
                ),
            )
        })?;
        // Finish negotiation before the stack starts reading this socket.
        let realm_peer = match realm {
            Some(realm) => Some(realm.connect(&sock).await?),
            None => None,
        };
        let sock_v6 = if hop.is_none() && realm.is_none() && source.is_none() {
            bind_socket(Ipv6Addr::UNSPECIFIED.into(), self.cfg.listen_port, false)
                .await
                .ok()
        } else {
            None
        };
        if self.cfg.listen_port > 0 {
            logging::info(format_args!(
                "wireguard[{}]: server listening on udp 0.0.0.0:{}",
                self.cfg.tag, self.cfg.listen_port
            ));
        }
        let (tx, rx) = mpsc::channel(CMD_QUEUE);
        let waker = Arc::new(tokio::sync::Notify::new());
        let shared = Arc::new(WgShared {
            cmd_tx: tx,
            next_id: AtomicU32::new(1),
            waker: Arc::clone(&waker),
        });
        let cfg = Arc::new(self.cfg.clone());
        let router = self.router.get().cloned();
        let stack = run(cfg, (sock, sock_v6), hop, realm_peer, rx, router, waker);
        let handle = tokio::runtime::Handle::current();
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            let h = handle.clone();
            let _ = std::thread::Builder::new()
                .name("tachyon-wg".into())
                .spawn(move || {
                    let _enter = h.enter();
                    if let Err(e) = h.block_on(stack) {
                        logging::error(format_args!("wireguard stack exited: {e}"));
                    }
                });
        } else {
            tokio::spawn(async move {
                if let Err(e) = stack.await {
                    logging::error(format_args!("wireguard stack exited: {e}"));
                }
            });
        }
        *guard = Some(Arc::clone(&shared));
        Ok(shared)
    }

    async fn ensure_kernel(&self) -> io::Result<()> {
        if !self.system {
            return Ok(());
        }
        let mut guard = self.kernel_guard.lock().await;
        if guard.is_none() {
            let iface = self.interface_name.as_deref().unwrap_or("wg0");
            let kwg = kernel::setup_kernel_wireguard(&self.cfg, iface)
                .await
                .map_err(|e| io::Error::other(format!("wireguard[{iface}]: kernel setup: {e}")))?;
            *guard = Some(Arc::new(kwg));
        }
        Ok(())
    }

    pub async fn start_listen(&self) -> io::Result<()> {
        if self.system {
            self.ensure_kernel().await?;
            return Ok(());
        }
        if self.cfg.listen_port > 0 {
            let _ = self.shared().await?;
        }
        Ok(())
    }

    pub async fn connect(&self, target: &Target) -> io::Result<AnyStream> {
        if self.system {
            self.ensure_kernel().await?;
            let iface = self.interface_name.as_deref().unwrap_or("wg0");
            let dial = crate::outbound::dial::DialOptions {
                bind_interface: Some(iface.to_string()),
                inet4_bind_address: self.cfg.local_addr_v4.map(IpAddr::V4),
                inet6_bind_address: self.cfg.local_addr_v6.map(IpAddr::V6),
                ..Default::default()
            };
            let (host, port) = match target {
                Target::Ip(sa) => (sa.ip().to_string(), sa.port()),
                Target::Domain(d, p) => (d.clone(), *p),
            };
            let stream = crate::outbound::dial::connect_tcp(&host, port, &dial).await?;
            return Ok(Box::new(stream));
        }
        self.dial_target(target, |dst| self.connect_tcp_ip(dst))
            .await
    }

    async fn connect_tcp_ip(&self, dst: SocketAddr) -> io::Result<AnyStream> {
        let shared = self.shared().await?;
        let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
        let (to_caller_tx, to_caller_rx) = mpsc::channel(REPLY_QUEUE);
        let (resp_tx, resp_rx) = oneshot::channel();

        shared
            .cmd_tx
            .send(Cmd::TcpConnect {
                id,
                dst,
                to_caller: to_caller_tx,
                resp: resp_tx,
            })
            .await
            .map_err(|_| io::Error::other("wireguard: stack task stopped"))?;

        let stream = WgTcpStream {
            id,
            rx: to_caller_rx,
            cmd_tx: shared.cmd_tx.clone(),
            waker: Arc::clone(&shared.waker),
            current: None,
            closed_write: false,
        };

        match tokio::time::timeout(CONNECT_TIMEOUT, resp_rx).await {
            Ok(Ok(Ok(()))) => Ok(Box::new(stream)),
            Ok(Ok(Err(e))) => Err(io::Error::other(format!("wireguard: {e}"))),
            Ok(Err(_)) => Err(io::Error::other("wireguard: stack task stopped")),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "wireguard: connect timeout",
            )),
        }
    }

    pub async fn connect_udp(&self, target: &Target) -> io::Result<(UdpSocket, SocketAddr)> {
        if self.system {
            self.ensure_kernel().await?;
            let iface = self.interface_name.as_deref().unwrap_or("wg0");
            let dial = crate::outbound::dial::DialOptions {
                bind_interface: Some(iface.to_string()),
                inet4_bind_address: self.cfg.local_addr_v4.map(IpAddr::V4),
                inet6_bind_address: self.cfg.local_addr_v6.map(IpAddr::V6),
                ..Default::default()
            };
            let dst = resolve_target(target).await?;
            let sock = crate::outbound::dial::connect_udp(dst, &dial).await?;
            return Ok((sock, dst));
        }
        self.dial_target(target, |dst| self.connect_udp_ip(dst))
            .await
    }

    async fn open_udp(&self, dst: SocketAddr) -> io::Result<(UdpTx, mpsc::Receiver<bytes::Bytes>)> {
        let shared = self.shared().await?;
        let (resp_tx, resp_rx) = oneshot::channel();
        shared
            .cmd_tx
            .send(Cmd::UdpOpen {
                target: dst,
                cmd_tx: shared.cmd_tx.clone(),
                resp: resp_tx,
            })
            .await
            .map_err(|_| io::Error::other("wireguard: stack task stopped"))?;
        tokio::time::timeout(Duration::from_secs(10), resp_rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "wireguard: udp session timeout"))?
            .map_err(|_| io::Error::other("wireguard: stack task stopped"))?
            .map_err(|e| io::Error::other(format!("wireguard: {e}")))
    }

    async fn connect_udp_ip(&self, dst: SocketAddr) -> io::Result<(UdpSocket, SocketAddr)> {
        let (tx, mut replies) = self.open_udp(dst).await?;
        let (local, peer) = udp_loopback_pair().await?;
        let peer = Arc::new(peer);
        let udp_timeout = self.cfg.udp_timeout;

        // replies: stack → session channel → loopback peer socket.
        {
            let peer = Arc::clone(&peer);
            tokio::spawn(async move {
                while let Some(bytes) = replies.recv().await {
                    if peer.send(&bytes).await.is_err() {
                        break;
                    }
                }
            });
        }

        // sends: loopback peer socket → stack (mirrors the hysteria2 bridge).
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DATAGRAM];
            while let Ok(Ok(n)) = tokio::time::timeout(udp_timeout, peer.recv(&mut buf)).await {
                if tx
                    .send(bytes::Bytes::copy_from_slice(&buf[..n]))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        Ok((local, dst))
    }
}

async fn bind_socket(ip: IpAddr, port: u16, dual: bool) -> io::Result<Arc<UdpSocket>> {
    let addr = SocketAddr::new(ip, port);
    let sock = super::dial::udp_socket(addr, dual)?;
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    let sock = UdpSocket::from_std(sock.into())?;
    set_wg_udp_socket_buffers(&sock);
    sock.writable().await?;
    Ok(Arc::new(sock))
}

fn set_wg_udp_socket_buffers(sock: &UdpSocket) {
    let sz = crate::outbound::quic::UDP_SOCKET_BUFFER;
    let _ = socket2::SockRef::from(sock).set_recv_buffer_size(sz);
    let _ = socket2::SockRef::from(sock).set_send_buffer_size(sz);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        let val = (sz / 2) as libc::c_int;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUFFORCE,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

struct WgTcpStream {
    id: u32,
    rx: mpsc::Receiver<bytes::Bytes>,
    cmd_tx: mpsc::Sender<Cmd>,
    waker: Arc<tokio::sync::Notify>,
    current: Option<(bytes::Bytes, usize)>,
    closed_write: bool,
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut copied_any = false;
        let mut notify_stack = self.rx.len() >= 4;
        loop {
            if let Some((chunk, offset)) = &mut self.current {
                let available = chunk.len() - *offset;
                if available > 0 {
                    let to_copy = available.min(buf.remaining());
                    buf.put_slice(&chunk[*offset..*offset + to_copy]);
                    *offset += to_copy;
                    copied_any = true;
                    if *offset >= chunk.len() {
                        self.current = None;
                    }
                    if buf.remaining() == 0 {
                        if notify_stack {
                            self.waker.notify_one();
                        }
                        return std::task::Poll::Ready(Ok(()));
                    }
                } else {
                    self.current = None;
                }
            }

            if copied_any {
                match self.rx.try_recv() {
                    Ok(chunk) => {
                        if self.rx.len() >= 4 {
                            notify_stack = true;
                        }
                        self.current = Some((chunk, 0));
                    }
                    Err(_) => {
                        if notify_stack {
                            self.waker.notify_one();
                        }
                        return std::task::Poll::Ready(Ok(()));
                    }
                }
            } else {
                match self.rx.poll_recv(cx) {
                    std::task::Poll::Ready(Some(chunk)) => {
                        if self.rx.len() >= 4 {
                            notify_stack = true;
                        }
                        self.current = Some((chunk, 0));
                    }
                    std::task::Poll::Ready(None) => return std::task::Poll::Ready(Ok(())),
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                }
            }
        }
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.cmd_tx.try_send(Cmd::TcpData {
            id: self.id,
            bytes: bytes::Bytes::copy_from_slice(buf),
        }) {
            Ok(()) => std::task::Poll::Ready(Ok(buf.len())),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let tx = self.cmd_tx.clone();
                let waker = cx.waker().clone();
                tokio::spawn(async move {
                    if tx.reserve().await.is_ok() {
                        waker.wake();
                    }
                });
                std::task::Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                std::task::Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if !self.closed_write {
            self.closed_write = true;
            let _ = self.cmd_tx.try_send(Cmd::TcpClose { id: self.id });
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for WgTcpStream {
    fn drop(&mut self) {
        if !self.closed_write {
            self.closed_write = true;
            let _ = self.cmd_tx.try_send(Cmd::TcpClose { id: self.id });
        }
        self.waker.notify_one();
    }
}

struct TcpConn {
    handle: SocketHandle,
    #[allow(dead_code)]
    dst: SocketAddr,
    to_caller: mpsc::Sender<bytes::Bytes>,
    resp: Option<oneshot::Sender<Result<(), String>>>,
    from_caller: VecDeque<bytes::Bytes>,
    stash: Option<bytes::Bytes>,
    created: Instant,
    caller_eof: bool,
}

struct UdpSess {
    target: SocketAddr,
    peer: usize,
    to_caller: mpsc::Sender<bytes::Bytes>,
}

struct HsRuntime {
    hs: noise::Handshake,
    attempt: u32,
    started: Instant,
    retry_at: Instant,
}

struct Hop {
    policy: Arc<UdpHop>,
    target: SocketAddr,
    next: Option<Instant>,
    previous: Option<Arc<UdpSocket>>,
}

impl Hop {
    // Keep the source port across address families when only the remote rotates.
    fn wire_target(policy: &UdpHop, target: SocketAddr) -> SocketAddr {
        if !policy.local
            && let IpAddr::V4(ip) = target.ip()
            && policy.mixed_ips()
        {
            return SocketAddr::new(ip.to_ipv6_mapped().into(), target.port());
        }
        target
    }

    async fn new(policy: Arc<UdpHop>, peer: &PeerConfig) -> io::Result<Self> {
        let port = policy.initial_port(peer.port);
        let target = match policy.initial_ip() {
            Some(ip) => SocketAddr::new(ip, port),
            None => resolve_host(&peer.host, port).await?,
        };
        Ok(Self {
            next: policy.interval().map(|delay| Instant::now() + delay),
            target: Self::wire_target(&policy, target),
            policy,
            previous: None,
        })
    }

    async fn advance(&mut self, socket: &mut Arc<UdpSocket>, now: Instant) -> io::Result<()> {
        self.next = self.policy.interval().map(|delay| now + delay);
        let target = self.policy.next_target(self.target);
        if self.policy.local {
            let source = super::dial::udp_source(target, Some(socket.local_addr()?.ip()))?;
            let next = bind_socket(source, 0, false).await?;
            self.previous = Some(std::mem::replace(socket, next));
        }
        self.target = Self::wire_target(&self.policy, target);
        Ok(())
    }
}

struct PeerRt {
    endpoint: PeerConfig,
    last_initiation: Option<[u8; 12]>,
    udp: Option<StopHub>,
    resolved: Option<SocketAddr>,
    resolve_at: Option<Instant>,
    session: Option<noise::Session>,
    session_since: Option<Instant>,
    hs: Option<HsRuntime>,
    cookie: Option<([u8; 16], Instant)>,
    pending: VecDeque<Vec<u8>>,
    last_recv: Option<Instant>,
    last_sent: Option<Instant>,
    flush: bool,
    kick: bool,
}

impl PeerRt {
    fn new(endpoint: PeerConfig) -> Self {
        Self {
            endpoint,
            last_initiation: None,
            udp: None,
            resolved: None,
            resolve_at: None,
            session: None,
            session_since: None,
            hs: None,
            cookie: None,
            pending: VecDeque::new(),
            last_recv: None,
            last_sent: None,
            flush: false,
            kick: false,
        }
    }
}

struct WgDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    /// Recycled rx buffers returned by `WgRxToken::consume`.
    rx_free: Vec<Vec<u8>>,
    /// Recycled tx buffers: the pool behind `WgTxToken::consume`, so the
    /// per-packet `vec![0; len]` stops hitting the allocator on every IP
    /// packet the stack hands us.
    free: Vec<Vec<u8>>,
    mtu: usize,
}

fn ipv4_tcp_key_seq(pkt: &[u8]) -> Option<([u8; 12], u32)> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if pkt[9] != 6 || pkt.len() < ihl + 20 {
        return None;
    }
    let flags = pkt[ihl + 13];
    if (flags & 0x07) != 0 {
        return None;
    }
    let mut key = [0u8; 12];
    key[0..8].copy_from_slice(&pkt[12..20]);
    key[8..12].copy_from_slice(&pkt[ihl..ihl + 4]);
    let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
    Some((key, seq))
}

impl WgDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            rx_free: Vec::with_capacity(256),
            free: Vec::with_capacity(256),
            mtu,
        }
    }

    fn push_rx(&mut self, pkt: Vec<u8>) {
        if let Some((key, seq)) = ipv4_tcp_key_seq(&pkt) {
            let len = self.rx.len();
            let mut insert_at = len;
            for i in (0..len).rev() {
                if let Some((k2, seq2)) = ipv4_tcp_key_seq(&self.rx[i])
                    && k2 == key
                    && (seq2.wrapping_sub(seq) as i32) > 0
                {
                    insert_at = i;
                }
            }
            if insert_at < len {
                self.rx.insert(insert_at, pkt);
                return;
            }
        }
        self.rx.push_back(pkt);
    }
}

struct WgRxToken<'a> {
    buffer: Vec<u8>,
    free: &'a mut Vec<Vec<u8>>,
}

impl PhyRxToken for WgRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let r = f(&self.buffer);
        if self.free.len() < 256 {
            self.free.push(self.buffer);
        }
        r
    }
}

struct WgTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    free: &'a mut Vec<Vec<u8>>,
}

impl PhyTxToken for WgTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = match self.free.pop() {
            Some(mut b) => {
                b.resize(len, 0);
                b
            }
            None => vec![0; len],
        };
        let result = f(&mut buffer);
        self.queue.push_back(buffer);
        result
    }
}

impl Device for WgDevice {
    type RxToken<'a> = WgRxToken<'a>;
    type TxToken<'a> = WgTxToken<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = self.mtu;
        caps.medium = Medium::Ip;
        caps.checksum = ChecksumCapabilities::default();
        caps.checksum.ipv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.tcp = smoltcp::phy::Checksum::Tx;
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv6 = smoltcp::phy::Checksum::Tx;
        caps
    }

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx.pop_front().map(move |buffer| {
            let rx = WgRxToken {
                buffer,
                free: &mut self.rx_free,
            };
            let tx = WgTxToken {
                queue: &mut self.tx,
                free: &mut self.free,
            };
            (rx, tx)
        })
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx.len() >= 64 {
            return None;
        }
        Some(WgTxToken {
            queue: &mut self.tx,
            free: &mut self.free,
        })
    }
}

/// Xray installs outbound prefixes in order. The last peer owns an exact tie.
fn lpm_v4(peers: &[PeerRt], ip: Ipv4Addr) -> Option<usize> {
    let addr = u32::from(ip);
    let mut best: Option<(u8, usize)> = None;
    for (i, peer) in peers.iter().enumerate() {
        for &(net, bits) in &peer.endpoint.allowed_ips_v4 {
            let hit = bits == 0 || (addr >> (32 - bits as u32)) == (net >> (32 - bits as u32));
            if hit && best.is_none_or(|(b, _)| bits >= b) {
                best = Some((bits, i));
            }
        }
    }
    best.map(|(_, i)| i)
}

/// Longest-prefix match over the peer `allowed_ips_v6` tables.
fn lpm_v6(peers: &[PeerRt], ip: Ipv6Addr) -> Option<usize> {
    let addr = u128::from(ip);
    let mut best: Option<(u8, usize)> = None;
    for (i, peer) in peers.iter().enumerate() {
        for &(net, bits) in &peer.endpoint.allowed_ips_v6 {
            let hit = bits == 0 || (addr >> (128 - bits as u32)) == (net >> (128 - bits as u32));
            if hit && best.is_none_or(|(b, _)| bits >= b) {
                best = Some((bits, i));
            }
        }
    }
    best.map(|(_, i)| i)
}

fn lpm_ip(peers: &[PeerRt], ip: IpAddr) -> Option<usize> {
    match ip {
        IpAddr::V4(v4) => lpm_v4(peers, v4),
        IpAddr::V6(v6) => lpm_v6(peers, v6),
    }
}

struct DelayedPacket {
    at: Instant,
    destination: SocketAddr,
    data: Vec<u8>,
    counted: usize,
}

// Keep timed preambles on the stack's timer, without sleeping in the peer loop.
struct NoiseQueue {
    counters: Arc<[AtomicU32]>,
    deadlines: lru::LruCache<SocketAddr, Vec<Option<Instant>>>,
    pending: VecDeque<DelayedPacket>,
    pending_bytes: usize,
}

impl NoiseQueue {
    fn new(mask: &DatagramMask) -> Self {
        Self {
            counters: mask.noise_counters(),
            deadlines: lru::LruCache::new(4096.try_into().unwrap()),
            pending: VecDeque::new(),
            pending_bytes: 0,
        }
    }

    fn send(
        &mut self,
        mask: &DatagramMask,
        destination: SocketAddr,
        bytes: &[u8],
        scratch: &mut Vec<u8>,
        mut send: impl FnMut(&[u8], usize),
    ) -> io::Result<()> {
        let now = Instant::now();
        let mut at = self.pending.back().map_or(now, |packet| packet.at.max(now));
        let deadlines = self
            .deadlines
            .get_or_insert_mut(destination, || vec![None; mask.noise.len()]);
        let mut emit = |at, frame: &[u8], counted| {
            if at == now && self.pending.is_empty() {
                send(frame, counted);
            } else if self.pending.len() < PENDING_MAX
                && self.pending_bytes + frame.len() <= PENDING_MAX * UDP_SIZE
            {
                self.pending_bytes += frame.len();
                self.pending.push_back(DelayedPacket {
                    at,
                    destination,
                    data: frame.to_vec(),
                    counted,
                });
            }
        };
        for ((noise, deadline), counter) in mask
            .noise
            .iter()
            .zip(deadlines.iter())
            .zip(self.counters.iter())
        {
            if noise.due(*deadline, at) {
                for (item, delay) in &noise.packets {
                    if let Some(frames) = noise.seal(mask, item, counter, Some(at), scratch)? {
                        for frame in frames.iter_for(destination) {
                            emit(at, frame, 0);
                        }
                    }
                    at += Duration::from_millis(Noise::roll(*delay));
                }
            }
        }
        for (noise, deadline) in mask.noise.iter().zip(deadlines) {
            *deadline = noise.deadline(at);
        }
        let mut counted = bytes.len();
        for frame in mask.seal(bytes, scratch)?.iter() {
            emit(at, frame, std::mem::take(&mut counted));
        }
        Ok(())
    }
}

struct Stack {
    cfg: Arc<WgConfig>,
    sock: Arc<UdpSocket>,
    sock_v6: Option<Arc<UdpSocket>>,
    hop: Option<Hop>,
    realm_peer: Option<SocketAddr>,
    realm_server: Option<crate::finalmask::realm::Server>,
    device: WgDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    peers: Vec<PeerRt>,
    index_peer: HashMap<u32, usize>,
    tcp: HashMap<u32, TcpConn>,
    udp: HashMap<u16, UdpSess>,
    next_port: u16,
    scratch: Vec<u8>,
    tx_scratch: Vec<u8>,
    mask_scratch: Vec<u8>,
    noise_queue: Option<RefCell<NoiseQueue>>,
    packets: Option<journal::Writer>,
    #[cfg(target_os = "linux")]
    tx_batch: Vec<(std::net::SocketAddrV4, Vec<u8>)>,
    #[cfg(target_os = "linux")]
    tx_batch_free: Vec<Vec<u8>>,
    router: Option<Arc<crate::route::Router>>,
    replies: mpsc::Sender<TunReply>,
    srv_tcp: HashMap<(SocketAddr, SocketAddr), crate::inbound::tun::TunTcpSession>,
    srv_waker: Arc<tokio::sync::Notify>,
}

impl Stack {
    fn lpm(&self, ip: IpAddr) -> Option<usize> {
        lpm_ip(&self.peers, ip)
    }

    fn alloc_port(&mut self) -> u16 {
        let port = self.next_port;
        self.next_port = if port == u16::MAX {
            EPHEMERAL_BASE
        } else {
            port + 1
        };
        port
    }

    fn send_raw(&self, pi: usize, bytes: &[u8]) {
        self.send_frame(pi, bytes, &mut Vec::new());
    }

    fn send_frame(&self, pi: usize, bytes: &[u8], scratch: &mut Vec<u8>) {
        let Some(addr) = self.peers[pi].resolved else {
            return;
        };
        if let Some(mask) = &self.cfg.mask {
            if let Some(queue) = &self.noise_queue {
                let _ = queue
                    .borrow_mut()
                    .send(mask, addr, bytes, scratch, |frame, counted| {
                        self.send_datagram(addr, frame, counted);
                    });
                return;
            }
            if let Ok(packets) = mask.seal(bytes, scratch) {
                let mut counted = bytes.len();
                for frame in packets.iter() {
                    self.send_datagram(addr, frame, std::mem::take(&mut counted));
                }
            }
        } else {
            self.send_datagram(addr, bytes, bytes.len());
        }
    }

    fn send_datagram(&self, addr: SocketAddr, frame: &[u8], counted: usize) {
        // The outer wrapper owns the destination even when WireGuard learns a new source.
        let addr = self
            .hop
            .as_ref()
            .map_or(self.realm_peer.unwrap_or(addr), |hop| hop.target);
        match self.socket_for(addr).try_send_to(frame, addr) {
            Ok(_) => {
                if counted != 0
                    && let Some(writer) = &self.packets
                {
                    writer.add(self.router.is_some(), counted as u64);
                }
            }
            Err(e) if e.kind() != io::ErrorKind::WouldBlock => {
                logging::debug(format_args!("wireguard[{}]: udp send: {e}", self.cfg.tag));
            }
            _ => {}
        }
    }

    fn send_handshake_init(&self, pi: usize, init: &[u8]) {
        if self.cfg.reserved != [0; 3] {
            let mut packet = [0; noise::INITIATION_LEN];
            packet.copy_from_slice(init);
            packet[1..4].copy_from_slice(&self.cfg.reserved);
            self.send_raw(pi, &packet);
        } else {
            self.send_raw(pi, init);
        }
    }

    fn socket_for(&self, addr: SocketAddr) -> &UdpSocket {
        if addr.is_ipv6() {
            self.sock_v6.as_ref().unwrap_or(&self.sock)
        } else {
            &self.sock
        }
    }

    fn secondary_receiver(&self) -> Option<Arc<UdpSocket>> {
        // intervalLocal binds just the target family, leaving this slot for late replies.
        self.sock_v6
            .clone()
            .or_else(|| self.hop.as_ref()?.previous.clone())
    }

    fn seal_transport_into(&mut self, pi: usize, pkt: &[u8]) -> bool {
        let padded_len = pkt
            .len()
            .next_multiple_of(16)
            .min(self.cfg.mtu)
            .max(pkt.len());
        let Some(session) = self.peers[pi].session.as_mut() else {
            return false;
        };
        if !session.seal_raw_into(pkt, padded_len, &mut self.tx_scratch) {
            return false;
        }
        if self.cfg.reserved != [0; 3] {
            self.tx_scratch[1..4].copy_from_slice(&self.cfg.reserved);
        }
        true
    }

    fn send_tx_scratch(&mut self, pi: usize) {
        let mut frame = std::mem::take(&mut self.mask_scratch);
        self.send_frame(pi, &self.tx_scratch, &mut frame);
        self.mask_scratch = frame;
    }

    /// Queue an IP packet to a peer: seal via the session or buffer until the
    /// handshake completes. Returns the packet back when it was sent and the
    /// caller may recycle it.
    fn xmit_to_peer(&mut self, pi: usize, pkt: Vec<u8>) -> Option<Vec<u8>> {
        if self.seal_transport_into(pi, &pkt) {
            self.send_tx_scratch(pi);
            self.peers[pi].last_sent = Some(Instant::now());
            Some(pkt)
        } else {
            // Session missing or counter exhausted — drop the session and
            // queue for the next handshake.
            if let Some(old) = self.peers[pi].session.take() {
                self.index_peer.remove(&old.local_index);
                self.peers[pi].session_since = None;
            }
            if self.peers[pi].pending.len() >= PENDING_MAX {
                self.peers[pi].pending.pop_front();
            }
            self.peers[pi].pending.push_back(pkt);
            self.peers[pi].kick = true;
            None
        }
    }

    async fn resolve_peer(&mut self, pi: usize) {
        if self.peers[pi].endpoint.host.is_empty() {
            return;
        }
        if self.peers[pi]
            .resolve_at
            .is_some_and(|t| Instant::now() < t)
        {
            return;
        }
        let host = self.peers[pi].endpoint.host.clone();
        let port = self.peers[pi].endpoint.port;
        match resolve_host(&host, port).await {
            Ok(addr) => {
                self.peers[pi].resolved = Some(addr);
            }
            Err(e) => {
                logging::warn(format_args!(
                    "wireguard[{}]: resolve peer {host}:{port}: {e}",
                    self.cfg.tag
                ));
                self.peers[pi].resolve_at = Some(Instant::now() + RESOLVE_RETRY);
            }
        }
    }

    fn start_hs(&mut self, pi: usize) -> bool {
        if self.peers[pi].resolved.is_none() {
            return false;
        }
        let now = Instant::now();
        let cookie = self.peers[pi]
            .cookie
            .filter(|(_, exp)| now < *exp)
            .map(|(c, _)| c);
        let peer_pub = self.peers[pi].endpoint.public_key;
        let hs = noise::build_initiation(
            &self.cfg.private_key,
            &self.cfg.public_key,
            &peer_pub,
            cookie.as_ref(),
            &noise::tai64n_now(),
        );
        self.send_handshake_init(pi, hs.initiation());
        logging::debug(format_args!(
            "wireguard[{}]: initiation sent idx={} peer {pi}",
            self.cfg.tag, hs.sender_index
        ));
        if let Some(old_hs) = self.peers[pi].hs.take() {
            self.index_peer.remove(&old_hs.hs.sender_index);
        }
        self.index_peer.insert(hs.sender_index, pi);
        let retry_at = now + REKEY_TIMEOUT + jitter();
        self.peers[pi].hs = Some(HsRuntime {
            attempt: 1,
            started: now,
            retry_at,
            hs,
        });
        self.peers[pi].kick = false;
        true
    }

    fn process_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::TcpConnect {
                id,
                dst,
                to_caller,
                resp,
            } => {
                let Some(pi) = self.lpm(dst.ip()) else {
                    let _ = resp.send(Err(format!("no wireguard peer for {dst}")));
                    return;
                };
                let port = self.alloc_port();
                let mut socket = TcpSock::new(
                    TcpBuffer::new(vec![0; crate::smol_tcp_buf()]),
                    TcpBuffer::new(vec![0; crate::smol_tcp_buf()]),
                );
                socket.set_nagle_enabled(false);
                socket.set_ack_delay(None);
                socket.set_timeout(Some(SmolDuration::from_millis(
                    CONNECT_TIMEOUT.as_millis() as u64
                )));
                let smol_addr = match dst.ip() {
                    IpAddr::V4(v4) => IpAddress::Ipv4(v4),
                    IpAddr::V6(v6) => IpAddress::Ipv6(v6),
                };
                if let Err(e) = socket.connect(self.iface.context(), (smol_addr, dst.port()), port)
                {
                    let _ = resp.send(Err(format!("wireguard connect: {e:?}")));
                    return;
                }
                let handle = self.sockets.add(socket);
                self.tcp.insert(
                    id,
                    TcpConn {
                        handle,
                        dst,
                        to_caller,
                        resp: Some(resp),
                        from_caller: VecDeque::new(),
                        stash: None,
                        created: Instant::now(),
                        caller_eof: false,
                    },
                );
                self.peers[pi].kick = true;
            }
            Cmd::TcpData { id, bytes } => {
                let overflow = self.tcp.get(&id).is_some_and(|c| {
                    c.from_caller.iter().map(|b| b.len()).sum::<usize>() + bytes.len()
                        > EGRESS_BUF_MAX
                });
                if overflow {
                    if let Some(c) = self.tcp.remove(&id) {
                        self.sockets.remove(c.handle);
                        if let Some(resp) = c.resp {
                            let _ = resp.send(Err("outbound buffer overflow".into()));
                        }
                        drop(c.to_caller);
                    }
                    return;
                }
                if let Some(c) = self.tcp.get_mut(&id) {
                    c.from_caller.push_back(bytes);
                }
            }
            Cmd::TcpClose { id } => {
                if let Some(c) = self.tcp.get_mut(&id) {
                    c.caller_eof = true;
                }
            }
            Cmd::UdpOpen {
                target,
                cmd_tx,
                resp,
            } => {
                let Some(pi) = self.lpm(target.ip()) else {
                    let _ = resp.send(Err(format!("no wireguard peer for {target}")));
                    return;
                };
                // DNS lookups and live UDP sessions share ports. Never replace a live receiver.
                let Some(port) = (EPHEMERAL_BASE..=u16::MAX).find_map(|_| {
                    let port = self.alloc_port();
                    (!self.udp.contains_key(&port)).then_some(port)
                }) else {
                    let _ = resp.send(Err("no free UDP ports".into()));
                    return;
                };
                let (tx, rx) = mpsc::channel(REPLY_QUEUE);
                self.udp.insert(
                    port,
                    UdpSess {
                        target,
                        peer: pi,
                        to_caller: tx,
                    },
                );
                self.peers[pi].kick = true;
                let _ = resp.send(Ok((UdpTx { port, cmd_tx }, rx)));
            }
            Cmd::UdpSend { port, bytes } => {
                let Some(sess) = self.udp.get(&port) else {
                    return;
                };
                let pi = sess.peer;
                let dport = sess.target.port();
                let pkt = match sess.target.ip() {
                    IpAddr::V4(target_ip) => {
                        let Some(src) = self.cfg.local_addr_v4 else {
                            return;
                        };
                        build_ipv4_udp(src, target_ip, port, dport, &bytes)
                    }
                    IpAddr::V6(target_ip) => {
                        let Some(src) = self.cfg.local_addr_v6 else {
                            return;
                        };
                        build_ipv6_udp(src, target_ip, port, dport, &bytes)
                    }
                };
                let _ = self.xmit_to_peer(pi, pkt);
            }
            Cmd::UdpClose { port } => {
                self.udp.remove(&port);
            }
        }
    }

    fn process_inbound(&mut self, buf: &mut [u8], src: SocketAddr) {
        if self
            .realm_server
            .as_ref()
            .is_some_and(|server| server.input(buf, src))
        {
            return;
        }
        let mut opened;
        let msg = if let Some(mask) = &self.cfg.mask {
            let Some(packet) = mask.open(buf, src) else {
                return;
            };
            opened = packet;
            &mut opened.joined.as_deref_mut().unwrap_or(buf)[opened.range]
        } else {
            buf
        };
        // Xray counts packets inside FinalMask, before WireGuard authentication.
        if let Some(writer) = &self.packets {
            writer.add(self.router.is_none(), msg.len() as u64);
        }
        // The Xray bind clears reserved bytes even if no value was configured.
        if msg.len() < 8 {
            return;
        }
        msg[1..4].fill(0);
        let msg_type = msg[0];
        let recv_idx = u32::from_le_bytes(msg[4..8].try_into().expect("4 bytes"));
        logging::debug(format_args!(
            "wireguard[{}]: recv type={msg_type} len={} idx={recv_idx} src={src}",
            self.cfg.tag,
            msg.len()
        ));
        match msg_type {
            noise::MSG_INITIATION if msg.len() == noise::INITIATION_LEN => {
                self.on_initiation(msg, src);
            }
            // Handshake response layout: [4..8] = sender (responder),
            // [8..12] = receiver (our initiation sender index).
            noise::MSG_RESPONSE if msg.len() == noise::RESPONSE_LEN => {
                let receiver = u32::from_le_bytes(msg[8..12].try_into().expect("4 bytes"));
                self.on_response(msg, receiver, src);
            }
            noise::MSG_COOKIE_REPLY if msg.len() == noise::COOKIE_REPLY_LEN => {
                self.on_cookie(msg, recv_idx)
            }
            noise::MSG_TRANSPORT if msg.len() >= noise::TRANSPORT_HEADER_LEN => {
                self.on_transport(msg, recv_idx, src)
            }
            _ => {}
        }
    }

    fn on_initiation(&mut self, msg: &[u8], src: SocketAddr) {
        let Ok(init_res) =
            noise::process_initiation(&self.cfg.private_key, &self.cfg.public_key, msg)
        else {
            return;
        };
        let Some(pi) = self
            .peers
            .iter()
            .position(|p| p.endpoint.public_key == init_res.sender_static_pub)
        else {
            logging::debug(format_args!(
                "wireguard[{}]: handshake initiation from unknown peer",
                self.cfg.tag
            ));
            return;
        };
        if self.peers[pi]
            .last_initiation
            .is_some_and(|last| init_res.timestamp <= last)
        {
            return;
        }
        let psk = self.peers[pi].endpoint.pre_shared_key;
        let (mut resp_msg, session) =
            noise::build_response(&init_res, &self.cfg.private_key, psk.as_ref());
        if self.index_peer.contains_key(&session.local_index) {
            return;
        }
        self.peers[pi].last_initiation = Some(init_res.timestamp);
        if self.cfg.reserved != [0; 3] {
            resp_msg[1..4].copy_from_slice(&self.cfg.reserved);
        }
        logging::debug(format_args!(
            "wireguard[{}]: handshake initiation accepted (peer {pi}) from {src}",
            self.cfg.tag
        ));
        self.peers[pi].resolved = Some(src);
        self.index_peer.insert(session.local_index, pi);
        if let Some(old) = self.peers[pi].session.replace(session) {
            self.index_peer.remove(&old.local_index);
        }
        self.peers[pi].session_since = Some(Instant::now());
        self.peers[pi].last_recv = Some(Instant::now());
        if let Some(old_hs) = self.peers[pi].hs.take() {
            self.index_peer.remove(&old_hs.hs.sender_index);
        }
        self.send_raw(pi, &resp_msg);
        self.peers[pi].last_sent = Some(Instant::now());
        // The initiator confirms the new session, not the listener.
        self.peers[pi].flush = !self.peers[pi].pending.is_empty();
    }

    fn on_response(&mut self, msg: &[u8], recv_idx: u32, src: SocketAddr) {
        let Some(&pi) = self.index_peer.get(&recv_idx) else {
            logging::debug(format_args!(
                "wireguard[{}]: response for unknown index {recv_idx} (known: {:?})",
                self.cfg.tag,
                self.index_peer.keys().collect::<Vec<_>>()
            ));
            return;
        };
        let Some(hsrt) = self.peers[pi].hs.take() else {
            return;
        };
        let psk = self.peers[pi].endpoint.pre_shared_key;
        match noise::process_response(&hsrt.hs, msg, &self.cfg.public_key, psk.as_ref()) {
            Ok(session) => {
                logging::debug(format_args!(
                    "wireguard[{}]: handshake complete (peer {pi})",
                    self.cfg.tag
                ));
                self.index_peer.remove(&hsrt.hs.sender_index);
                self.peers[pi].resolved = Some(src);
                self.index_peer.insert(session.local_index, pi);
                if let Some(old) = self.peers[pi].session.replace(session) {
                    self.index_peer.remove(&old.local_index);
                }
                self.peers[pi].session_since = Some(Instant::now());
                self.peers[pi].last_recv = Some(Instant::now());
                self.peers[pi].flush = true;
                self.peers[pi].kick = false;
            }
            Err(e) => {
                logging::debug(format_args!(
                    "wireguard[{}]: handshake response rejected: {e}",
                    self.cfg.tag
                ));
                // Keep the initiation: it is retransmitted until the
                // handshake times out, like wireguard-go does.
                self.peers[pi].hs = Some(hsrt);
                self.peers[pi].kick = true;
            }
        }
    }

    fn on_cookie(&mut self, msg: &[u8], recv_idx: u32) {
        let Some(&pi) = self.index_peer.get(&recv_idx) else {
            return;
        };
        let Some(mut hsrt) = self.peers[pi].hs.take() else {
            return;
        };
        let peer_pub = self.peers[pi].endpoint.public_key;
        match noise::decrypt_cookie(msg, &peer_pub, &hsrt.hs.mac1(), recv_idx) {
            Ok(cookie) => {
                hsrt.hs.set_cookie(&cookie);
                self.send_handshake_init(pi, hsrt.hs.initiation());
                let now = Instant::now();
                hsrt.attempt += 1;
                hsrt.retry_at = now + REKEY_TIMEOUT + jitter();
                self.peers[pi].cookie = Some((cookie, now + COOKIE_TTL));
                self.peers[pi].hs = Some(hsrt);
            }
            Err(e) => {
                logging::debug(format_args!(
                    "wireguard[{}]: cookie reply rejected: {e}",
                    self.cfg.tag
                ));
                self.peers[pi].hs = Some(hsrt);
                self.peers[pi].kick = true;
            }
        }
    }

    fn on_transport(&mut self, msg: &[u8], recv_idx: u32, src: SocketAddr) {
        let Some(&pi) = self.index_peer.get(&recv_idx) else {
            return;
        };
        // Decrypt into a recycled buffer: the plaintext either leaves for the
        // caller channel or goes into device.rx, so a per-packet malloc here
        // would be pure churn — the pool behind device.free is the same one
        // the tx path refills.
        let mut plain = self
            .device
            .rx_free
            .pop()
            .or_else(|| self.device.free.pop())
            .unwrap_or_default();
        let opened = self.peers[pi]
            .session
            .as_mut()
            .is_some_and(|s| s.open_into(msg, &mut plain));
        if !opened {
            self.recycle(plain);
            return;
        }
        self.peers[pi].last_recv = Some(Instant::now());
        self.peers[pi].resolved = Some(src);
        if plain.is_empty() {
            return; // keepalive
        }
        // A transport is padded, while the UDP caller expects the exact datagram.
        let len = noise::trim_ip_padding(&plain).len();
        plain.truncate(len);
        let Some((src_ip, dst, proto, hdr_len)) = ip_info(&plain) else {
            self.recycle(plain);
            return;
        };
        // A more specific prefix belongs to its own peer, even if another peer
        // was given a default route. Route replies through the same lookup.
        if self.lpm(src_ip) != Some(pi) {
            self.recycle(plain);
            return;
        }
        if self.router.is_some() {
            self.inbound_packet(pi, plain, src_ip, dst, proto, hdr_len);
            return;
        }
        let is_local = match dst {
            IpAddr::V4(v4) => self.cfg.local_addr_v4 == Some(v4),
            IpAddr::V6(v6) => self.cfg.local_addr_v6 == Some(v6),
        };
        if !is_local {
            if let Some(dest_pi) = self.lpm(dst)
                && dest_pi != pi
            {
                let _ = self.xmit_to_peer(dest_pi, plain);
                return;
            }
            self.recycle(plain);
            return;
        }
        if proto == 17 && plain.len() >= hdr_len + 8 {
            let sport = u16::from_be_bytes([plain[hdr_len], plain[hdr_len + 1]]);
            let dport = u16::from_be_bytes([plain[hdr_len + 2], plain[hdr_len + 3]]);
            let sender = match self.udp.get(&dport) {
                Some(sess)
                    if sess.target.ip() == src_ip
                        && (sess.target.port() == sport || sess.target.port() == 0) =>
                {
                    Some(sess.to_caller.clone())
                }
                _ => None,
            };
            if let Some(sender) = sender {
                let out = bytes::Bytes::copy_from_slice(&plain[hdr_len + 8..]);
                self.recycle(plain);
                let _ = sender.try_send(out);
                return;
            }
        }
        self.device.push_rx(plain);
    }

    fn inbound_packet(
        &mut self,
        pi: usize,
        packet: Vec<u8>,
        src: IpAddr,
        dst: IpAddr,
        protocol: u8,
        offset: usize,
    ) {
        use smoltcp::wire::{Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
        let router = self.router.as_ref().unwrap();
        let valid = match src {
            IpAddr::V4(_) => Ipv4Packet::new_checked(packet.as_slice())
                .is_ok_and(|ip| ip.verify_checksum() && !ip.more_frags() && ip.frag_offset() == 0),
            IpAddr::V6(_) => Ipv6Packet::new_checked(packet.as_slice()).is_ok(),
        };
        if !valid {
            self.recycle(packet);
            return;
        }
        let segment = &packet[offset..];
        let peer = &mut self.peers[pi];
        match protocol {
            6 => {
                let Ok(tcp) = TcpPacket::new_checked(segment) else {
                    return;
                };
                let source = SocketAddr::new(src, tcp.src_port());
                let dest = SocketAddr::new(dst, tcp.dst_port());
                crate::inbound::tun::ensure_virtual_tcp_session(
                    source,
                    dest,
                    tcp.syn() && !tcp.ack(),
                    &self.cfg.tag,
                    router,
                    &mut self.sockets,
                    &mut self.srv_tcp,
                    &self.srv_waker,
                    peer.endpoint.email.as_deref(),
                );
                self.device.push_rx(packet);
                return;
            }
            17 => {
                let Ok(udp) = UdpPacket::new_checked(segment) else {
                    return;
                };
                if (src.is_ipv6() && udp.checksum() == 0)
                    || !udp.verify_checksum(&src.into(), &dst.into())
                {
                    return;
                }
                let source = SocketAddr::new(src, udp.src_port());
                let dest = SocketAddr::new(dst, udp.dst_port());
                let hub = peer.udp.get_or_insert_with(|| {
                    StopHub(UdpHub::authenticated(
                        router.clone(),
                        self.cfg.udp_timeout,
                        DatagramFrame::Raw,
                        peer.endpoint.email.clone(),
                    ))
                });
                if !hub.0.try_existing(source, dest, udp.payload()) {
                    let hub = hub.0.clone();
                    let payload = udp.payload().to_vec();
                    let reply = Reply::Tun {
                        sender: self.replies.clone(),
                    };
                    let tag = self.cfg.tag.clone();
                    tokio::spawn(async move {
                        let _ = hub.handle(reply, source, dest, &payload, &tag).await;
                    });
                }
            }
            _ => {}
        }
        self.recycle(packet);
    }

    fn udp_reply(&mut self, reply: TunReply) {
        let packet = match (reply.src, reply.dest) {
            (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
                build_ipv4_udp(*src.ip(), *dst.ip(), src.port(), dst.port(), &reply.payload)
            }
            (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
                build_ipv6_udp(*src.ip(), *dst.ip(), src.port(), dst.port(), &reply.payload)
            }
            _ => return,
        };
        self.device.tx.push_back(packet);
    }

    /// Return a buffer to the pool, capped like the tx path's refill.
    fn recycle(&mut self, buf: Vec<u8>) {
        if self.device.rx_free.len() < 256 {
            self.device.rx_free.push(buf);
        }
    }

    #[cfg(target_os = "linux")]
    fn flush_tx_batch_linux(&mut self) {
        use std::os::fd::AsRawFd;
        if self.tx_batch.is_empty() {
            return;
        }
        if self.tx_batch.len() == 1 {
            let (v4, pkt) = self.tx_batch.pop().unwrap();
            if let Ok(n) = self.sock.try_send_to(&pkt, SocketAddr::V4(v4))
                && let Some(writer) = &self.packets
            {
                writer.add(self.router.is_some(), n as u64);
            }
            if self.tx_batch_free.len() < 64 {
                self.tx_batch_free.push(pkt);
            }
            return;
        }
        let count = self.tx_batch.len().min(64);
        let mut addrs: [libc::sockaddr_in; 64] = unsafe { std::mem::zeroed() };
        let mut iovecs: [libc::iovec; 64] = unsafe { std::mem::zeroed() };
        let mut hdrs: [libc::mmsghdr; 64] = unsafe { std::mem::zeroed() };
        for i in 0..count {
            let (v4, ref pkt) = self.tx_batch[i];
            addrs[i].sin_family = libc::AF_INET as _;
            addrs[i].sin_port = v4.port().to_be();
            addrs[i].sin_addr.s_addr = u32::from(*v4.ip()).to_be();
            iovecs[i].iov_base = pkt.as_ptr() as *mut libc::c_void;
            iovecs[i].iov_len = pkt.len();
            hdrs[i].msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
            hdrs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            hdrs[i].msg_hdr.msg_iov = &mut iovecs[i];
            hdrs[i].msg_hdr.msg_iovlen = 1 as _;
        }
        let fd = self.sock.as_raw_fd();
        let sent = self.sock.try_io(tokio::io::Interest::WRITABLE, || {
            let n = unsafe {
                libc::sendmmsg(
                    fd,
                    hdrs.as_mut_ptr(),
                    count as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        });
        if let Ok(n) = sent
            && let Some(writer) = &self.packets
        {
            writer.add(
                self.router.is_some(),
                hdrs[..n].iter().map(|hdr| u64::from(hdr.msg_len)).sum(),
            );
        }
        for (_, pkt) in self.tx_batch.drain(..) {
            if self.tx_batch_free.len() < 64 {
                self.tx_batch_free.push(pkt);
            }
        }
    }

    async fn flush_device_tx(&mut self) {
        #[cfg(target_os = "linux")]
        let use_batch = self.device.tx.len() > 1 && self.cfg.mask.is_none() && self.hop.is_none();
        while let Some(pkt) = self.device.tx.pop_front() {
            let pkt = match ip_dst(&pkt).and_then(|dst| self.lpm(dst)) {
                Some(pi) => {
                    #[cfg(target_os = "linux")]
                    if use_batch
                        && let Some(SocketAddr::V4(v4)) = self.peers[pi].resolved
                        && self.seal_transport_into(pi, &pkt)
                    {
                        let mut out = self
                            .tx_batch_free
                            .pop()
                            .unwrap_or_else(|| Vec::with_capacity(2048));
                        std::mem::swap(&mut out, &mut self.tx_scratch);
                        self.tx_batch.push((v4, out));
                        self.peers[pi].last_sent = Some(Instant::now());
                        if self.tx_batch.len() >= 64 {
                            self.flush_tx_batch_linux();
                        }
                        Some(pkt)
                    } else {
                        self.xmit_to_peer(pi, pkt)
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        self.xmit_to_peer(pi, pkt)
                    }
                }
                None => Some(pkt),
            };
            if let Some(pkt) = pkt
                && self.device.free.len() < 256
            {
                self.device.free.push(pkt);
            }
        }
        #[cfg(target_os = "linux")]
        if !self.tx_batch.is_empty() {
            self.flush_tx_batch_linux();
        }
    }

    fn maintain_tcp(&mut self) {
        let mut finished_ids = Vec::new();
        for (&id, conn) in self.tcp.iter_mut() {
            let mut remote_closed = false;
            let mut caller_gone = conn.to_caller.is_closed();

            if let Some(stash) = conn.stash.take() {
                match conn.to_caller.try_send(stash) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(v)) => conn.stash = Some(v),
                    Err(mpsc::error::TrySendError::Closed(_)) => caller_gone = true,
                }
            }

            let (pre_close_state, state) = {
                let sock = self.sockets.get_mut::<TcpSock<'static>>(conn.handle);

                while let Some(front) = conn.from_caller.front_mut() {
                    match sock.send_slice(front) {
                        Ok(0) => break,
                        Ok(n) if n >= front.len() => {
                            conn.from_caller.pop_front();
                        }
                        Ok(n) => {
                            *front = front.slice(n..);
                        }
                        Err(_) => {
                            conn.from_caller.clear();
                            break;
                        }
                    }
                }

                if conn.stash.is_none() {
                    while conn.to_caller.capacity() > 0 && sock.can_recv() {
                        let chunk = match sock.recv(|data| {
                            let n = data.len().min(SCRATCH_BUF);
                            if n == 0 {
                                (0, None)
                            } else {
                                (n, Some(bytes::Bytes::copy_from_slice(&data[..n])))
                            }
                        }) {
                            Ok(Some(c)) => c,
                            _ => break,
                        };
                        match conn.to_caller.try_send(chunk) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(v)) => {
                                conn.stash = Some(v);
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                caller_gone = true;
                                break;
                            }
                        }
                    }
                    if !sock.can_recv() && !sock.may_recv() {
                        remote_closed = true;
                    }
                }
                let pre = sock.state();
                // The caller is gone: FIN the remote, or `finished` waits for
                // a remote FIN that can never arrive (we never sent one) and
                // the socket leaks in the set forever — three cancelled LuCI
                // pings used to be three leaked sockets and ports.
                if (conn.caller_eof || caller_gone) && conn.from_caller.is_empty() && !remote_closed
                {
                    sock.close();
                }
                (pre, sock.state())
            };

            if state == TcpState::Established
                && let Some(resp) = conn.resp.take()
            {
                let _ = resp.send(Ok(()));
                self.sockets
                    .get_mut::<TcpSock<'static>>(conn.handle)
                    .set_timeout(None);
            }

            let connect_failed = conn.resp.is_some()
                && (state == TcpState::Closed || conn.created.elapsed() >= CONNECT_TIMEOUT);
            let finished = state == TcpState::Closed
                || state == TcpState::TimeWait
                || (conn.caller_eof
                    && conn.from_caller.is_empty()
                    && remote_closed
                    && conn.stash.is_none())
                || (caller_gone
                    && conn.from_caller.is_empty()
                    && pre_close_state != TcpState::Established);

            if connect_failed && let Some(resp) = conn.resp.take() {
                let _ = resp.send(Err(match state {
                    TcpState::Closed => "connection reset".to_string(),
                    _ => "connect timeout".to_string(),
                }));
            }
            if finished {
                if let Some(resp) = conn.resp.take() {
                    let _ = resp.send(Err("connection closed".into()));
                }
                finished_ids.push(id);
            }
        }
        for id in finished_ids {
            if let Some(conn) = self.tcp.remove(&id) {
                self.sockets.remove(conn.handle);
            }
        }
    }

    async fn maintain_peers(&mut self) {
        let now = Instant::now();
        if let Some(hop) = &mut self.hop
            && hop.next.is_some_and(|next| next <= now)
            && let Err(e) = hop.advance(&mut self.sock, now).await
        {
            logging::warn(format_args!("wireguard[{}]: udphop: {e}", self.cfg.tag));
        }
        if let Some(queue) = &self.noise_queue {
            let mut queue = queue.borrow_mut();
            while queue.pending.front().is_some_and(|p| p.at <= now) {
                let packet = queue.pending.pop_front().unwrap();
                queue.pending_bytes -= packet.data.len();
                self.send_datagram(packet.destination, &packet.data, packet.counted);
            }
        }
        for pi in 0..self.peers.len() {
            let traffic = self.peers[pi].kick || !self.peers[pi].pending.is_empty();
            if self.peers[pi].resolved.is_none() && traffic {
                self.resolve_peer(pi).await;
            }

            if let Some((_, exp)) = self.peers[pi].cookie
                && now >= exp
            {
                self.peers[pi].cookie = None;
            }

            let retry = self.peers[pi]
                .hs
                .as_ref()
                .filter(|h| now >= h.retry_at)
                .map(|h| (h.attempt, h.started, h.hs.initiation().to_vec()));
            if let Some((attempt, started, initiation)) = retry {
                if attempt >= REKEY_ATTEMPT_COUNT
                    || now.duration_since(started) >= REKEY_ATTEMPT_TIME
                {
                    if let Some(old_hs) = self.peers[pi].hs.take() {
                        self.index_peer.remove(&old_hs.hs.sender_index);
                    }
                    self.peers[pi].pending.clear();
                } else {
                    self.send_handshake_init(pi, &initiation);
                    if let Some(hs) = &mut self.peers[pi].hs {
                        hs.attempt += 1;
                        hs.retry_at = now + REKEY_TIMEOUT + jitter();
                    }
                }
            }

            // Keepalives must not extend the session key lifetime.
            if self.peers[pi].session.is_some()
                && let Some(since) = self.peers[pi].session_since
                && now.duration_since(since) >= REJECT_AFTER_TIME
            {
                if let Some(old) = self.peers[pi].session.take() {
                    self.index_peer.remove(&old.local_index);
                }
                self.peers[pi].session_since = None;
            }

            let want_session = self.peers[pi].kick || !self.peers[pi].pending.is_empty();
            if want_session && self.peers[pi].session.is_none() && self.peers[pi].hs.is_none() {
                self.start_hs(pi);
            }

            if self.peers[pi].session.is_some()
                && self.peers[pi].hs.is_none()
                && let Some(since) = self.peers[pi].session_since
                && now.duration_since(since) >= REKEY_AFTER_TIME
            {
                self.start_hs(pi);
            }

            if let Some(interval) = self.peers[pi].endpoint.keepalive
                && self.peers[pi].session.is_some()
            {
                let due = self.peers[pi]
                    .last_sent
                    .is_none_or(|t| now.duration_since(t) >= interval);
                if due && self.peers[pi].hs.is_none() && self.seal_transport_into(pi, &[]) {
                    self.send_tx_scratch(pi);
                    self.peers[pi].last_sent = Some(Instant::now());
                }
            }

            if self.peers[pi].flush && self.peers[pi].session.is_some() {
                self.peers[pi].flush = false;
                // Key confirmation: an empty transport packet right away.
                if self.seal_transport_into(pi, &[]) {
                    self.send_tx_scratch(pi);
                    self.peers[pi].last_sent = Some(Instant::now());
                }
                let pending: Vec<Vec<u8>> = std::mem::take(&mut self.peers[pi].pending)
                    .into_iter()
                    .collect();
                for pkt in pending {
                    let _ = self.xmit_to_peer(pi, pkt);
                }
            }
        }
    }

    fn next_deadline(&mut self) -> tokio::time::Instant {
        let now = Instant::now();
        let mut best = self
            .noise_queue
            .as_mut()
            .and_then(|queue| queue.get_mut().pending.front().map(|p| p.at));
        let mut consider = |t: Instant| {
            best = Some(match best {
                Some(b) if b < t => b,
                _ => t,
            });
        };
        if let Some(next) = self.hop.as_ref().and_then(|hop| hop.next) {
            consider(next);
        }
        for peer in &self.peers {
            if let Some(hs) = &peer.hs {
                consider(hs.retry_at);
            }
            if let Some((_, exp)) = peer.cookie {
                consider(exp);
            }
            if peer.session.is_some() {
                if let Some(since) = peer.session_since {
                    consider(since + REKEY_AFTER_TIME);
                    consider(since + REJECT_AFTER_TIME);
                }
                if let Some(interval) = peer.endpoint.keepalive {
                    if let Some(sent) = peer.last_sent {
                        consider(sent + interval);
                    } else {
                        consider(now);
                    }
                }
            }
        }
        for conn in self.tcp.values() {
            if conn.resp.is_some() {
                consider(conn.created + CONNECT_TIMEOUT);
            }
        }
        // smoltcp itself may want a poll — data maintain_tcp just pushed into
        // a socket waits for the next poll to hit the wire, and honouring
        // poll_at is what the tun inbound does for the same reason (tun.rs).
        // Without it an interactive reply sat in the socket for up to the 1s
        // default deadline below.
        let now_smol = SmolInstant::now();
        if let Some(at) = self.iface.poll_at(now_smol, &self.sockets) {
            if at <= now_smol {
                return tokio::time::Instant::from_std(now);
            }
            let due = Duration::from_micros((at - now_smol).total_micros())
                .min(Duration::from_millis(50));
            consider(now + due);
        }
        let deadline = match best {
            Some(t) if t <= now => now + Duration::from_millis(50),
            Some(t) => t,
            None => now + Duration::from_secs(1),
        };
        tokio::time::Instant::from_std(deadline)
    }

    fn poll_ingress(&mut self) {
        let now = SmolInstant::now();
        self.iface.poll_maintenance(now);
        while self
            .iface
            .poll_ingress_single(now, &mut self.device, &mut self.sockets)
            != smoltcp::iface::PollIngressSingleResult::None
        {}
    }

    fn poll_egress(&mut self) -> PollResult {
        let now = SmolInstant::now();
        self.iface
            .poll_egress(now, &mut self.device, &mut self.sockets)
    }

    #[cfg(target_os = "linux")]
    fn recv_batch_linux(&mut self, bufs: &mut [Vec<u8>]) -> usize {
        use std::os::fd::AsRawFd;
        let batch = bufs.len().min(64);
        let mut addrs: [libc::sockaddr_storage; 64] = unsafe { std::mem::zeroed() };
        let mut iovecs: [libc::iovec; 64] = unsafe { std::mem::zeroed() };
        let mut hdrs: [libc::mmsghdr; 64] = unsafe { std::mem::zeroed() };
        for i in 0..batch {
            iovecs[i].iov_base = bufs[i].as_mut_ptr() as *mut libc::c_void;
            iovecs[i].iov_len = bufs[i].len();
            hdrs[i].msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
            hdrs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdrs[i].msg_hdr.msg_iov = &mut iovecs[i];
            hdrs[i].msg_hdr.msg_iovlen = 1 as _;
        }
        let fd = self.sock.as_raw_fd();
        let res = self.sock.try_io(tokio::io::Interest::READABLE, || {
            let n = unsafe {
                libc::recvmmsg(
                    fd,
                    hdrs.as_mut_ptr(),
                    batch as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        });
        let Ok(count) = res else {
            return 0;
        };
        for i in 0..count {
            let len = hdrs[i].msg_len as usize;
            if hdrs[i].msg_hdr.msg_flags & libc::MSG_TRUNC == 0
                && let Some(src) = sockaddr_to_std(&addrs[i], hdrs[i].msg_hdr.msg_namelen)
            {
                self.process_inbound(&mut bufs[i][..len], src);
            }
        }
        count
    }
}

#[cfg(target_os = "linux")]
fn sockaddr_to_std(storage: &libc::sockaddr_storage, len: libc::socklen_t) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET if (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() => {
            let sin: &libc::sockaddr_in =
                unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(std::net::SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 if (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>() => {
            let sin6: &libc::sockaddr_in6 =
                unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

async fn run(
    cfg: Arc<WgConfig>,
    (sock, sock_v6): (Arc<UdpSocket>, Option<Arc<UdpSocket>>),
    hop: Option<Hop>,
    realm_peer: Option<SocketAddr>,
    mut rx: mpsc::Receiver<Cmd>,
    router: Option<Arc<crate::route::Router>>,
    srv_waker: Arc<tokio::sync::Notify>,
) -> io::Result<()> {
    let mtu = cfg.mtu;
    let mut device = WgDevice::new(mtu);
    let mut iconfig = IfaceConfig::new(HardwareAddress::Ip);
    let mut seed = [0u8; 8];
    getrandom::fill(&mut seed).map_err(|e| io::Error::other(format!("getrandom: {e}")))?;
    iconfig.random_seed = u64::from_le_bytes(seed);
    let mut iface = Interface::new(iconfig, &mut device, SmolInstant::now());
    if cfg.listen_port > 0 || router.is_some() {
        iface.set_any_ip(true);
    }
    iface.update_ip_addrs(|list| {
        for cidr in &cfg.local_cidrs {
            let _ = list.push(*cidr);
        }
    });
    // Medium::Ip never consults the gateway, but default routes are required
    // so non-local destinations egress instead of being dropped.
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::UNSPECIFIED);
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::UNSPECIFIED);

    let (replies, mut udp_rx) = mpsc::channel(REPLY_QUEUE);
    let mut stack = Stack {
        realm_peer,
        realm_server: cfg
            .mask
            .as_ref()
            .and_then(|mask| mask.realm.as_ref())
            .filter(|_| realm_peer.is_none())
            .map(|realm| realm.serve(sock.clone())),
        noise_queue: cfg
            .mask
            .as_ref()
            .filter(|mask| !mask.noise.is_empty())
            .map(|mask| RefCell::new(NoiseQueue::new(mask))),
        packets: (router.is_some() || cfg.count_outbound)
            .then(|| journal::packets(&cfg.tag, router.is_some())),
        cfg,
        sock,
        sock_v6,
        hop,
        device,
        iface,
        sockets: SocketSet::new(Vec::new()),
        peers: Vec::new(),
        index_peer: HashMap::new(),
        tcp: HashMap::new(),
        udp: HashMap::new(),
        next_port: EPHEMERAL_BASE,
        scratch: vec![0u8; SCRATCH_BUF],
        tx_scratch: Vec::with_capacity(2048),
        mask_scratch: Vec::new(),
        #[cfg(target_os = "linux")]
        tx_batch: Vec::with_capacity(64),
        #[cfg(target_os = "linux")]
        tx_batch_free: Vec::with_capacity(64),
        router,
        replies,
        srv_tcp: HashMap::new(),
        srv_waker,
    };
    // Peer configs live in cfg (Arc) — materialize runtime state.
    let peer_cfgs = stack.cfg.peers.clone();
    stack.peers = peer_cfgs.into_iter().map(PeerRt::new).collect();
    if let Some(addr) = realm_peer {
        for peer in &mut stack.peers {
            peer.resolved = Some(addr);
        }
    }
    // Inner noise tracks original peer addresses before udphop redirects the packet.
    if let Some(hop) = &stack.hop
        && stack.noise_queue.is_none()
    {
        stack.peers[0].resolved = Some(hop.target);
    }

    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut buf_v6 = vec![0u8; MAX_DATAGRAM];
    #[cfg(target_os = "linux")]
    let datagram = (mtu + 512).max(stack.cfg.mask.as_ref().map_or(2048, |m| m.wire_limit));
    #[cfg(target_os = "linux")]
    let mut rx_batch_bufs: Vec<Vec<u8>> = (0..64).map(|_| vec![0u8; datagram]).collect();
    let dedicated_thread = stack.router.is_none()
        && tokio::runtime::Handle::current().runtime_flavor()
            == tokio::runtime::RuntimeFlavor::MultiThread;
    let mut idle_spins = 128u32;
    loop {
        let mut busy = false;
        for _ in 0..16 {
            #[cfg(target_os = "linux")]
            let mut rx_count = stack.recv_batch_linux(&mut rx_batch_bufs);
            #[cfg(not(target_os = "linux"))]
            let mut rx_count = {
                let mut c = 0usize;
                while c < 64 {
                    match stack.sock.try_recv_from(&mut buf) {
                        Ok((n, src)) => {
                            stack.process_inbound(&mut buf[..n], src);
                            c += 1;
                        }
                        Err(_) => break,
                    }
                }
                c
            };
            let s6_recv = stack.secondary_receiver();
            if let Some(s6) = &s6_recv {
                while rx_count < 64 {
                    match s6.try_recv_from(&mut buf_v6) {
                        Ok((n, src)) => {
                            stack.process_inbound(&mut buf_v6[..n], src);
                            rx_count += 1;
                        }
                        Err(_) => break,
                    }
                }
            }
            let mut cmd_count = 0usize;
            while cmd_count < 64
                && let Ok(reply) = udp_rx.try_recv()
            {
                stack.udp_reply(reply);
                cmd_count += 1;
            }
            while cmd_count < 64 {
                match rx.try_recv() {
                    Ok(cmd) => {
                        stack.process_cmd(cmd);
                        cmd_count += 1;
                    }
                    Err(_) => break,
                }
            }
            if !stack.device.rx.is_empty() {
                stack.poll_ingress();
            }
            stack.maintain_tcp();
            if !stack.srv_tcp.is_empty() {
                crate::inbound::tun::pump_virtual_tcp_sockets(
                    &mut stack.sockets,
                    &mut stack.srv_tcp,
                    &mut stack.scratch,
                );
            }
            let mut egress_changed = false;
            while stack.device.tx.len() < 64
                && stack.poll_egress() == PollResult::SocketStateChanged
            {
                egress_changed = true;
            }
            if egress_changed && stack.device.tx.is_empty() {
                stack.maintain_tcp();
            }
            let tx_count = stack.device.tx.len();
            stack.flush_device_tx().await;
            if rx_count == 0 && cmd_count == 0 && tx_count == 0 {
                break;
            }
            busy = true;
            idle_spins = 0;
        }
        if busy {
            stack.maintain_peers().await;
            if !dedicated_thread {
                tokio::task::yield_now().await;
            }
            continue;
        }
        if dedicated_thread && idle_spins < 128 {
            idle_spins += 1;
            std::hint::spin_loop();
            continue;
        }
        stack.maintain_peers().await;
        let deadline = stack.next_deadline();
        let sock = Arc::clone(&stack.sock);
        let s6_opt = stack.secondary_receiver();
        let srv_waker = Arc::clone(&stack.srv_waker);
        tokio::select! {
            Some(reply) = udp_rx.recv(), if stack.router.is_some() => stack.udp_reply(reply),
            cmd = rx.recv() => match cmd {
                Some(cmd) => stack.process_cmd(cmd),
                None => return Ok(()),
            },
            res = sock.recv_from(&mut buf) => match res {
                Ok((n, src)) => stack.process_inbound(&mut buf[..n], src),
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            },
            res = async {
                match &s6_opt {
                    Some(s) => s.recv_from(&mut buf_v6).await,
                    None => std::future::pending().await,
                }
            } => match res {
                Ok((n, src)) => stack.process_inbound(&mut buf_v6[..n], src),
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            },
            _ = srv_waker.notified() => {}
            _ = tokio::time::sleep_until(deadline) => {}
        }
    }
}

async fn resolve_host(host: &str, port: u16) -> io::Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Some(dns) = crate::dns::current() {
        let addrs = match crate::dns::default_domain_resolver() {
            Some(tag) => dns.resolve_via(&tag, host).await?,
            None => dns.resolve(host).await?,
        };
        let ip = addrs
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::other(format!("no address for {host}")))?;
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| io::Error::other(format!("no address for {host}")))
}

async fn resolve_target(target: &Target) -> io::Result<SocketAddr> {
    match target {
        Target::Ip(addr) => Ok(*addr),
        Target::Domain(host, port) => resolve_host(host, *port).await,
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]);
        sum += word as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Wrap a payload into an IPv4/UDP packet (checksums: header computed, UDP
/// left zero — legal for IPv4).
pub(crate) fn build_ipv4_udp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&[
        0x45,
        0x00,
        (total >> 8) as u8,
        total as u8,
        0x00,
        0x00, // id
        0x00,
        0x00, // flags/frag
        64,   // ttl
        17,   // udp
        0x00,
        0x00, // checksum (filled below)
    ]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10] = (csum >> 8) as u8;
    pkt[11] = csum as u8;
    let ulen = 8 + payload.len();
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&(ulen as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // udp checksum: not used (IPv4)
    pkt.extend_from_slice(payload);
    pkt
}

fn ipv6_udp_checksum(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in src.octets().chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.octets().chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    let ulen = (8 + payload.len()) as u32;
    sum += (ulen >> 16) & 0xffff;
    sum += ulen & 0xffff;
    sum += 17u32; // next header (UDP)

    sum += sport as u32;
    sum += dport as u32;
    sum += ulen & 0xffff;

    for chunk in payload.chunks(2) {
        let b1 = chunk[0];
        let b2 = *chunk.get(1).unwrap_or(&0);
        sum += u16::from_be_bytes([b1, b2]) as u32;
    }

    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xffff } else { res }
}

/// Wrap a payload into an IPv6/UDP packet with RFC-compliant checksum.
pub(crate) fn build_ipv6_udp(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ulen = 8 + payload.len();
    let total = 40 + ulen;
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&[
        0x60, 0x00, 0x00, 0x00, // Version 6, Traffic Class 0, Flow Label 0
    ]);
    pkt.extend_from_slice(&(ulen as u16).to_be_bytes()); // Payload Length
    pkt.push(17); // Next Header: UDP
    pkt.push(64); // Hop Limit
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&(ulen as u16).to_be_bytes());
    let csum = ipv6_udp_checksum(src, dst, sport, dport, payload);
    pkt.extend_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

/// Parse an IP packet header (v4 or v6): `(src, dst, protocol, header_len)`.
fn ip_info(pkt: &[u8]) -> Option<(IpAddr, IpAddr, u8, usize)> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let hdr_len = (pkt[0] & 0x0f) as usize * 4;
            if hdr_len < 20 || pkt.len() < hdr_len {
                return None;
            }
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            Some((IpAddr::V4(src), IpAddr::V4(dst), pkt[9], hdr_len))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let mut src = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&pkt[24..40]);
            let proto = pkt[6]; // Next Header
            Some((
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
                proto,
                40,
            ))
        }
        _ => None,
    }
}

fn ip_dst(pkt: &[u8]) -> Option<IpAddr> {
    ip_info(pkt).map(|(_, dst, _, _)| dst)
}

#[allow(dead_code)]
fn ipv4_info(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u8, usize)> {
    match ip_info(pkt)? {
        (IpAddr::V4(src), IpAddr::V4(dst), proto, hdr) => Some((src, dst, proto, hdr)),
        _ => None,
    }
}

#[allow(dead_code)]
fn ipv4_dst(pkt: &[u8]) -> Option<Ipv4Addr> {
    ipv4_info(pkt).map(|(_, dst, _, _)| dst)
}
