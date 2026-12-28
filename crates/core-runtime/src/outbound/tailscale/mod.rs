//! Tailscale endpoint outbound implementation.
//!
//! Provides coordination over HTTPS 443 (SPEC 111) with controlplane.tailscale.com,
//! Noise_IK handshake, WireGuard peer mesh, and DERP relay routing.

pub mod config;
pub mod control;
pub mod control_wire;
pub mod coordinator;
pub mod derp;
pub mod disco;
pub mod engine;
pub mod mesh;
pub mod netmap;
pub mod noise;
pub mod relay;
pub mod state;

use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

use crate::inbound::{AnyStream, Target};
use crate::outbound::quic::udp_loopback_pair;
use crate::outbound::tailscale::config::TailscaleConfig;
use crate::outbound::tailscale::engine::{
    Cmd, TailscaleShared, resolve_target, spawn_tailscale_engine,
};

const CALLER_BUF: usize = 65_536;
const REPLY_QUEUE: usize = 32;
const SCRATCH_BUF: usize = 16_384;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Tailscale endpoint outbound.
#[derive(Clone)]
pub struct Tailscale {
    cfg: TailscaleConfig,
    shared: Arc<AsyncMutex<Option<Arc<TailscaleShared>>>>,
}

impl std::fmt::Debug for Tailscale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tailscale")
            .field("tag", &self.cfg.tag)
            .field("control_url", &self.cfg.control_url)
            .finish()
    }
}

impl Tailscale {
    pub fn build(obj: &Map<String, Value>, at: &str) -> anyhow::Result<Self> {
        let cfg = TailscaleConfig::parse(obj, at)?;
        if cfg.system_interface
            || cfg.exit_node.is_some()
            || cfg.advertise_exit_node
            || cfg
                .advertise_routes
                .iter()
                .any(|route| route.prefix_len() == 0)
            || cfg.taildrop_directory.is_some()
            || cfg.relay_server_port.is_some()
            || !cfg.relay_server_static_endpoints.is_empty()
        {
            anyhow::bail!(
                "{at}: native tailscale currently supports userspace endpoints and subnet routes; system interfaces, exit nodes, Taildrop and hosting a relay are not supported"
            );
        }
        Ok(Self {
            cfg,
            shared: Arc::new(AsyncMutex::new(None)),
        })
    }

    pub async fn shared(&self) -> io::Result<Arc<TailscaleShared>> {
        let mut guard = self.shared.lock().await;
        if let Some(shared) = &*guard {
            return Ok(Arc::clone(shared));
        }

        let keys = state::load(self.cfg.state_directory.as_deref(), self.cfg.ephemeral)?;
        let map = Arc::new(std::sync::RwLock::new(netmap::Netmap::default()));
        let (updates, receive) = tokio::sync::watch::channel(0);
        let mesh = mesh::start(
            self.cfg.clone(),
            keys.node.clone(),
            Arc::clone(&map),
            receive,
        )
        .await?;
        let control = coordinator::spawn(
            self.cfg.clone(),
            keys.machine,
            keys.node,
            mesh.disco_public,
            Arc::clone(&map),
            updates,
        );
        let shared = spawn_tailscale_engine(self.cfg.clone(), map, mesh, control);

        *guard = Some(Arc::clone(&shared));
        Ok(shared)
    }

    pub async fn connect(&self, target: &Target) -> io::Result<AnyStream> {
        let shared = self.shared().await?;
        let dst = self.resolve(target, &shared).await?;
        let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
        let (local, remote) = tokio::io::duplex(CALLER_BUF);
        let (caller_read, caller_write) = tokio::io::split(local);
        let (to_caller_tx, mut to_caller_rx) = mpsc::channel(REPLY_QUEUE);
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
            .map_err(|_| io::Error::other("tailscale: engine task stopped"))?;

        // caller → stack
        let cmd_tx = shared.cmd_tx.clone();
        tokio::spawn(async move {
            let mut read = caller_read;
            let mut buf = vec![0u8; SCRATCH_BUF];
            loop {
                match read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = cmd_tx.send(Cmd::TcpEof { id }).await;
                        break;
                    }
                    Ok(n) => {
                        if cmd_tx
                            .send(Cmd::TcpData {
                                id,
                                bytes: buf[..n].to_vec(),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = cmd_tx.send(Cmd::TcpClose { id }).await;
                        break;
                    }
                }
            }
        });

        // stack → caller
        tokio::spawn(async move {
            let mut write = caller_write;
            while let Some(bytes) = to_caller_rx.recv().await {
                if write.write_all(&bytes).await.is_err() {
                    break;
                }
                let _ = write.flush().await;
            }
        });

        match tokio::time::timeout(CONNECT_TIMEOUT, resp_rx).await {
            Ok(Ok(Ok(()))) => Ok(Box::new(remote)),
            Ok(Ok(Err(e))) => Err(io::Error::other(format!("tailscale: {e}"))),
            Ok(Err(_)) => Err(io::Error::other("tailscale: engine task stopped")),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tailscale: connect timeout",
            )),
        }
    }

    pub async fn connect_udp(&self, target: &Target) -> io::Result<UdpSocket> {
        let shared = self.shared().await?;
        let dst = self.resolve(target, &shared).await?;
        let (local, peer) = udp_loopback_pair().await?;
        let (resp_tx, resp_rx) = oneshot::channel();

        shared
            .cmd_tx
            .send(Cmd::UdpOpen {
                target: dst,
                resp: resp_tx,
            })
            .await
            .map_err(|_| io::Error::other("tailscale: engine task stopped"))?;

        let (port, mut replies) = match tokio::time::timeout(Duration::from_secs(10), resp_rx).await
        {
            Ok(Ok(Ok(v))) => v,
            Ok(Ok(Err(e))) => return Err(io::Error::other(format!("tailscale: {e}"))),
            Ok(Err(_)) => return Err(io::Error::other("tailscale: engine task stopped")),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tailscale: udp session timeout",
                ));
            }
        };

        let peer = Arc::new(peer);
        let cmd_tx = shared.cmd_tx.clone();
        let udp_timeout = self.cfg.udp_timeout;

        // replies: engine → loopback peer socket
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

        // sends: loopback peer socket → engine
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok(Ok(n)) = tokio::time::timeout(udp_timeout, peer.recv(&mut buf)).await {
                if cmd_tx
                    .send(Cmd::UdpSend {
                        port,
                        bytes: buf[..n].to_vec(),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = cmd_tx.send(Cmd::UdpClose { port }).await;
        });

        Ok(local)
    }

    async fn resolve(
        &self,
        target: &Target,
        shared: &TailscaleShared,
    ) -> io::Result<std::net::SocketAddr> {
        if let Target::Domain(host, port) = target {
            let addresses = shared
                .map
                .read()
                .map_err(|_| io::Error::other("tailscale: map lock poisoned"))?
                .lookup(host);
            if let Some(addresses) = addresses {
                return addresses
                    .first()
                    .copied()
                    .map(|ip| std::net::SocketAddr::new(ip, *port))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            "tailscale: MagicDNS name not found",
                        )
                    });
            }
        }
        resolve_target(target).await
    }

    pub async fn dns_exchange(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let (message, info) = crate::dns::codec::parse_query(query)?;
        let shared = self.shared().await?;
        let (addresses, resolver) = {
            let map = shared
                .map
                .read()
                .map_err(|_| io::Error::other("tailscale: map lock poisoned"))?;
            (map.lookup(&info.name), map.resolver(&info.name))
        };
        if let Some(addresses) = addresses {
            if addresses.is_empty() {
                return crate::dns::codec::name_error(&message).map_err(io::Error::other);
            }
            return crate::dns::codec::synth_addresses(&message, &addresses, 60)
                .map_err(io::Error::other);
        }
        let resolver = resolver.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "tailscale: no resolver in the current netmap",
            )
        })?;
        let tailnet = shared
            .map
            .read()
            .map_err(|_| io::Error::other("tailscale: map lock poisoned"))?
            .peers
            .values()
            .any(|peer| peer.owns_source(resolver.ip()));
        let socket = if tailnet {
            self.connect_udp(&Target::Ip(resolver)).await?
        } else {
            let socket = UdpSocket::bind(if resolver.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })
            .await?;
            socket.connect(resolver).await?;
            socket
        };
        socket.send(query).await?;
        let mut bytes = vec![0; 65535];
        let size = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut bytes))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tailscale: DNS timeout"))??;
        bytes.truncate(size);
        let response = hickory_proto::op::Message::from_vec(&bytes).map_err(io::Error::other)?;
        if response.metadata.id != info.id || response.queries != message.queries {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tailscale: DNS response identity mismatch",
            ));
        }
        Ok(bytes)
    }

    pub async fn shutdown(&self) {
        let shared = self.shared.lock().await.take();
        if let Some(shared) = shared {
            shared.shutdown().await;
        }
    }

    pub fn abort(&self) {
        if let Ok(shared) = self.shared.try_lock()
            && let Some(shared) = &*shared
        {
            shared.abort();
        }
    }

    pub fn inherit(&mut self, old: &Self) -> bool {
        if self.cfg != old.cfg {
            return false;
        }
        self.shared = Arc::clone(&old.shared);
        true
    }
}
