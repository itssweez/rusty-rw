use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use serde_json::Value;
use tokio::net::{TcpListener, UdpSocket};

use crate::inbound::udp::{DEFAULT_UDP_TIMEOUT, DatagramFrame, Reply, StopHub, UdpHub};
use crate::inbound::{Target, drive_transparent, parse_listen};
use crate::logging;
use crate::outbound::urltest::parse_duration;
use crate::route::Router;

/// Inbound destination override (reference `DirectInboundOptions`).
enum Override {
    None,
    /// override_address + override_port
    Full(Target),
    /// override_address only — keep the original port
    AddrOnly(Target),
    /// override_port only — keep the original address
    PortOnly(u16),
}

impl Clone for Override {
    fn clone(&self) -> Self {
        match self {
            Override::None => Override::None,
            Override::Full(t) => Override::Full(t.clone()),
            Override::AddrOnly(t) => Override::AddrOnly(t.clone()),
            Override::PortOnly(p) => Override::PortOnly(*p),
        }
    }
}

/// direct inbound: accept raw TCP, destination = local address (the address
/// the client connected to) with optional override_address / override_port.
/// UDP (when `network` includes it) uses the same override rules with
/// destination = listen address (reference `NewPacketConnectionEx`).
pub struct Direct {
    connections: super::Connections,
    drain: tokio::sync::oneshot::Receiver<super::udp::Drain>,
    listener: Option<Arc<TcpListener>>,
    proxy_protocol: bool,
    udp: Option<Arc<UdpSocket>>,
    tag: String,
    router: Arc<Router>,
    r#override: Override,
    hub: Option<Arc<StopHub>>,
}

impl Direct {
    pub async fn bind(obj: &Value, router: Arc<Router>) -> anyhow::Result<Self> {
        Self::bind_with(obj, router, &mut Default::default())
    }

    pub(crate) fn bind_with(
        obj: &Value,
        router: Arc<Router>,
        sockets: &mut super::Sockets,
    ) -> anyhow::Result<Self> {
        let obj = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("inbound: must be an object"))?;
        let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("direct");
        let at = format!("inbound[{tag}]");
        let (ip, port) = parse_listen(obj, &at)?;

        let (listener, udp) = sockets.pair(SocketAddr::new(ip, port), obj)?;
        let bound_port = match (&listener, &udp) {
            (Some(l), _) => l.local_addr()?.port(),
            (None, Some(s)) => s.local_addr()?.port(),
            (None, None) => port,
        };

        let mapped = obj
            .get("port_map")
            .and_then(|targets| targets.get(bound_port.to_string()));
        let option = |key: &str| mapped.and_then(|m| m.get(key)).or_else(|| obj.get(key));
        let addr_override = option("override_address").and_then(Value::as_str);
        let port_override = option("override_port")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok());
        let r#override = match (addr_override, port_override) {
            (Some(addr), Some(port)) => Override::Full(parse_override_addr(addr, port, &at)?),
            (Some(addr), None) => Override::AddrOnly(parse_override_addr(addr, 0, &at)?),
            (None, Some(port)) => Override::PortOnly(port),
            (None, None) => Override::None,
        };
        let udp_timeout = parse_duration(
            obj.get("udp_timeout"),
            DEFAULT_UDP_TIMEOUT,
            &format!("{at}: udp_timeout"),
        )?;

        logging::info(format_args!(
            "inbound direct[{tag}] listening at {ip}:{bound_port} (tcp={}, udp={})",
            listener.is_some(),
            udp.is_some()
        ));
        Ok(Self {
            connections: sockets.sessions.connections(),
            drain: sockets.drain_request(),
            listener,
            proxy_protocol: obj
                .get("proxy_protocol")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            hub: udp.as_ref().map(|_| {
                sockets.udp_state(|| {
                    StopHub(UdpHub::with_metadata(
                        router.clone(),
                        udp_timeout,
                        DatagramFrame::Raw,
                        None,
                        Some(SocketAddr::new(ip, bound_port)),
                        None,
                    ))
                })
            }),
            udp,
            tag: tag.to_string(),
            router,
            r#override,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        if let Some(l) = &self.listener {
            return l.local_addr();
        }
        self.udp
            .as_ref()
            .map(|u| u.local_addr())
            .unwrap_or_else(|| Err(io::Error::other("direct inbound: no listener")))
    }

    pub async fn serve(self) {
        let Self {
            connections,
            drain,
            listener,
            proxy_protocol,
            udp,
            tag,
            router,
            r#override,
            hub,
        } = self;
        let (tcp_tag, tcp_router, tcp_override) =
            (tag.clone(), Arc::clone(&router), r#override.clone());
        let tcp = async move {
            let Some(listener) = listener else {
                std::future::pending::<()>().await;
                return;
            };
            let mut connections = connections.lock().await;
            loop {
                match listener.accept().await {
                    Ok((mut stream, peer)) => {
                        let router = Arc::clone(&tcp_router);
                        let tag = tcp_tag.clone();
                        let r#override = tcp_override.clone();
                        let local = stream.local_addr().ok();
                        let destination = destination_for(&r#override, local);
                        while connections.try_join_next().is_some() {}
                        connections.spawn(async move {
                            let Some(peer) =
                                super::proxy_protocol::source(&mut stream, peer, proxy_protocol)
                                    .await
                            else {
                                return;
                            };
                            if let Err(err) =
                                drive_transparent(stream, peer, destination, &tag, &router).await
                            {
                                logging::debug(format_args!("direct[{tag}] {peer}: {err}"));
                            }
                        });
                    }
                    Err(err) => {
                        super::serve_stalled(&format!("direct[{tcp_tag}] accept"), &err).await;
                    }
                }
            }
        };
        let retire = &tokio::sync::Notify::new();
        let udp_loop = async move {
            let Some(sock) = udp else {
                std::future::pending::<()>().await;
                return;
            };
            let owner = hub.unwrap();
            let hub = &owner.0;
            let mut packets = tokio::task::JoinSet::new();
            let listen_addr = match sock.local_addr() {
                Ok(a) => a,
                Err(err) => {
                    logging::error(format_args!("direct[{tag}] udp local addr: {err}"));
                    return;
                }
            };
            let target = destination_for(&r#override, Some(listen_addr));
            // A direct UDP listener has exactly one destination, even when it is a name.
            let dest = match &target {
                Target::Ip(addr) => *addr,
                Target::Domain(..) => listen_addr,
            };
            let mut buf = vec![0u8; 64 * 1024];
            let mut draining = false;
            let mut cleanup = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                let received = tokio::select! {
                    biased;
                    _ = retire.notified(), if !draining => {
                        draining = true;
                        cleanup.reset_immediately();
                        continue;
                    }
                    _ = cleanup.tick(), if draining => {
                        if packets.is_empty() && hub.is_idle() { return; }
                        continue;
                    }
                    _ = packets.join_next(), if !packets.is_empty() => continue,
                    packet = sock.recv_from(&mut buf) => packet,
                };
                match received {
                    Ok((n, source)) => {
                        if (draining && !hub.has_active_flow(source, dest))
                            || hub.try_existing(source, dest, &buf[..n])
                        {
                            continue;
                        }
                        let hub = Arc::clone(hub);
                        let reply = Reply::Socket(Arc::downgrade(&sock));
                        let tag = tag.clone();
                        let target = target.clone();
                        let payload = buf[..n].to_vec();
                        packets.spawn(async move {
                            if let Err(err) = hub
                                .handle_routed(reply, source, dest, &payload, &tag, &target)
                                .await
                            {
                                logging::debug(format_args!("direct[{tag}] udp {source}: {err}"));
                            }
                        });
                    }
                    Err(err) => {
                        super::serve_stalled(&format!("direct[{tag}] udp recv"), &err).await;
                    }
                }
            }
        };
        super::udp::serve_pair(tcp, udp_loop, drain, retire).await;
    }
}

/// Reference `overrideOption` 1/2/3 applied to `OriginDestination`
/// (= local address of the accepted connection / listen address for UDP).
fn destination_for(r#override: &Override, local: Option<SocketAddr>) -> Target {
    let origin = local
        .map(Target::Ip)
        .unwrap_or_else(|| Target::Domain(String::new(), 0));
    match r#override {
        Override::None => origin,
        Override::Full(full) => full.clone(),
        Override::AddrOnly(addr) => {
            let mut resolved = addr.clone();
            if let (Target::Domain(_, port), Target::Ip(orig)) = (&mut resolved, &origin) {
                *port = orig.port();
            }
            if let (Target::Ip(dst), Target::Ip(orig)) = (&mut resolved, &origin) {
                let port = orig.port();
                *dst = SocketAddr::new(dst.ip(), port);
            }
            resolved
        }
        Override::PortOnly(port) => match origin {
            Target::Ip(mut addr) => {
                addr.set_port(*port);
                Target::Ip(addr)
            }
            Target::Domain(host, _) => Target::Domain(host, *port),
        },
    }
}

pub(super) fn parse_override_addr(addr: &str, port: u16, at: &str) -> anyhow::Result<Target> {
    if let Ok(ip) = addr.parse::<IpAddr>() {
        Ok(Target::Ip(SocketAddr::new(ip, port)))
    } else if addr.is_empty() {
        Err(anyhow::anyhow!("{at}: override_address: empty"))
    } else {
        Ok(Target::Domain(addr.to_string(), port))
    }
}
