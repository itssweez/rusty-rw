use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Context;
use serde_json::Value;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::inbound::{
    self, Sockets,
    direct::Direct,
    hysteria2::Hysteria2,
    mixed::{Flavor, Mixed},
    proxy::{self, Trojan, UserTable, Vless},
    shadowsocks::Shadowsocks,
    tls::ServerTls,
    vmess::Vmess,
};
use crate::route::Router;
use crate::user_patch::ManagedListener;
use crate::{BoxInstance, QuicEndpoint, drain_quic, same_except, serve_forever};

pub(super) fn supports_user_patches(entry: &Value) -> bool {
    matches!(
        entry["type"].as_str(),
        Some("vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2")
    )
}

fn same_listener(a: &Value, b: &Value) -> bool {
    if a["type"] == "shadowsocks" {
        crate::same_except_keys(a, b, &["users", "uot"])
    } else if supports_user_patches(a) {
        same_except(a, b, "users")
    } else {
        a == b
    }
}

// A local REALITY target can serve the panel itself even with no proxy users.
pub(super) fn serves_local_reality(entry: &Value) -> bool {
    entry["type"] == "vless"
        && entry["tls"]["reality"]["handshake"]["server"]
            .as_str()
            .is_some_and(|s| s.starts_with(['/', '@']))
}

pub(super) fn supports(entry: &Value) -> bool {
    supports_user_patches(entry)
        || matches!(
            entry["type"].as_str(),
            Some("mixed" | "http" | "direct" | "wireguard" | "tun")
        )
}

fn networks(entry: &Value) -> (bool, bool) {
    match entry["type"].as_str() {
        Some("direct" | "shadowsocks") => {
            let obj = entry.as_object().unwrap();
            (
                inbound::network_includes_tcp(obj),
                inbound::network_includes_udp(obj),
            )
        }
        Some("tun") => (false, false),
        Some("hysteria2" | "wireguard") => (false, true),
        Some("vless" | "trojan") if proxy::uses_kcp(entry) => (false, true),
        Some("vless" | "vmess" | "trojan") if proxy::uses_h3(entry) => (false, true),
        _ => (true, false),
    }
}

// Empty inbounds are kept separately. Recover the original index for diagnostics.
fn inbound_path(root: &Value, index: usize) -> String {
    listener_path(root, &root["inbounds"][index], index)
}

fn listener_path(root: &Value, entry: &Value, index: usize) -> String {
    let tag = &entry["tag"];
    let position = root["_node"]["listeners"]
        .as_array()
        .filter(|list| list.get(index).is_none_or(|info| &info["tag"] != tag))
        .and_then(|list| list.iter().position(|info| &info["tag"] == tag))
        .unwrap_or(index);
    format!("inbounds[{position}]")
}

pub(super) fn bind_error(root: &Value, index: usize, error: anyhow::Error) -> anyhow::Error {
    listener_bind_error(root, &root["inbounds"][index], index, error)
}

pub(super) fn listener_bind_error(
    root: &Value,
    entry: &Value,
    index: usize,
    error: anyhow::Error,
) -> anyhow::Error {
    let mut path = listener_path(root, entry, index);
    if let Some(io) = error.downcast_ref::<std::io::Error>() {
        use std::io::ErrorKind;
        match io.kind() {
            ErrorKind::AddrInUse if entry["listen_unix"].is_null() => {
                path.push_str(".port");
            }
            ErrorKind::AddrInUse | ErrorKind::AddrNotAvailable => path.push_str(".listen"),
            _ => {}
        }
    }
    error.context(path)
}

// Standalone configurations can request an ephemeral port. Panel listeners
// already have a fixed port, so rollback can borrow the whole account table.
fn fixed_port(entry: &Value, addr: SocketAddr) -> std::borrow::Cow<'_, Value> {
    let mut entry = std::borrow::Cow::Borrowed(entry);
    if entry["listen_port"] == 0 && addr.port() != 0 {
        entry.to_mut()["listen_port"] = addr.port().into();
    }
    entry
}

fn address(entry: &Value) -> Option<SocketAddr> {
    inbound::parse_listen(entry.as_object()?, "inbound")
        .ok()
        .map(SocketAddr::from)
}

// Socket options take effect before bind. Never acknowledge a change we
// cannot apply to the existing file descriptor.
fn same_socket_options(a: &Value, b: &Value) -> bool {
    use crate::outbound::dial::DialOptions;
    a["ipv6_only"] == b["ipv6_only"]
        && matches!(
            (DialOptions::parse(a.as_object().unwrap()), DialOptions::parse(b.as_object().unwrap())),
            (Ok(first), Ok(second)) if first == second
        )
}

fn device_name(entry: &Value) -> &str {
    entry["interface_name"].as_str().unwrap_or("tun0")
}

fn raw_udp(entry: &Value) -> bool {
    matches!(
        entry["type"].as_str(),
        Some("direct" | "shadowsocks" | "wireguard")
    )
}

fn overlaps(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port()
        && (a.ip() == b.ip()
            || (a.ip().is_unspecified() && (a.is_ipv6() || b.is_ipv4()))
            || (b.ip().is_unspecified() && (b.is_ipv6() || a.is_ipv4())))
}

pub(super) enum Slot {
    Keep(usize),
    QuicPorts(usize, SocketAddr),
    Bind {
        tcp: Option<usize>,
        udp: Option<usize>,
        owner: Option<usize>,
        release: Vec<usize>,
        addr: Option<SocketAddr>,
    },
}

// Match the account table by tag, but the socket by address and protocol.
// A rename or a port swap must not bind over an existing listener.
pub(super) fn plan(old: &Value, new: &Value, bound: &[(String, SocketAddr)]) -> Option<Vec<Slot>> {
    let old = old["inbounds"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let new = new["inbounds"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if old.len() == new.len() && old.iter().zip(new).all(|(a, b)| same_listener(a, b)) {
        return Some((0..old.len()).map(Slot::Keep).collect());
    }

    let mut previous = HashMap::new();
    let mut tcp_ports = HashMap::<u16, Vec<_>>::new();
    let mut udp_ports = HashMap::<u16, Vec<_>>::new();
    let mut unix = HashMap::new();
    let mut devices = HashMap::new();
    let mut fixed = 0;
    for (i, entry) in old.iter().enumerate() {
        if let Some(tag) = entry["tag"].as_str().filter(|s| !s.is_empty())
            && previous.insert(tag, i).is_some()
        {
            return None;
        }
        if !supports(entry) {
            fixed += 1;
        } else if entry["type"] == "tun" {
            devices.insert(device_name(entry), i);
        } else if let Some(name) = entry["listen_unix"].as_str() {
            unix.insert(name, i);
        } else {
            let addr = bound.get(i).map(|p| p.1).or_else(|| address(entry))?;
            if addr.port() != 0 {
                let (tcp, udp) = networks(entry);
                if tcp {
                    tcp_ports.entry(addr.port()).or_default().push((addr, i));
                }
                if udp {
                    udp_ports.entry(addr.port()).or_default().push((addr, i));
                }
            }
        }
    }

    let mut seen = HashSet::new();
    let mut slots = Vec::with_capacity(new.len());
    for (i, entry) in new.iter().enumerate() {
        let prior = match entry["tag"].as_str().filter(|s| !s.is_empty()) {
            Some(tag) if seen.insert(tag) => previous.remove(tag),
            Some(_) => return None,
            None if old.len() == new.len() && old[i]["tag"] == entry["tag"] => Some(i),
            None => return None,
        };
        if !supports(entry) {
            let index = prior?;
            if old[index] != *entry {
                // A standalone config may record the port chosen at startup.
                let port = entry["listen_port"].as_u64()?;
                if !same_except(&old[index], entry, "listen_port")
                    || (port != 0
                        && (old[index]["listen_port"] != 0
                            || bound
                                .get(index)
                                .is_some_and(|p| u64::from(p.1.port()) != port)))
                {
                    return None;
                }
            }
            fixed -= 1;
            slots.push(Slot::Keep(index));
            continue;
        }
        if entry["type"] == "tun" {
            if let Some(index) = prior
                && (old[index] == *entry
                    || (cfg!(target_os = "linux")
                        && same_except(&old[index], entry, "interface_name")
                        && !devices.contains_key(device_name(entry))
                        && !new.iter().any(|other| {
                            other["type"] == "tun" && device_name(other) == device_name(&old[index])
                        })))
            {
                slots.push(Slot::Keep(index));
            } else {
                slots.push(Slot::Bind {
                    tcp: None,
                    udp: None,
                    owner: None,
                    addr: None,
                    release: devices
                        .get(device_name(entry))
                        .copied()
                        .into_iter()
                        .collect(),
                });
            }
            continue;
        }
        let mut addr = address(entry)?;
        let (want_tcp, want_udp) = networks(entry);
        let mut owner = None;
        if let Some(index) = prior.filter(|&j| old[j]["type"] != "tun") {
            let before = &old[index];
            if !supports(before) {
                return None;
            }
            let old_addr = bound.get(index).map(|p| p.1).or_else(|| address(before))?;
            if entry.get("listen_unix").is_none() && addr.port() == 0 && addr.ip() == old_addr.ip()
            {
                addr = old_addr;
            }
            if entry["type"] == before["type"] && (want_tcp, want_udp) == networks(before) {
                if addr.ip() == old_addr.ip()
                    && (entry.get("listen_ports").is_some() || before.get("listen_ports").is_some())
                    && (addr != old_addr || entry["listen_ports"] != before["listen_ports"])
                    && (entry["type"] == "hysteria2"
                        || (proxy::uses_h3(entry) && proxy::uses_h3(before)))
                    && same_socket_options(before, entry)
                    && before["obfs"] == entry["obfs"]
                {
                    slots.push(Slot::QuicPorts(index, addr));
                    continue;
                }
                if addr == old_addr
                    && entry["listen_unix"] == before["listen_unix"]
                    && entry["listen_ports"] == before["listen_ports"]
                    && same_socket_options(before, entry)
                    && before["obfs"] == entry["obfs"]
                    && (!(proxy::uses_kcp(before) || proxy::uses_kcp(entry))
                        || before["transport"] == entry["transport"])
                    && (matches!(
                        entry["type"].as_str(),
                        Some("vless" | "vmess" | "trojan" | "hysteria2")
                    ) || same_listener(before, entry)
                        || same_except(before, entry, "listen_port"))
                {
                    slots.push(Slot::Keep(index));
                    continue;
                }
                if (supports_user_patches(entry) || before["users"] == entry["users"])
                    && before["method"] == entry["method"]
                    && before["password"] == entry["password"]
                {
                    owner = Some(index);
                }
            }
        }
        let mut release = Vec::new();
        let mut reuse = |ports: &HashMap<u16, Vec<(SocketAddr, usize)>>, udp: bool| {
            let mut socket = None;
            for &(other, j) in ports.get(&addr.port())? {
                // QUIC and mKCP own their UDP sockets for the lifetime of the listener.
                if addr == other
                    && same_socket_options(&old[j], entry)
                    && (!udp || (raw_udp(&old[j]) && raw_udp(entry)))
                {
                    socket = Some(j);
                } else if overlaps(addr, other)
                    && (addr.is_ipv6() == other.is_ipv6()
                        || (entry["ipv6_only"] != true && old[j]["ipv6_only"] != true))
                {
                    release.push(j);
                }
            }
            socket
        };
        let tcp = if let Some(name) = entry["listen_unix"].as_str() {
            unix.get(name).copied()
        } else if want_tcp {
            reuse(&tcp_ports, false)
        } else {
            None
        };
        let udp = if want_udp {
            reuse(&udp_ports, true)
        } else {
            None
        };
        slots.push(Slot::Bind {
            tcp,
            udp,
            owner,
            addr: Some(addr),
            release,
        });
    }
    (fixed == 0).then_some(slots)
}

// All ports share a single user table and a single patch index.
// Only copy bind options, never the full list of clients.
fn bind_options(entry: &Value) -> Value {
    Value::Object(
        entry
            .as_object()
            .unwrap()
            .iter()
            .filter(|(k, _)| {
                *k != "listen_ports" && (*k != "users" || !supports_user_patches(entry))
            })
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    )
}

struct QuicPorts {
    position: usize,
    options: Value,
    removed: HashSet<SocketAddr>,
    added: Vec<Bound>,
}

// Reserve sockets first. Nothing begins accepting connections until every
// changed listener and the replacement routes have passed validation.
pub(super) struct Bound {
    pub addr: SocketAddr,
    extra: Vec<Bound>,
    table: Option<UserTable>,
    sockets: Sockets,
    settings: Option<watch::Sender<proxy::Settings>>,
    quic: Option<QuicEndpoint>,
    serve: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl Bound {
    pub async fn bind(
        entry: &Value,
        router: Arc<Router>,
        sockets: Sockets,
    ) -> anyhow::Result<Self> {
        Self::bind_group(entry, router, sockets, None).await
    }

    async fn bind_group(
        entry: &Value,
        router: Arc<Router>,
        mut sockets: Sockets,
        previous: Option<&Running>,
    ) -> anyhow::Result<Self> {
        let ports = entry["listen_ports"].as_array();
        let reuse = |sockets: &mut Sockets, old: &Sockets| {
            sockets.tcp = old.tcp.clone();
            sockets.sessions = old.sessions.clone();
            if raw_udp(entry) {
                sockets.udp = old.udp.clone();
                sockets.udp_state = old.udp_state.clone();
            }
        };
        let mut reusable = HashMap::new();
        if let Some(previous) = previous
            && (ports.is_some() || !previous.extra.is_empty())
        {
            for worker in std::iter::once(previous).chain(&previous.extra) {
                reusable.insert(worker.addr, &worker.sockets);
            }
            if let Some(old) = address(entry).and_then(|addr| reusable.get(&addr)) {
                reuse(&mut sockets, old);
            } else if ports.is_some_and(|ports| ports.iter().any(|p| *p == previous.addr.port())) {
                sockets.sessions = previous.sockets.sessions.sibling();
            }
        }
        let Some(ports) = ports else {
            return Self::bind_one(entry, router, sockets).await;
        };
        let mut primary = Self::bind_one(entry, router.clone(), sockets).await?;
        let mut options = bind_options(entry);
        for port in ports {
            options["listen_port"] = port.clone();
            let mut other = Sockets {
                sessions: primary.sockets.sessions.sibling(),
                settings: primary.settings.clone(),
                ..Default::default()
            };
            if let Some(old) = address(&options).and_then(|addr| reusable.get(&addr)) {
                reuse(&mut other, old);
            }
            primary
                .extra
                .push(Self::bind_one(&options, router.clone(), other).await?);
        }
        Ok(primary)
    }

    async fn bind_one(
        entry: &Value,
        router: Arc<Router>,
        mut sockets: Sockets,
    ) -> anyhow::Result<Self> {
        macro_rules! listener {
            ($inbound:ident, $table:expr, $settings:expr, $quic:expr) => {
                Self {
                    addr: $inbound.local_addr()?,
                    extra: Vec::new(),
                    table: $table,
                    sockets,
                    settings: $settings,
                    quic: $quic,
                    serve: Box::pin($inbound.serve()),
                }
            };
        }
        if entry.get("listen_unix").is_some()
            && matches!(entry["type"].as_str(), Some("http" | "direct"))
        {
            let local = inbound::unix::Local::bind(entry, router, &mut sockets)?;
            return Ok(listener!(local, None, None, None));
        }
        Ok(match entry["type"].as_str() {
            Some("vless") => {
                let v = Vless::bind_with(entry, router, &mut sockets)?;
                listener!(
                    v,
                    Some(v.users()),
                    Some(v.settings.clone()),
                    v.shutdown_endpoint()
                )
            }
            Some("vmess") => {
                let v = Vmess::bind_with(entry, router, &mut sockets)?;
                listener!(
                    v,
                    Some(v.users()),
                    Some(v.settings.clone()),
                    v.shutdown_endpoint()
                )
            }
            Some("trojan") => {
                let t = Trojan::bind_with(entry, router, &mut sockets)?;
                listener!(
                    t,
                    Some(t.users()),
                    Some(t.settings.clone()),
                    t.shutdown_endpoint()
                )
            }
            Some("shadowsocks") => {
                let ss = Shadowsocks::bind_with(entry, router, &mut sockets)?;
                listener!(ss, Some(ss.users()), None, None)
            }
            Some("hysteria2") => {
                let hy = Hysteria2::bind_with(entry, router, &mut sockets)?;
                listener!(hy, Some(hy.users()), None, Some(hy.shutdown_endpoint()))
            }
            Some("tun") => {
                let tun = inbound::tun::Tun::bind(entry, router).await?;
                #[cfg(target_os = "linux")]
                {
                    sockets.tun = Arc::downgrade(&tun.async_fd);
                }
                listener!(tun, None, None, None)
            }
            Some("direct") => {
                let d = Direct::bind_with(entry, router, &mut sockets)?;
                listener!(d, None, None, None)
            }
            Some("wireguard") => {
                let wg = inbound::wireguard::WireGuard::bind_with(entry, router, &mut sockets)?;
                listener!(wg, None, None, None)
            }
            Some(kind @ ("mixed" | "http")) => {
                let flavor = if kind == "http" {
                    Flavor::Http
                } else {
                    Flavor::Mixed
                };
                let m = Mixed::bind_with(entry, router, flavor, &mut sockets)?;
                listener!(m, None, None, None)
            }
            _ => anyhow::bail!("unsupported managed listener"),
        })
    }

    pub fn start(self, index: usize, root: &Value) -> ManagedListener {
        self.start_with(index, root, None)
    }

    fn serve(self, entry: &Value) -> Running {
        self.sockets.set_realm_accepting(true);
        let task = serve_forever(
            entry["type"].as_str().unwrap(),
            entry["tag"].as_str().unwrap_or_default(),
            self.serve,
        );
        Running {
            addr: self.addr,
            extra: self
                .extra
                .into_iter()
                .map(|bound| bound.serve(entry))
                .collect(),
            task: Some(task),
            retired: Vec::new(),
            sockets: self.sockets,
            settings: self.settings,
            quic: self.quic,
        }
    }

    fn start_with(
        mut self,
        index: usize,
        root: &Value,
        slots: Option<HashMap<String, usize>>,
    ) -> ManagedListener {
        let mut listener = ManagedListener {
            index,
            table: self.table.take(),
            slots: HashMap::new(),
            running: self.serve(&root["inbounds"][index]),
        };
        if let Some(slots) = slots {
            listener.slots = slots;
        } else {
            listener.reindex(root, index);
        }
        listener
    }
}

// UDP peers keep sending packets to the original port. Refuse new flows
// there and release the socket as soon as the last session expires.
type Idle = Pin<Box<dyn Future<Output = ()> + Send>>;

struct Retired {
    addr: SocketAddr,
    settings: Value,
    stop: watch::Sender<bool>,
    task: JoinHandle<Option<(Running, Idle)>>,
}

impl Retired {
    fn new(mut old: Running, addr: SocketAddr, mut settings: Value, mut idle: Idle) -> Self {
        // The account table follows the listener tag, including all live revocations.
        settings.as_object_mut().unwrap().remove("users");
        settings["listen_port"] = addr.port().into();
        let (stop, mut shutdown) = watch::channel(false);
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = &mut idle => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Some((old, idle));
                    }
                }
            }
            drop(idle);
            old.abort();
            old.wait().await;
            None
        });
        Self {
            addr,
            settings,
            stop,
            task,
        }
    }

    async fn close(self) {
        drop(self.stop);
        let _ = self.task.await;
    }
}

pub(super) struct Running {
    addr: SocketAddr,
    extra: Vec<Running>,
    task: Option<JoinHandle<()>>,
    retired: Vec<Retired>,
    sockets: Sockets,
    settings: Option<watch::Sender<proxy::Settings>>,
    quic: Option<QuicEndpoint>,
}

impl Running {
    async fn update_quic_ports(&mut self, primary: SocketAddr, change: QuicPorts, old: &Value) {
        let mut workers = std::mem::take(&mut self.extra);
        workers.extend(change.added.into_iter().map(|b| b.serve(&change.options)));
        let mut retired = std::mem::take(&mut self.retired);
        retired.retain(|old| !old.task.is_finished());
        // The panel may promote a secondary port without moving any connections.
        if self.addr != primary {
            let worker = workers.iter_mut().find(|w| w.addr == primary).unwrap();
            std::mem::swap(self, worker);
        }
        let mut stopped = Vec::new();
        let mut i = 0;
        while i < workers.len() {
            let addr = workers[i].addr;
            if !change.removed.contains(&addr) {
                i += 1;
                continue;
            }
            let mut worker = workers.swap_remove(i);
            if let Some(idle) = worker.retire().await {
                retired.push(Retired::new(worker, addr, bind_options(old), idle));
            } else {
                worker.abort();
                stopped.push(worker);
            }
        }
        self.extra = workers;
        self.retired = retired;
        for mut worker in stopped {
            worker.wait().await;
        }
    }

    // Stop accepting new peers and keep only the sessions on the original port.
    async fn retire(&mut self) -> Option<Idle> {
        if !self.extra.is_empty() {
            return None;
        }
        if let Some((endpoint, _)) = &self.quic {
            if endpoint.open_connections() == 0 {
                return None;
            }
            endpoint.set_server_config(None);
            self.sockets.set_realm_accepting(false);
            let endpoint = endpoint.clone();
            return Some(Box::pin(async move { endpoint.wait_idle().await }));
        }
        let request = self.sockets.drain.take()?;
        let (released, ready) = oneshot::channel();
        let (idle, done) = oneshot::channel();
        request.send(inbound::udp::Drain { released, idle }).ok()?;
        ready.await.ok()?;
        Some(Box::pin(async move {
            let _ = done.await;
        }))
    }

    async fn restart(&mut self, entry: &Value, router: &Arc<Router>) -> anyhow::Result<()> {
        if self.task.as_ref().is_some_and(|task| !task.is_finished()) {
            return Ok(());
        }
        if let Some(quic) = self.quic.take() {
            quic.0
                .close(quinn::VarInt::from_u32(0), b"listener stopped");
            drain_quic(quic).await;
        }
        // Keep the live account channel, including revocations since the last profile.
        let sockets = Sockets {
            sessions: self.sockets.sessions.clone(),
            settings: self.settings.clone(),
            udp: self.sockets.udp.clone(),
            udp_state: self.sockets.udp_state.clone(),
            ..Default::default()
        };
        let mut options = bind_options(entry);
        options["listen_port"] = self.addr.port().into();
        let bound = Bound::bind_one(&options, router.clone(), sockets).await?;
        let mut next = bound.serve(entry);
        next.extra = std::mem::take(&mut self.extra);
        next.retired = std::mem::take(&mut self.retired);
        *self = next;
        Ok(())
    }

    async fn recover(&mut self, entry: &Value, router: &Arc<Router>) -> anyhow::Result<()> {
        if !self.stopped() {
            return Ok(());
        }
        let mut result = Ok(());
        for port in &mut self.extra {
            result = result.and(port.restart(entry, router).await);
        }
        result.and(self.restart(entry, router).await)
    }

    // Only an explicit release during a reload consumes the handle.
    pub fn rollback_failed(&self) -> bool {
        self.task.is_none()
    }

    pub fn stopped(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
            || self.extra.iter().any(Self::stopped)
    }

    pub fn abort(&self) {
        for port in &self.extra {
            port.abort();
        }
        if let Some((endpoint, _)) = &self.quic {
            self.sockets.set_realm_accepting(false);
            endpoint.close(quinn::VarInt::from_u32(0), b"configuration reload");
        }
        if let Some(task) = &self.task {
            task.abort();
        }
        for previous in &self.retired {
            previous.stop.send_replace(false);
        }
    }

    pub async fn wait(&mut self) {
        for port in &mut self.extra {
            port.wait_one().await;
        }
        self.wait_one().await;
    }

    async fn wait_one(&mut self) {
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        for previous in self.retired.drain(..) {
            previous.close().await;
        }
        self.sockets.udp_state = None;
        // A cancelled UDP reply task can briefly retain the last strong reference.
        if self.sockets.udp.strong_count() > 0 {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while self.sockets.udp.strong_count() > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await;
        }
        if let Some(quic) = self.quic.take() {
            drain_quic(quic).await;
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.abort();
    }
}

impl BoxInstance {
    pub async fn recover_listeners(&mut self) -> anyhow::Result<()> {
        let mut result = Ok(());
        for listener in &mut self.listeners {
            let entry = &self.root["inbounds"][listener.index];
            result = result.and(
                listener
                    .running
                    .recover(entry, &self.router)
                    .await
                    .map_err(|error| bind_error(&self.root, listener.index, error)),
            );
        }
        result
    }

    pub(super) async fn apply_config(
        &mut self,
        root: Value,
        force_restart: bool,
    ) -> anyhow::Result<()> {
        let plan =
            plan(&self.root, &root, &self.inbounds).context("inbounds: cannot reload in-place")?;
        let mut next = vec![None; self.inbounds.len()];
        let mut addresses = Vec::with_capacity(plan.len());
        let mut pending = Vec::new();
        let mut claimed_tcp = HashSet::new();
        let mut claimed_udp = HashSet::new();
        let mut claimed_unix = HashSet::new();
        let mut sources = vec![None; self.inbounds.len()];
        for (i, listener) in self.listeners.iter().enumerate() {
            sources[listener.index] = Some(i);
        }
        let mut release = HashMap::new();
        for (i, slot) in plan.iter().enumerate() {
            match *slot {
                Slot::Bind {
                    release: ref conflicts,
                    ..
                } => release.extend(conflicts.iter().map(|&old| (old, i))),
                Slot::Keep(old) | Slot::QuicPorts(old, _) => {
                    let running = &mut self.listeners[sources[old].unwrap()].running;
                    running
                        .recover(&self.root["inbounds"][old], &self.router)
                        .await
                        .map_err(|error| bind_error(&self.root, old, error))?;
                }
            }
        }
        let source = |j: usize| &self.listeners[sources[j].unwrap()].running.sockets;
        let retired: HashSet<_> = self
            .listeners
            .iter()
            .flat_map(|listener| listener.running.retired.iter().map(|old| old.addr.port()))
            .collect();
        let mut exclusive = Vec::new();
        let mut changes = HashMap::new();
        for (i, slot) in plan.iter().enumerate() {
            let entry = &root["inbounds"][i];
            let addr = match *slot {
                Slot::Keep(old) => {
                    if let Some(&other) = release.get(&old) {
                        anyhow::bail!("{}.port: conflicting listener", inbound_path(&root, other));
                    }
                    next[old] = Some(i);
                    self.inbounds[old].1
                }
                Slot::QuicPorts(old, addr) => {
                    if let Some(&other) = release.get(&old) {
                        anyhow::bail!("{}.port: conflicting listener", inbound_path(&root, other));
                    }
                    next[old] = Some(i);
                    let position = sources[old].unwrap();
                    let running = &self.listeners[position].running;
                    changes.insert(
                        i,
                        QuicPorts {
                            position,
                            options: bind_options(entry),
                            removed: std::iter::once(running)
                                .chain(&running.extra)
                                .map(|w| w.addr)
                                .collect(),
                            added: Vec::new(),
                        },
                    );
                    addr
                }
                Slot::Bind {
                    tcp,
                    udp,
                    owner,
                    addr,
                    release: ref conflicts,
                } => {
                    if let Some(old) = owner {
                        next[old] = Some(i);
                    }
                    let sockets = Sockets {
                        tcp: tcp.map(|j| source(j).tcp.clone()).unwrap_or_default(),
                        unix: tcp.map(|j| source(j).unix.clone()).unwrap_or_default(),
                        udp: udp.map(|j| source(j).udp.clone()).unwrap_or_default(),
                        sessions: owner
                            .map(|j| source(j).sessions.clone())
                            .unwrap_or_default(),
                        ..Default::default()
                    };
                    if !conflicts.is_empty()
                        || tcp.into_iter().chain(udp).any(|j| release.contains_key(&j))
                        || (networks(entry).1 && addr.is_some_and(|a| retired.contains(&a.port())))
                    {
                        exclusive.push((i, sockets, None));
                        addr.unwrap_or_else(|| self.inbounds[conflicts[0]].1)
                    } else {
                        let previous = owner
                            .filter(|&j| same_socket_options(&self.root["inbounds"][j], entry))
                            .map(|j| &self.listeners[sources[j].unwrap()].running);
                        let bound =
                            Bound::bind_group(entry, self.router.clone(), sockets, previous)
                                .await
                                .map_err(|error| bind_error(&root, i, error))?;
                        let addr = bound.addr;
                        pending.push((i, bound));
                        addr
                    }
                }
            };
            if let Some(name) = entry["listen_unix"].as_str() {
                anyhow::ensure!(
                    claimed_unix.insert(name),
                    "{}.listen: duplicate Unix socket",
                    inbound_path(&root, i)
                );
            } else if supports(entry) {
                let (tcp, udp) = networks(entry);
                let extra = entry["listen_ports"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| SocketAddr::new(addr.ip(), p.as_u64().unwrap() as u16));
                let mut change = changes.get_mut(&i);
                for addr in std::iter::once(addr).chain(extra) {
                    anyhow::ensure!(
                        (!tcp || claimed_tcp.insert(addr)) && (!udp || claimed_udp.insert(addr)),
                        "{}.port: duplicate listener address {addr}",
                        inbound_path(&root, i)
                    );
                    if let Some(change) = &mut change
                        && !change.removed.remove(&addr)
                    {
                        let running = &self.listeners[change.position].running;
                        let sockets = Sockets {
                            sessions: running.sockets.sessions.sibling(),
                            settings: running.settings.clone(),
                            ..Default::default()
                        };
                        exclusive.push((i, sockets, Some(addr)));
                    }
                }
            }
            addresses.push((entry["tag"].as_str().unwrap_or_default().to_owned(), addr));
        }

        let mut updates = Vec::new();
        let mut settings = Vec::new();
        let mut servers = Vec::new();
        for (i, listener) in self.listeners.iter().enumerate() {
            if let Some(index) = next[listener.index] {
                let entry = &root["inbounds"][index];
                let old = &self.root["inbounds"][listener.index];
                if let Some(table) = &listener.table
                    && (old.get("default_flow") != entry.get("default_flow")
                        || old.get("password") != entry.get("password")
                        || old.get("users") != entry.get("users"))
                {
                    updates.push((
                        i,
                        table.prepare(entry).with_context(|| {
                            format!("{}.settings.clients", inbound_path(&root, index))
                        })?,
                    ));
                }
                if matches!(plan[index], Slot::Bind { .. }) {
                    continue;
                }
                if let Some(sender) = &listener.running.settings
                    && (force_restart || !same_except(old, entry, "users"))
                {
                    let at = inbound_path(&root, index);
                    let previous = sender.borrow();
                    let config = proxy::Settings::build(
                        entry,
                        &at,
                        (!force_restart).then_some((old, &*previous)),
                    )
                    .with_context(|| format!("{at}.streamSettings"))?;
                    settings.push((sender.clone(), config));
                }
                if listener.running.quic.is_some()
                    && (force_restart
                        || old["tls"] != entry["tls"]
                        || old["quic_params"] != entry["quic_params"])
                {
                    let at = inbound_path(&root, index);
                    let config = ServerTls::quic_inbound(entry, &at)
                        .with_context(|| format!("{at}.streamSettings.tlsSettings"))?;
                    for worker in std::iter::once(&listener.running).chain(&listener.running.extra)
                    {
                        if let Some((endpoint, _)) = &worker.quic {
                            servers.push((
                                endpoint.clone(),
                                config.clone(),
                                worker.sockets.realm.clone(),
                            ));
                        }
                    }
                }
            }
        }
        let prepared = if force_restart || !same_except(&self.root, &root, "inbounds") {
            Some(self.prepare_router(&root).await?)
        } else {
            None
        };
        // A wildcard bind, new socket options or a TUN device can require
        // exclusive access. Interrupt only the conflicting accept loops, last.
        let mut paused = Vec::new();
        for old in release.into_keys() {
            let position = sources[old].unwrap();
            let running = &mut self.listeners[position].running;
            paused.push((position, running.sockets.sessions.tcp.upgrade()));
            let previous = std::mem::take(&mut running.retired);
            running.abort();
            running.wait().await;
            running.retired = previous;
        }
        let mut reclaimed = Vec::new();
        #[cfg(target_os = "linux")]
        let mut renamed = Vec::new();
        let result: anyhow::Result<()> = async {
            'bind: for (i, mut sockets, extra) in exclusive {
                let addr = extra.unwrap_or(addresses[i].1);
                let entry = if extra.is_some() {
                    let options = &mut changes.get_mut(&i).unwrap().options;
                    options["listen_port"] = addr.port().into();
                    &*options
                } else {
                    &root["inbounds"][i]
                };
                if networks(entry).1 && retired.contains(&addr.port()) {
                    for (position, listener) in self.listeners.iter_mut().enumerate() {
                        let previous = &mut listener.running.retired;
                        while let Some(j) = previous.iter().position(|old| overlaps(old.addr, addr))
                        {
                            let old = previous.swap_remove(j);
                            let resume = next[listener.index] == Some(i)
                                && same_listener(&old.settings, entry);
                            // A new handler may borrow a raw socket while its predecessor
                            // keeps serving the old flows until the entire update succeeds.
                            if old.addr != addr
                                || !(resume
                                    || (raw_udp(&old.settings)
                                        && raw_udp(entry)
                                        && same_socket_options(&old.settings, entry)))
                            {
                                old.close().await;
                                continue;
                            }
                            old.stop.send_replace(true);
                            let Some((running, idle)) = old.task.await? else {
                                continue;
                            };
                            let endpoint = running.quic.as_ref().map(|(ep, _)| ep.clone());
                            sockets.udp = running.sockets.udp.clone();
                            if resume {
                                sockets.udp_state = running.sockets.udp_state.clone();
                            }
                            let realm = running.sockets.realm.clone();
                            reclaimed.push((position, addr, old.settings, running, idle));
                            if let Some(endpoint) = endpoint {
                                servers.push((
                                    endpoint,
                                    ServerTls::quic_inbound(entry, &format!("inbounds[{i}]"))?,
                                    realm,
                                ));
                                continue 'bind;
                            }
                        }
                    }
                }
                let entry = fixed_port(entry, addr);
                let bound = Bound::bind(&entry, self.router.clone(), sockets)
                    .await
                    .map_err(|error| bind_error(&root, i, error))?;
                if extra.is_some() {
                    changes.get_mut(&i).unwrap().added.push(bound);
                } else {
                    addresses[i].1 = bound.addr;
                    pending.push((i, bound));
                }
            }
            // Renaming in place keeps the TUN queue and all live sessions.
            #[cfg(target_os = "linux")]
            for (i, slot) in plan.iter().enumerate() {
                let Slot::Keep(old) = *slot else { continue };
                let entry = &root["inbounds"][i];
                if entry["type"] == "tun" {
                    let before = device_name(&self.root["inbounds"][old]);
                    let after = device_name(entry);
                    if before != after {
                        let fd = self.listeners[sources[old].unwrap()]
                            .running
                            .sockets
                            .tun
                            .upgrade()
                            .context("TUN device closed")?;
                        inbound::tun::rename(&fd, after)
                            .with_context(|| format!("renaming {before} to {after}"))?;
                        renamed.push((fd, before.to_owned()));
                    }
                }
            }
            if let Some(prepared) = prepared {
                self.install_router(&root, prepared).await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            #[cfg(target_os = "linux")]
            for (fd, name) in renamed {
                if let Err(e) = inbound::tun::rename(&fd, &name) {
                    crate::logging::error(format_args!("restoring TUN {name}: {e}"));
                }
            }
            for (position, addr, settings, running, idle) in reclaimed {
                self.listeners[position]
                    .running
                    .retired
                    .push(Retired::new(running, addr, settings, idle));
            }
            for mut bound in pending
                .into_iter()
                .map(|(_, b)| b)
                .chain(changes.into_values().flat_map(|c| c.added))
            {
                drop(bound.serve);
                if let Some(endpoint) = bound.quic.take() {
                    drain_quic(endpoint).await;
                }
            }
            for (position, _connections) in paused {
                let listener = &mut self.listeners[position];
                let old = listener.index;
                let entry = fixed_port(&self.root["inbounds"][old], self.inbounds[old].1);
                let sockets = Sockets {
                    sessions: listener.running.sockets.sessions.clone(),
                    ..Default::default()
                };
                let bound = Bound::bind(&entry, self.router.clone(), sockets)
                    .await
                    .with_context(|| format!("restoring inbounds[{old}] after {error:#}"))?;
                let previous = std::mem::take(&mut listener.running.retired);
                *listener =
                    bound.start_with(old, &self.root, Some(std::mem::take(&mut listener.slots)));
                listener.running.retired = previous;
            }
            return Err(error);
        }
        crate::clash_state::policy::configure(&root);
        for (position, addr, _, mut running, _) in reclaimed {
            if running.quic.is_some() {
                let listener = &mut self.listeners[position];
                let index = listener.index;
                if next[index].is_some_and(|i| changes.contains_key(&i)) {
                    listener.running.extra.push(running);
                    continue;
                }
                let old_addr = self.inbounds[index].1;
                running.retired = std::mem::take(&mut listener.running.retired);
                let mut old = std::mem::replace(&mut listener.running, running);
                if let Some(idle) = old.retire().await {
                    listener.running.retired.push(Retired::new(
                        old,
                        old_addr,
                        self.root["inbounds"][index].take(),
                        idle,
                    ));
                } else {
                    old.abort();
                    old.wait().await;
                }
                self.inbounds[index].1 = addr;
            } else {
                // Only one receive loop may read the reused socket.
                running.sockets.udp = Default::default();
                running.abort();
                running.wait().await;
            }
        }
        for (i, update) in updates {
            let listener = &mut self.listeners[i];
            listener.reindex(&root, next[listener.index].unwrap());
            update();
        }
        for (sender, config) in settings {
            sender.send_replace(config);
        }
        for (endpoint, config, realm) in servers {
            endpoint.set_server_config(Some(config));
            if let Some(realm) = realm.upgrade() {
                realm.set_accepting(true);
            }
        }
        for (i, change) in changes {
            let listener = &mut self.listeners[change.position];
            listener
                .running
                .update_quic_ports(
                    addresses[i].1,
                    change,
                    &self.root["inbounds"][listener.index],
                )
                .await;
        }

        self.install_inbounds(root, addresses, next, pending).await;
        Ok(())
    }

    pub(super) async fn install_inbounds(
        &mut self,
        root: Value,
        addresses: Vec<(String, SocketAddr)>,
        next: Vec<Option<usize>>,
        pending: Vec<(usize, Bound)>,
    ) {
        let mut removed = Vec::new();
        let mut draining = Vec::new();
        let mut replacements = HashMap::with_capacity(pending.len());
        let mut shared_udp = HashSet::new();
        for (index, bound) in &pending {
            replacements.insert(*index, (None, Vec::new()));
            for worker in std::iter::once(bound).chain(&bound.extra) {
                if worker.sockets.udp.strong_count() > 0 {
                    shared_udp.insert(worker.sockets.udp.as_ptr().addr());
                }
            }
        }
        for mut listener in std::mem::take(&mut self.listeners) {
            if let Some(index) = next[listener.index] {
                let sessions = &listener.running.sockets.sessions;
                if let Some(timeout) = &sessions.hy2_timeout {
                    timeout.store(
                        Hysteria2::udp_timeout_secs(&root["inbounds"][index]),
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
                if let Some(uot) = &sessions.uot {
                    let enabled = root["inbounds"][index]["uot"] == true;
                    if *uot.borrow() != enabled {
                        uot.send_replace(enabled);
                    }
                }
                let Some((slots, retired)) = replacements.get_mut(&index) else {
                    listener.index = index;
                    self.listeners.push(listener);
                    continue;
                };
                // Keep the account index by tag, even on a socket swap.
                *slots = Some(listener.slots);
                *retired = std::mem::take(&mut listener.running.retired);
                retired.retain(|old| !old.task.is_finished());
                let addr = self.inbounds[listener.index].1;
                if !shared_udp.contains(&listener.running.sockets.udp.as_ptr().addr())
                    && let Some(idle) = listener.running.retire().await
                {
                    retired.push(Retired::new(
                        listener.running,
                        addr,
                        self.root["inbounds"][listener.index].take(),
                        idle,
                    ));
                    continue;
                }
            }
            listener.running.abort();
            if listener.running.quic.is_some() {
                draining.push(listener.running);
                continue;
            }
            let running = &mut listener.running;
            for worker in std::iter::once(&mut running.sockets)
                .chain(running.extra.iter_mut().map(|worker| &mut worker.sockets))
            {
                if shared_udp.contains(&worker.udp.as_ptr().addr()) {
                    worker.udp = Default::default();
                }
            }
            removed.push(listener.running);
        }
        // An aborted accept can still be polling on another worker. Join it
        // before installing the new handler on a shared TCP or UDP socket.
        for mut running in removed {
            running.wait().await;
        }
        for (index, bound) in pending {
            let (slots, retired) = replacements.remove(&index).unwrap();
            let mut listener = bound.start_with(index, &root, slots);
            listener.running.retired = retired;
            self.listeners.push(listener);
        }
        self.root = root;
        self.inbounds = addresses;
        for mut running in draining {
            running.wait().await;
        }
    }
}
