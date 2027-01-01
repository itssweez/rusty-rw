pub const VERSION: &str = env!("CARGO_PKG_VERSION");

mod blake3;
pub mod clash_state;
pub mod dns;
pub(crate) use core_tls::fastchacha;
pub(crate) use core_tls::fastgcm;
mod finalmask;
pub mod hardware;
pub mod http_client;
pub mod inbound;
mod kcp;
pub mod logging;
mod managed;
pub mod outbound;
pub mod panel;
pub mod route;
pub mod tls_client;
pub mod tls_utls;
mod user_patch;
pub use user_patch::UserChange;
pub mod ws;

use std::net::SocketAddr;
use std::sync::{Arc, Weak};

/// rx/tx buffer of one smoltcp TCP socket in the userspace stacks (tun,
/// wireguard, masque).
///
/// The buffer size is the TCP window smoltcp can advertise: 64 KiB caps a
/// single stream at `64 KiB / RTT` (~120 Mbit/s at 4 ms) and pins the
/// window scale factor at 0. 256 KiB scales to ~500 Mbit/s at the same RTT.
/// Rounded up to a power of two so the scale factor is exact. `TACHYON_SMOL_TCP_BUF`
/// overrides it in KiB — every socket pays rx+tx eagerly, so a 64 MiB router
/// with hundreds of concurrent flows may want to dial it down.
pub(crate) fn smol_tcp_buf() -> usize {
    hardware::HardwareProfile::detect().smol_tcp_buf
}

use anyhow::Context;
use serde_json::Value;
use tokio::task::JoinHandle;

use crate::route::Router;

type QuicEndpoint = (quinn::Endpoint, Weak<dyn quinn::AsyncUdpSocket>);

/// A started box instance: running inbound listeners plus their tasks.
pub struct BoxInstance {
    listeners: Vec<user_patch::ManagedListener>,
    root: Value,
    router: Arc<Router>,
    tasks: Vec<JoinHandle<()>>,
    recheck: Option<JoinHandle<()>>,
    inbounds: Vec<(String, SocketAddr)>,
    dns: Option<Arc<dns::DnsService>>,
}

#[derive(Default)]
struct TaskGuard(Vec<JoinHandle<()>>);

impl TaskGuard {
    fn push(&mut self, task: JoinHandle<()>) {
        self.0.push(task);
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Spawn a listener and say so if it ever comes back on its own.
///
/// `serve` runs until the box shuts down. If it returns sooner, a port has
/// gone quiet while the process still reports `running` — issue #5's exact
/// symptom — and nothing else in the box would ever print a line about it.
fn serve_forever(
    kind: &str,
    tag: &str,
    serve: impl std::future::Future<Output = ()> + Send + 'static,
) -> JoinHandle<()> {
    let label = if tag.is_empty() {
        kind.to_string()
    } else {
        format!("{kind}[{tag}]")
    };
    tokio::spawn(async move {
        serve.await;
        logging::error(format_args!("inbound {label}: listener stopped"));
    })
}

struct PreparedRouter {
    inner: route::RouterInner,
    dns: Option<Arc<dns::DnsService>>,
}

impl BoxInstance {
    /// Local addresses of all started inbounds.
    pub fn inbound_addrs(&self) -> &[(String, SocketAddr)] {
        &self.inbounds
    }

    /// The configured dns service (`None` without a `dns` section).
    pub fn dns(&self) -> Option<Arc<dns::DnsService>> {
        self.dns.clone()
    }

    /// Running router instance.
    pub fn router(&self) -> Arc<Router> {
        Arc::clone(&self.router)
    }

    /// Perform in-place hot reload without stopping inbounds or dropping connections.
    pub async fn reload_in_place(&mut self, new_root: &Value) -> anyhow::Result<()> {
        self.apply_config(new_root.clone(), false).await
    }

    pub async fn set_torrent(&mut self, settings: Value) -> anyhow::Result<()> {
        panel::torrent(&settings)?;
        self.replace_node_field("torrent", settings).await
    }

    pub async fn set_geodata(&mut self, paths: Value) -> anyhow::Result<()> {
        self.replace_node_field("geodata", paths).await
    }

    async fn replace_node_field(&mut self, field: &str, settings: Value) -> anyhow::Result<()> {
        anyhow::ensure!(self.root["_node"].is_object(), "not managed");
        if self.root["_node"][field] == settings {
            return Ok(());
        }
        // Reload only the routing state. Keep every listener and user table.
        let mut root = std::mem::take(&mut self.root);
        let old = std::mem::replace(&mut root["_node"][field], settings);
        let result = async {
            let prepared = self.prepare_router(&root).await?;
            self.install_router(&root, prepared).await
        }
        .await;
        if result.is_err() {
            root["_node"][field] = old;
        }
        self.root = root;
        if result.is_ok() {
            self.recheck_routes();
        }
        result
    }

    // DNS for established flows must never delay a revoke in the control queue.
    fn recheck_routes(&mut self) {
        if let Some(task) = self.recheck.take() {
            task.abort();
        }
        self.recheck = Some(tokio::spawn(self.router.recheck_routes()));
    }

    async fn prepare_router(&self, root: &Value) -> anyhow::Result<PreparedRouter> {
        let inner = Router::build_inner(root)?;
        let dns = dns::DnsService::build_with_registry(root, inner.rule_sets()).context("dns")?;

        // Both embedded and supervised panel profiles fetch through the live router.
        if root.get("_node").is_some() {
            inner
                .rule_sets()
                .remotes
                .start_all_with(&self.router, false)
                .await
                .context("geodata")?;
            inner.start_endpoints().await.context("outbounds")?;
        }
        Ok(PreparedRouter { inner, dns })
    }

    async fn install_router(&mut self, root: &Value, next: PreparedRouter) -> anyhow::Result<()> {
        if let Some(service) = &next.dns {
            if let Some(old) = &self.dns {
                service.migrate_from(old);
            }
            service.set_router(Arc::clone(&self.router));
        }
        self.router.apply_inner(next.inner).await?;
        dns::set_service(next.dns.clone());
        self.dns = next.dns;
        let sets = self.router.rule_sets();
        if root.get("_node").is_some() {
            sets.remotes.spawn_updaters(Arc::clone(&self.router));
        } else {
            sets.start_remote(&self.router).await?;
            self.router.start_endpoints().await?;
        }

        logging::configure(&root["log"]);
        Ok(())
    }

    /// Abort all listeners and connection tasks.
    pub fn shutdown(&self) {
        if let Some(task) = &self.recheck {
            task.abort();
        }
        self.abort_listeners();
        for task in self.router.take_probe_tasks() {
            task.abort();
        }
    }

    fn abort_listeners(&self) {
        for listener in &self.listeners {
            listener.running.abort();
        }
        for task in &self.tasks {
            task.abort();
        }
    }

    /// Abort them all, then wait for each to actually stop.
    ///
    /// The waiting is the point: an aborted task that has not run its `drop`
    /// yet still holds its sockets, and the next `bind` gets `EADDRINUSE` —
    /// the reload failure reported in issue #5.
    pub async fn shutdown_wait(&mut self) {
        self.shutdown();
        if let Some(task) = self.recheck.take() {
            let _ = task.await;
        }
        for mut listener in self.listeners.drain(..) {
            listener.running.wait().await;
        }
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

async fn drain_quic((endpoint, socket): QuicEndpoint) {
    // QUIC connections retain the listening socket after the accept
    // task is aborted. Drain them before trying to bind that port again.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), endpoint.wait_idle()).await;
    drop(endpoint);
    // wait_idle tracks protocol state, not the driver's socket lifetime.
    // A weak reference observes the actual socket without retaining it.
    let released = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while socket.strong_count() != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    if released.is_err() {
        logging::warn(format_args!("QUIC socket did not release during shutdown"));
    }
}

impl Drop for BoxInstance {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// Compare route inputs without walking the account tables. Moving an ingress
// alone matters only when a rule matches the local port.
fn same_routes(a: &Value, b: &Value) -> bool {
    if [
        "routing",
        "dns",
        "fakeDns",
        "fakedns",
        "reverse",
        "observatory",
        "burstObservatory",
        "geodata",
        "outbounds",
    ]
    .iter()
    .any(|key| a.get(*key) != b.get(*key))
        || a["_node"]["geodata"] != b["_node"]["geodata"]
        || a["_node"]["listeners"] != b["_node"]["listeners"]
    {
        return false;
    }
    let local_port = a["routing"]["rules"]
        .as_array()
        .is_some_and(|rules| rules.iter().any(|rule| rule.get("localPort").is_some()));
    let old = a["inbounds"].as_array().unwrap();
    let new = b["inbounds"].as_array().unwrap();
    old.len() == new.len()
        && old.iter().zip(new).all(|(left, right)| {
            left["tag"] == right["tag"]
                && left["type"] == right["type"]
                && (!local_port
                    || (left["listen_port"] == right["listen_port"]
                        && left["listen_ports"] == right["listen_ports"]))
        })
}

#[derive(Clone, Copy, PartialEq)]
pub enum ApplyMode {
    Compare,
    Changed,
    Force,
}

/// Apply an owned Remnawave profile in-process.
pub async fn apply_profile(
    active: &mut Option<BoxInstance>,
    profile: Value,
    mode: ApplyMode,
) -> anyhow::Result<()> {
    apply_prepared(active, panel::for_check(profile)?, mode).await
}

pub async fn apply_prepared(
    active: &mut Option<BoxInstance>,
    root: Value,
    mode: ApplyMode,
) -> anyhow::Result<()> {
    let Some(instance) = active else {
        *active = Some(start_owned(root).await?);
        return Ok(());
    };
    if mode == ApplyMode::Compare && instance.root == root {
        return instance.recover_listeners().await;
    }
    let recheck = !same_routes(&instance.root, &root);
    let previous = instance.router.inner();
    // A forced reload can replace the router even when the rules compare equal.
    let pending = instance
        .recheck
        .as_ref()
        .is_some_and(|task| !task.is_finished());
    let result = instance.apply_config(root, mode == ApplyMode::Force).await;
    if result.is_ok() {
        if recheck || (pending && !Arc::ptr_eq(&previous, &instance.router.inner())) {
            instance.recheck_routes();
        }
    } else if !Arc::ptr_eq(&previous, &instance.router.inner())
        || instance
            .listeners
            .iter()
            .any(|l| l.running.rollback_failed())
    {
        // A failed rollback must not leave a partially changed service online.
        instance.shutdown_wait().await;
        *active = None;
        dns::set_service(None);
    }
    result
}

/// Build and start the data plane from a parsed configuration document.
pub async fn start(root: &Value) -> anyhow::Result<BoxInstance> {
    start_owned(root.clone()).await
}

async fn start_owned(root: Value) -> anyhow::Result<BoxInstance> {
    core_tls::install_default_provider();
    // Drop aborts the router's probes and bridges even on a failed or cancelled start.
    let mut instance = BoxInstance {
        listeners: Vec::new(),
        router: Router::new(&root)?,
        root,
        tasks: Vec::new(),
        recheck: None,
        inbounds: Vec::new(),
        dns: None,
    };
    let root = &instance.root;
    let router = &instance.router;
    // remote rule sets fetch before the instance is up: a failed first fetch
    // aborts the start, exactly like `RemoteRuleSet.StartContext`
    let sets = router.rule_sets();
    if root.get("_node").is_some() {
        sets.remotes
            .start_all_with(router, false)
            .await
            .context("geodata")?;
    } else {
        sets.remotes.start_all(router).await?;
    }
    router.start_endpoints().await.context("outbounds")?;
    let dns_service =
        dns::DnsService::build_with_registry(root, &router.rule_sets()).context("dns section")?;
    if let Some(service) = &dns_service {
        // `dns.server.detour` dials through the outbounds
        service.set_router(Arc::clone(router));
    }
    instance.dns = dns_service;
    let empty = Vec::new();
    let list = root
        .get("inbounds")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let mut pending = Vec::with_capacity(list.len());
    for (i, obj) in list.iter().enumerate() {
        obj.get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("inbounds[{i}]: missing type"))?;
        let tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let bound = managed::Bound::bind(obj, Arc::clone(router), Default::default())
            .await
            .map_err(|error| managed::bind_error(root, i, error))?;
        instance.inbounds.push((tag, bound.addr));
        pending.push(bound);
    }

    // Do not admit clients on an early port if a later bind fails.
    logging::configure(&root["log"]);
    sets.remotes.spawn_updaters(Arc::clone(router));
    dns::set_service(instance.dns.clone());
    clash_state::policy::configure(root);
    for (i, bound) in pending.into_iter().enumerate() {
        instance.listeners.push(bound.start(i, root));
    }

    {
        static LOGGED_HW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !LOGGED_HW.swap(true, std::sync::atomic::Ordering::Relaxed) {
            let hw = hardware::HardwareProfile::detect();
            logging::info(format_args!(
                "hardware profile: {} (RAM {} MiB, {} workers, relay buf {} KiB, h2 window {} KiB)",
                hw.mem_tier.as_str(),
                hw.total_ram_mb,
                hw.workers,
                hw.relay_buf_size / 1024,
                hw.h2_stream_window / 1024,
            ));
        }
    }

    #[cfg(target_os = "linux")]
    instance.tasks.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            hardware::refresh_memory_pressure();
        }
    }));

    if root.get("_node").is_some() {
        instance.tasks.push(tokio::spawn(clash_state::run_clock()));
    }
    Ok(instance)
}

pub fn can_reload_in_place(old_root: &Value, new_root: &Value) -> bool {
    managed::plan(old_root, new_root, &[]).is_some()
}

fn same_except(a: &Value, b: &Value, key: &str) -> bool {
    same_except_keys(a, b, &[key])
}

fn same_except_keys(a: &Value, b: &Value, keys: &[&str]) -> bool {
    let (Some(a), Some(b)) = (a.as_object(), b.as_object()) else {
        return false;
    };
    a.iter()
        .all(|(k, v)| keys.contains(&k.as_str()) || b.get(k) == Some(v))
        && b.keys()
            .all(|k| keys.contains(&k.as_str()) || a.contains_key(k))
}
