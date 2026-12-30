//! Live sessions, node traffic accounting and Torrent Blocker events.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use portable_atomic::AtomicU64;
use serde::Serialize;
use serde_json::{Value, json};

use tokio::sync::Notify;

use crate::route::ConnContext;

pub(crate) mod journal;
pub(crate) mod policy;
pub use journal::{Group, commit, import_traffic, open_traffic, snapshot};
use policy::{Disabled, Policy};

/// Routing metadata for one relayed connection.
#[derive(Clone, Debug)]
pub struct ConnMeta {
    /// Routing inputs retained for accounting and route checks, without payload bytes.
    pub context: Option<Arc<ConnContext>>,
    /// Actual endpoint for Freedom policy rechecks on named destinations.
    pub peer: Option<std::net::SocketAddr>,
    pub chains: Vec<String>,
    pub balanced: bool,
}

impl ConnMeta {
    fn exit(&self) -> Option<&str> {
        // Only a balancer precedes its exit. A detour follows it.
        self.chains
            .get(usize::from(self.balanced))
            .map(String::as_str)
    }

    fn user(&self) -> Option<&str> {
        self.context
            .as_ref()?
            .auth_user
            .as_deref()
            .filter(|s| !s.is_empty())
    }

    fn matches_source(&self, ips: &HashSet<IpAddr>) -> bool {
        self.context
            .as_ref()
            .is_some_and(|ctx| ips.contains(&ctx.source.ip().to_canonical()))
    }
}

pub(crate) struct Shared {
    journal: journal::Writer,
    pub(crate) id: u64,
    pub(crate) meta: ConnMeta,
    last_seen_ms: AtomicU64,
    signal: CloseSignal,
    udp_cleanup: Option<Arc<Notify>>,
}

/// Cloneable close signal: the relay loop waits on it, the controller sets it.
#[derive(Clone, Default)]
pub struct CloseSignal(Arc<CloseState>);

#[derive(Default)]
struct CloseState {
    closed: AtomicBool,
    notify: Notify,
}

impl CloseSignal {
    pub(crate) fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::Acquire)
    }

    fn close(&self) {
        self.0.closed.store(true, Ordering::Release);
        self.0.notify.notify_waiters();
    }

    /// Resolves once the connection was closed through the API.
    pub async fn wait(&self) {
        // Register before checking so notify_waiters cannot fall between them.
        let notified = self.0.notify.notified();
        if !self.is_closed() {
            notified.await;
        }
    }
}

fn trigger(entry: &Shared) {
    entry.signal.close();
    if let Some(cleanup) = &entry.udp_cleanup {
        cleanup.notify_one();
    }
}

#[derive(Default, Serialize)]
pub struct Counter {
    pub up: u64,
    pub down: u64,
}

impl Counter {
    fn add(&mut self, up: u64, down: u64) {
        self.up += up;
        self.down += down;
    }
}

#[derive(Default, Serialize)]
pub struct Stats {
    #[serde(skip_serializing_if = "Option::is_none")]
    batch: Option<String>,
    replayed: bool,
    total: Counter,
    pub inbounds: HashMap<String, Counter>,
    pub outbounds: HashMap<String, Counter>,
    pub users: HashMap<String, Counter>,
}

struct Live {
    disabled: Disabled,
    shared: Arc<Shared>,
}

struct Carrier {
    source: IpAddr,
    signal: CloseSignal,
}

#[derive(Default)]
struct Registry {
    policy: Policy,
    live: HashMap<u64, Live>,
    by_user: HashMap<String, HashSet<u64>>,
    carriers: HashMap<Arc<str>, HashMap<u64, Carrier>>,
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// Read time once for all relays. No clock calls or locks in the packet path.
static CLOCK_MS: AtomicU64 = AtomicU64::new(0);

pub(crate) async fn run_clock() {
    let start = Instant::now();
    let epoch = unix_ms();
    loop {
        CLOCK_MS.store(
            epoch + start.elapsed().as_millis() as u64,
            Ordering::Relaxed,
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Registry::default()))
}

pub fn stats(reset: bool, ack: Option<&str>) -> Stats {
    journal::poll(reset, ack)
}

pub type LastSeen = BTreeMap<IpAddr, u64>;

fn see(ips: &mut LastSeen, session: &Shared) {
    let source = session.meta.context.as_ref().unwrap().source;
    let timestamp = session.last_seen_ms.load(Ordering::Relaxed);
    ips.entry(source.ip().to_canonical())
        .and_modify(|previous| *previous = (*previous).max(timestamp))
        .or_insert(timestamp);
}

pub fn user_activity(user: &str, ips: bool) -> (usize, Option<LastSeen>) {
    let sessions: Vec<_> = {
        let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        let Some(ids) = guard.by_user.get(user) else {
            return (0, None);
        };
        if !ips {
            return (guard.policy.active(ids, &guard.live), None);
        }
        ids.iter()
            .map(|id| &guard.live[id])
            .filter(|session| !session.disabled.online)
            .map(|live| Arc::clone(&live.shared))
            .collect()
    };
    let mut last_seen = LastSeen::new();
    for session in &sessions {
        see(&mut last_seen, session);
    }
    (sessions.len(), Some(last_seen))
}

// Standalone core API.
pub fn user_stats(user: &str, ips: bool) -> Value {
    let (active, seen) = user_activity(user, ips);
    match seen {
        Some(ips) => json!({"active": active, "last_seen_ms": ips}),
        None => json!({"active": active}),
    }
}

// Only a panel request for all IPs needs to scan the live registry.
pub fn user_ips() -> HashMap<String, LastSeen> {
    let sessions: Vec<_> = {
        let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .live
            .values()
            .filter(|live| !live.disabled.online && live.shared.meta.user().is_some())
            .map(|live| Arc::clone(&live.shared))
            .collect()
    };
    let mut users = HashMap::new();
    for session in sessions {
        let user = session.meta.user().unwrap();
        let ips = match users.get_mut(user) {
            Some(ips) => ips,
            None => users.entry(user.to_owned()).or_default(),
        };
        see(ips, &session);
    }
    users
}

pub const FLIGHT_LIMIT: usize = 1024;

#[derive(Serialize)]
pub struct Flight {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub network: &'static str,
    pub source: std::net::SocketAddr,
    pub destination: String,
    pub inbound: Option<String>,
    pub auth_user: String,
    pub outbound: String,
    blocked: bool,
}

fn recorder() -> &'static Mutex<VecDeque<Flight>> {
    static RECORDER: OnceLock<Mutex<VecDeque<Flight>>> = OnceLock::new();
    RECORDER.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn report_tag(ctx: Option<&ConnContext>, outbound: &str) -> String {
    if ctx.is_some_and(|ctx| ctx.watched) {
        format!("{}{outbound}", crate::route::panel::WATCH)
    } else {
        outbound.to_owned()
    }
}

fn record(ctx: &ConnContext, outbound: &str, blocked: bool) {
    // Retain only events selected by the node's Torrent Blocker rules.
    if outbound != "RW_TB_OUTBOUND_BLOCK" && !ctx.watched {
        return;
    }
    let Some(user) = ctx.auth_user.as_ref().filter(|s| !s.is_empty()) else {
        return;
    };
    let mut records = recorder().lock().unwrap_or_else(|e| e.into_inner());
    if records.len() == FLIGHT_LIMIT {
        records.pop_front();
    }
    let seq = records.back().map_or(1, |r| r.seq + 1);
    records.push_back(Flight {
        seq,
        timestamp_ms: unix_ms(),
        network: ctx.network,
        source: std::net::SocketAddr::new(ctx.source.ip().to_canonical(), ctx.source.port()),
        destination: ctx.destination.to_string(),
        inbound: ctx.inbound.clone(),
        auth_user: user.clone(),
        outbound: report_tag(Some(ctx), outbound),
        blocked,
    });
}

pub fn record_blocked(ctx: &ConnContext, outbound: &str) {
    record(ctx, outbound, true);
}

/// Rusty's sole Flight consumer takes ownership instead of polling the legacy API.
pub fn take_flights() -> VecDeque<Flight> {
    std::mem::take(&mut *recorder().lock().unwrap_or_else(|e| e.into_inner()))
}

pub fn flight(
    stream: Option<&str>,
    after: u64,
    outbound: Option<&str>,
    limit: usize,
    include_blocked: bool,
) -> Value {
    // A restarted core has an independent sequence, even if its PID was reused.
    static STREAM: OnceLock<String> = OnceLock::new();
    let id = STREAM.get_or_init(|| format!("{}-{}", std::process::id(), unix_ms()));
    let records = recorder().lock().unwrap_or_else(|e| e.into_inner());
    let latest = records.back().map_or(0, |r| r.seq);
    let expired = latest - records.len() as u64;
    let after = if stream == Some(id.as_str()) {
        after.min(latest)
    } else {
        0
    };
    let limit = limit.clamp(1, FLIGHT_LIMIT);
    let entries: Vec<_> = records
        .iter()
        .skip(after.saturating_sub(expired) as usize)
        .filter(|r| (include_blocked || !r.blocked) && outbound.is_none_or(|tag| tag == r.outbound))
        .take(limit)
        .collect();
    let next = if entries.len() == limit {
        entries[limit - 1].seq
    } else {
        latest
    };
    json!({
        "stream": id,
        "missed": expired.saturating_sub(after),
        "next": next,
        "latest": latest,
        "entries": entries,
    })
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

// UDP-over-stream and mux can open fresh flows without another login. Only an
// explicit kick targets the carrier, not accounting or per-flow route checks.
pub(crate) struct KickGuard {
    user: Arc<str>,
    id: u64,
    pub signal: CloseSignal,
}

impl Drop for KickGuard {
    fn drop(&mut self) {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(carriers) = guard.carriers.get_mut(&self.user) {
            carriers.remove(&self.id);
            if carriers.is_empty() {
                guard.carriers.remove(&self.user);
            }
        }
    }
}

pub(crate) fn watch_kick(user: &str, source: IpAddr) -> KickGuard {
    let user: Arc<str> = user.into();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let signal = CloseSignal::default();
    let carrier = Carrier {
        source: source.to_canonical(),
        signal: signal.clone(),
    };
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .carriers
        .entry(user.clone())
        .or_default()
        .insert(id, carrier);
    KickGuard { user, id, signal }
}

pub(crate) async fn carrier_kicked(user: &str, source: IpAddr) {
    watch_kick(user, source).signal.wait().await;
}

/// Handle held by the relay loop; dropping it removes the entry.
pub struct ConnHandle {
    pub(crate) limits: policy::Limits,
    shared: Arc<Shared>,
}

impl ConnHandle {
    pub fn open(meta: ConnMeta) -> Self {
        Self::open_with_cleanup(meta, None, false)
    }

    pub(crate) fn open_with_cleanup(
        meta: ConnMeta,
        udp_cleanup: Option<Arc<Notify>>,
        blocked: bool,
    ) -> Self {
        if let (Some(ctx), Some(tag)) = (&meta.context, meta.exit()) {
            record(ctx, tag, false);
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let shared = Arc::new(Shared {
            journal: journal::attach(&meta, blocked),
            id,
            meta,
            last_seen_ms: AtomicU64::new(unix_ms()),
            signal: CloseSignal::default(),
            udp_cleanup,
        });
        let mut limits = policy::Limits::default();
        if let Ok(mut guard) = registry().lock() {
            if let Some(user) = shared.meta.user() {
                if let Some(ids) = guard.by_user.get_mut(user) {
                    ids.insert(id);
                } else {
                    guard.by_user.insert(user.to_owned(), HashSet::from([id]));
                }
            }
            let level = guard.policy.level(&shared.meta);
            let disabled = level.disabled;
            limits = level.limits;
            shared.journal.configure(disabled);
            guard.live.insert(
                id,
                Live {
                    disabled,
                    shared: Arc::clone(&shared),
                },
            );
        }
        Self { shared, limits }
    }

    pub fn id(&self) -> u64 {
        self.shared.id
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.shared.signal.is_closed()
    }

    pub(crate) async fn inactive(&self, seconds: u32) {
        if seconds == 0 {
            return;
        }
        loop {
            let last = self.shared.last_seen_ms.load(Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(seconds.into())).await;
            if last == self.shared.last_seen_ms.load(Ordering::Relaxed) {
                return;
            }
        }
    }

    pub(crate) async fn wait_closed(&self) {
        self.shared.signal.wait().await;
    }

    /// Close signal for `select!` in the relay loop.
    pub fn close_signal(&self) -> CloseSignal {
        self.shared.signal.clone()
    }

    fn add(&self, down: bool, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let now = CLOCK_MS.load(Ordering::Relaxed);
        if now > self.shared.last_seen_ms.load(Ordering::Relaxed) {
            self.shared.last_seen_ms.fetch_max(now, Ordering::Relaxed);
        }
        self.shared.journal.add(down, bytes);
    }

    pub fn add_upload(&self, bytes: u64) {
        self.add(false, bytes);
    }

    pub fn add_download(&self, bytes: u64) {
        self.add(true, bytes);
    }
}

impl Drop for ConnHandle {
    fn drop(&mut self) {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        guard.live.remove(&self.shared.id);
        if let Some(user) = self.shared.meta.user()
            && let Some(ids) = guard.by_user.get_mut(user)
        {
            ids.remove(&self.shared.id);
            if ids.is_empty() {
                guard.by_user.remove(user);
            }
        }
    }
}

// Hold the registry only while collecting references, never while rendering or routing.
pub(crate) fn sessions() -> Vec<Arc<Shared>> {
    registry()
        .lock()
        .map(|guard| guard.live.values().map(|v| Arc::clone(&v.shared)).collect())
        .unwrap_or_default()
}

fn session(id: u64) -> Option<Arc<Shared>> {
    let guard = registry().lock().ok()?;
    guard.live.get(&id).map(|v| Arc::clone(&v.shared))
}

/// Close a session if it is still registered.
pub fn close(id: u64) -> bool {
    let entry = session(id);
    match entry {
        Some(entry) => {
            trigger(&entry);
            true
        }
        None => false,
    }
}

impl Registry {
    fn matching(&self, matches: impl Fn(&ConnMeta) -> bool) -> Vec<Arc<Shared>> {
        self.live
            .values()
            .filter(|v| matches(&v.shared.meta))
            .map(|v| Arc::clone(&v.shared))
            .collect()
    }
}

fn close_entries(entries: Vec<Arc<Shared>>) -> usize {
    for entry in &entries {
        trigger(entry);
    }
    entries.len()
}

/// Close all live connections whose chain/route matches `tag`.
pub fn close_by_tag(tag: &str) -> usize {
    if tag.is_empty() {
        return 0;
    }
    let entries = registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .matching(|meta| meta.chains.iter().any(|c| c == tag));
    close_entries(entries)
}

pub fn kick(user: &str) -> usize {
    kick_users(&HashSet::from([user.to_owned()]), &[])
}

pub fn kick_users(users: &HashSet<String>, exclude_ips: &[IpAddr]) -> usize {
    if users.is_empty() {
        return 0;
    }
    let exclude_ips: HashSet<_> = exclude_ips.iter().map(IpAddr::to_canonical).collect();
    let entries = {
        let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        for carriers in users
            .iter()
            .filter_map(|user| guard.carriers.get(user.as_str()))
        {
            for carrier in carriers.values() {
                if !exclude_ips.contains(&carrier.source) {
                    carrier.signal.close();
                }
            }
        }
        users
            .iter()
            .filter_map(|user| guard.by_user.get(user))
            .flatten()
            .map(|id| &guard.live[id].shared)
            .filter(|entry| exclude_ips.is_empty() || !entry.meta.matches_source(&exclude_ips))
            .cloned()
            .collect()
    };
    close_entries(entries)
}

pub fn kick_ips(ips: &HashSet<IpAddr>) -> usize {
    if ips.is_empty() {
        return 0;
    }
    let ips: HashSet<_> = ips.iter().map(IpAddr::to_canonical).collect();
    let entries = {
        let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        for carrier in guard.carriers.values().flat_map(HashMap::values) {
            if ips.contains(&carrier.source) {
                carrier.signal.close();
            }
        }
        guard.matching(|meta| meta.matches_source(&ips))
    };
    close_entries(entries)
}
