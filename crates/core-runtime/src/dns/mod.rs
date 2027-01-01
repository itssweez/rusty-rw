//! DNS service: `dns` section runtime — server transports, rule walk,
//! response cache, fakeip pools and hostname resolution for outbounds.
//!
//! Absent `dns` section = system mode (`resolve` falls back to the OS
//! resolver through [`connect_tcp`]).

mod cache;
pub mod codec;
pub mod group;
pub mod mdns;
mod outbound;
pub(crate) mod panel;
mod rules;
pub mod transport;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use hickory_proto::rr::{RData, RecordType};
use serde_json::Value;

pub use rules::{Action, QueryMeta, RejectMethod, Rule, WalkOptions};
pub use transport::{FakeIpStore, Kind, ServerConfig};

use cache::{Cache, CacheHit, CacheKey};
use codec::QueryInfo;

const DEFAULT_CACHE_CAPACITY: usize = 1024;
// Excess parallel misses still race, but cannot outlive the winning answer.
static PARALLEL_FILLS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(DEFAULT_CACHE_CAPACITY);
const DEFAULT_OPTIMISTIC_TIMEOUT: Duration = Duration::from_secs(3 * 24 * 3600);
/// `dns.reverse_mapping` cache, same size as the reference's LRU.
const REVERSE_CAPACITY: usize = 1024;
/// Address resolution probes both families unless the strategy says otherwise.
pub(crate) const RESOLVE_TIMEOUT_GUARD: Duration = Duration::from_secs(10);
/// The reference's `mdnsTimeout`: an mDNS answer is either already on the LAN
/// or it is not coming.
const MDNS_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a `domain_resolver` answer for a transport's own address is
/// reused. A failed refresh falls back to the expired entry (with a warning)
/// instead of taking the transport down — see `resolve_server_addr`.
const SERVER_ADDR_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    AsIs,
    PreferIPv4,
    PreferIPv6,
    IPv4Only,
    IPv6Only,
}

impl Strategy {
    pub(crate) fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw {
            "" | "as_is" => Ok(Self::AsIs),
            "prefer_ipv4" => Ok(Self::PreferIPv4),
            "prefer_ipv6" => Ok(Self::PreferIPv6),
            "ipv4_only" => Ok(Self::IPv4Only),
            "ipv6_only" => Ok(Self::IPv6Only),
            other => anyhow::bail!("dns.strategy: unknown value {other:?}"),
        }
    }

    fn query_types(self) -> &'static [RecordType] {
        match self {
            Self::IPv4Only => &[RecordType::A],
            Self::IPv6Only => &[RecordType::AAAA],
            _ => &[RecordType::A, RecordType::AAAA],
        }
    }

    /// The record type a `prefer_*` strategy is satisfied with alone.
    fn preferred_family(self) -> Option<RecordType> {
        match self {
            Self::PreferIPv4 => Some(RecordType::A),
            Self::PreferIPv6 => Some(RecordType::AAAA),
            _ => None,
        }
    }
}

type ServerAddrLockMap = HashMap<(String, String), Weak<tokio::sync::Mutex<()>>>;
type InflightQuery = tokio::sync::Mutex<Option<InflightResult>>;

struct InflightResult {
    query: Option<Box<[u8]>>,
    result: Result<(Arc<[u8]>, Instant), Arc<std::io::Error>>,
}

struct Settings {
    servers: HashMap<String, Arc<ServerConfig>>,
    outbounds: HashMap<String, outbound::Policy>,
    fake_stores: Vec<Arc<FakeIpStore>>,
    rules: Vec<Rule>,
    final_tag: String,
    strategy: Strategy,
    disable_cache: bool,
    client_subnet: Option<(IpAddr, u8)>,
    serve_stale: bool,
}

pub struct DnsService {
    servers: HashMap<String, Arc<ServerConfig>>,
    outbounds: HashMap<String, outbound::Policy>,
    fake_stores: Vec<Arc<FakeIpStore>>,
    rules: Vec<Rule>,
    final_tag: String,
    strategy: Strategy,
    disable_cache: bool,
    disable_expire: bool,
    serve_stale: bool,
    serve_stale_duration: Duration,
    optimistic_timeout: Option<Duration>,
    cache: RwLock<Cache>,
    /// One lock per name that is being looked up right now; the value is a
    /// `Weak` so a finished query stops keeping anything alive — dead entries
    /// are purged on the next insert (the key itself owns an `Arc<str>`).
    inflight: std::sync::Mutex<HashMap<CacheKey, Weak<InflightQuery>>>,
    refreshing: std::sync::Mutex<HashSet<CacheKey>>,
    /// Resolved transport addresses (domain_resolver result) for a short while,
    /// and a lock so a burst of dials resolves a server once, not once each:
    /// dozens of identical bootstrap queries at the same instant get dropped
    /// upstream and every one of them sat out the full timeout.
    server_addrs: std::sync::Mutex<HashMap<(String, String), (SocketAddr, Instant)>>,
    server_addr_locks: std::sync::Mutex<ServerAddrLockMap>,
    /// Installed after the router exists, so `detour` can dial through it.
    router: RwLock<Option<Arc<crate::route::Router>>>,
    /// `dns.reverse_mapping`: ip → domain learned from A/AAAA answers, present
    /// only when the option is on (the reference leaves its LRU nil).
    reverse: Option<RwLock<HashMap<IpAddr, ReverseEntry>>>,
    /// `dns.client_subnet`: the EDNS0 client subnet every upstream query
    /// carries, already masked, with its prefix length.
    client_subnet: Option<(IpAddr, u8)>,
}

/// One learned `ip → domain` binding and when it stops being valid.
#[derive(Debug, Clone)]
struct ReverseEntry {
    domain: String,
    expires: Instant,
}

/// What an `evaluate` step resolved, kept for the rules that come after it.
struct Evaluated {
    raw: Vec<u8>,
    from_fakeip: bool,
    /// When the answer was produced, not when it was read out of the cache.
    received: Instant,
}

impl DnsService {
    /// The transport dialer, carrying the router once the instance is up.
    fn dialer(&self, cfg: &ServerConfig) -> transport::Dialer {
        // A query from the built-in resolver must not enter DNS interception again.
        if !self.outbounds.is_empty()
            && cfg
                .detour
                .as_ref()
                .is_none_or(|tag| self.outbounds.contains_key(tag))
        {
            return transport::Dialer::default();
        }
        transport::Dialer {
            router: self.router.read().ok().and_then(|router| router.clone()),
        }
    }

    /// `dns.server.detour` needs the outbounds; the instance wires them in.
    pub fn set_router(&self, router: Arc<crate::route::Router>) {
        if let Ok(mut current) = self.router.write() {
            *current = Some(router);
        }
    }

    /// Build from the root document; `Ok(None)` when there is no `dns` section.
    ///
    /// Used where no router exists yet — tests and `check`-only paths. A
    /// running box goes through [`Self::build_with_registry`] so its rule
    /// sets are the ones the fetcher feeds.
    pub fn build(root: &Value) -> anyhow::Result<Option<Arc<Self>>> {
        if root.get("_node").is_some() {
            let router = crate::route::Router::build_inner(root)?;
            return Self::build_with_registry(root, router.rule_sets());
        }
        let empty_route = serde_json::Map::new();
        let route = root
            .get("route")
            .and_then(Value::as_object)
            .unwrap_or(&empty_route);
        let owned = crate::route::build_rule_sets(
            route,
            &crate::http_client::Registry::from_config(root)?,
        )?;
        Self::build_with_registry(root, &owned)
    }

    /// Build against an existing `route.rule_set` registry.
    ///
    /// Rebuilding the registry here would give every remote set a second,
    /// permanently empty body: only the router's copy is ever handed to the
    /// downloader, so a DNS rule gated on a remote set could never match.
    pub fn build_with_registry(
        root: &Value,
        rule_sets: &crate::route::rule_set::RuleSetRegistry,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        if root.get("_node").is_some() {
            return match panel::build(root, rule_sets)? {
                Some(settings) => Self::configured(settings, &Default::default()),
                None => Ok(None),
            };
        }
        let Some(dns) = root.get("dns") else {
            return Ok(None);
        };
        let map = dns
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("dns: must be a JSON object"))?;

        let mut servers: HashMap<String, Arc<ServerConfig>> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        let empty = Vec::new();
        for (i, obj) in map
            .get("servers")
            .and_then(Value::as_array)
            .unwrap_or(&empty)
            .iter()
            .enumerate()
        {
            let cfg = ServerConfig::build(obj, &format!("dns.servers[{i}"))?;
            if cfg.tag.is_empty() {
                anyhow::bail!("dns.servers[{i}]: missing tag");
            }
            if servers.contains_key(&cfg.tag) {
                anyhow::bail!("dns.servers[{i}]: duplicate tag {:?}", cfg.tag);
            }
            order.push(cfg.tag.clone());
            servers.insert(cfg.tag.clone(), Arc::new(cfg));
        }
        start_dns_groups(&servers, &order)?;

        let mut rules = Vec::new();
        for (i, obj) in map
            .get("rules")
            .and_then(Value::as_array)
            .unwrap_or(&empty)
            .iter()
            .enumerate()
        {
            let at = format!("dns.rules[{i}]");
            rules.push(Rule::build_with_rule_sets(obj, &at, rule_sets)?);
        }

        let final_tag = match map.get("final").and_then(Value::as_str) {
            Some(tag) => {
                if !servers.contains_key(tag) {
                    anyhow::bail!("dns.final: unknown dns server {tag:?}");
                }
                tag.to_string()
            }
            None => order
                .first()
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("dns: servers must not be empty"))?,
        };

        let strategy = Strategy::parse(
            map.get("strategy")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )?;
        let disable_cache = map
            .get("disable_cache")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let client_subnet = parse_client_subnet(map.get("client_subnet"))?;
        Self::configured(
            Settings {
                outbounds: HashMap::new(),
                fake_stores: servers.values().filter_map(|s| s.store.clone()).collect(),
                servers,
                rules,
                final_tag,
                strategy,
                disable_cache,
                client_subnet,
                serve_stale: false,
            },
            map,
        )
    }

    fn configured(
        settings: Settings,
        map: &serde_json::Map<String, Value>,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        let Settings {
            servers,
            fake_stores,
            outbounds,
            rules,
            final_tag,
            strategy,
            disable_cache,
            client_subnet,
            serve_stale,
        } = settings;
        let disable_expire = map
            .get("disable_expire")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if map.get("independent_cache").and_then(Value::as_bool) == Some(true) {
            crate::logging::warn(format_args!(
                "dns.independent_cache is deprecated (ignored)"
            ));
        }

        let optimistic_timeout = match map.get("optimistic") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => {
                if *b {
                    Some(DEFAULT_OPTIMISTIC_TIMEOUT)
                } else {
                    None
                }
            }
            Some(obj @ Value::Object(_)) => {
                let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                if !enabled {
                    None
                } else {
                    let timeout = crate::outbound::urltest::parse_duration(
                        obj.get("timeout"),
                        DEFAULT_OPTIMISTIC_TIMEOUT,
                        "dns.optimistic.timeout",
                    )?;
                    Some(timeout)
                }
            }
            Some(_) => anyhow::bail!("dns.optimistic: must be a bool or object"),
        };
        if optimistic_timeout.is_some() && disable_cache {
            anyhow::bail!("`optimistic` is conflict with `disable_cache`");
        }
        if optimistic_timeout.is_some() && disable_expire {
            anyhow::bail!("`optimistic` is conflict with `disable_expire`");
        }

        let (serve_stale, serve_stale_duration) = match map.get("serve_stale") {
            None | Some(Value::Null) => (serve_stale, Duration::from_secs(7 * 24 * 3600)),
            Some(Value::Bool(b)) => (*b, Duration::from_secs(7 * 24 * 3600)),
            Some(obj @ Value::Object(_)) => {
                let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(true);
                let duration = crate::outbound::urltest::parse_duration(
                    obj.get("timeout").or_else(|| obj.get("max_stale")),
                    Duration::from_secs(7 * 24 * 3600),
                    "dns.serve_stale.timeout",
                )?;
                (enabled, duration)
            }
            Some(_) => anyhow::bail!("dns.serve_stale: must be a bool or object"),
        };

        let cache_capacity = map
            .get("cache_capacity")
            .and_then(Value::as_u64)
            .map(|c| c as usize)
            .unwrap_or(DEFAULT_CACHE_CAPACITY)
            .max(1024);

        // reference `dns.reverse_mapping`: an off option keeps the LRU nil
        let reverse_mapping = map.get("reverse_mapping").and_then(Value::as_bool) == Some(true);
        Ok(Some(Arc::new(Self {
            servers,
            fake_stores,
            outbounds,
            rules,
            final_tag,
            strategy,
            disable_cache,
            disable_expire,
            serve_stale,
            serve_stale_duration,
            optimistic_timeout,
            cache: RwLock::new(Cache::new(cache_capacity)),
            inflight: std::sync::Mutex::new(HashMap::new()),
            refreshing: std::sync::Mutex::new(HashSet::new()),
            server_addrs: std::sync::Mutex::new(HashMap::new()),
            server_addr_locks: std::sync::Mutex::new(HashMap::new()),
            router: RwLock::new(None),
            reverse: reverse_mapping.then(|| RwLock::new(HashMap::new())),
            client_subnet,
        })))
    }

    /// Migrate active cache, server addresses, reverse mappings, and fakeip pools from an earlier DNS service.
    pub fn migrate_from(&self, old: &DnsService) {
        let now = Instant::now();
        if let (Ok(old_cache), Ok(mut new_cache)) = (old.cache.read(), self.cache.write()) {
            // Panel tags are positional. Reordering the servers must not
            // transfer another upstream's answers to the new occupant.
            old_cache.copy_valid_into(&mut new_cache, now, |tag| {
                let Some((new, prev)) = self.servers.get(tag).zip(old.servers.get(tag)) else {
                    return false;
                };
                new.kind == prev.kind
                    && new.server == prev.server
                    && new.port == prev.port
                    && new.path == prev.path
                    && new.detour == prev.detour
                    && new
                        .policy
                        .as_ref()
                        .and_then(|p| p.client_subnet)
                        .or(self.client_subnet)
                        == prev
                            .policy
                            .as_ref()
                            .and_then(|p| p.client_subnet)
                            .or(old.client_subnet)
            });
        }
        if let (Ok(old_addrs), Ok(mut new_addrs)) =
            (old.server_addrs.lock(), self.server_addrs.lock())
        {
            for (k, (addr, valid_until)) in old_addrs.iter() {
                if now < *valid_until {
                    new_addrs.insert(k.clone(), (*addr, *valid_until));
                }
            }
        }
        if let (Some(old_rev_lock), Some(new_rev_lock)) = (&old.reverse, &self.reverse)
            && let (Ok(old_rev), Ok(mut new_rev)) = (old_rev_lock.read(), new_rev_lock.write())
        {
            for (ip, entry) in old_rev.iter() {
                if entry.expires > now {
                    new_rev.insert(*ip, entry.clone());
                }
            }
        }
        for store in &self.fake_stores {
            if let Some(previous) = old
                .fake_stores
                .iter()
                .find(|prev| prev.prefixes() == store.prefixes())
            {
                store.migrate_from(previous);
            }
        }
    }

    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    /// One configured server by tag, with the runtime state it owns (a group's
    /// record tables, a fakeip pool).
    pub fn server(&self, tag: &str) -> Option<Arc<ServerConfig>> {
        self.servers.get(tag).cloned()
    }

    /// All fakeip stores (for reverse lookups from routing/sniffing later).
    pub fn fakeip_stores(&self) -> Vec<Arc<FakeIpStore>> {
        self.fake_stores.clone()
    }

    /// Reverse fakeip lookup: fake address → original domain.
    pub fn fakeip_domain(&self, ip: IpAddr) -> Option<String> {
        self.fake_stores
            .iter()
            .find_map(|store| store.lookup_domain(ip))
    }

    pub fn is_fakeip(&self, ip: IpAddr) -> bool {
        self.fake_stores.iter().any(|store| store.contains(ip))
    }

    /// `dns.reverse_mapping` on: every A/AAAA answer becomes `ip → domain`
    /// for its TTL, so a connection that dials that IP can still match
    /// domain rules. FakeIP answers are skipped — they have their own map.
    fn record_reverse(&self, raw: &[u8], from_fakeip: bool) {
        self.record_reverse_at(raw, from_fakeip, Instant::now());
    }

    /// `received` is when the answer arrived — the TTL counts from there, so
    /// serving the same bytes out of the cache cannot extend the mapping.
    fn record_reverse_at(&self, raw: &[u8], from_fakeip: bool, received: Instant) {
        let Some(reverse) = &self.reverse else {
            return;
        };
        if from_fakeip {
            return;
        }
        let Ok(message) = codec::parse_message(raw) else {
            return;
        };
        if message.answers.is_empty() {
            return;
        }
        let now = Instant::now();
        let Ok(mut map) = reverse.write() else {
            return;
        };
        map.retain(|_, entry| entry.expires > now);
        if map.len() >= REVERSE_CAPACITY {
            // ponytail: the reference is an LRU of 1024; dropping the whole
            // map at the cap holds the same memory ceiling without the
            // recency bookkeeping. Replace with an LRU if it ever bites.
            map.clear();
        }
        for answer in &message.answers {
            let ip = match &answer.data {
                RData::A(a) => IpAddr::V4(a.0),
                RData::AAAA(aaaa) => IpAddr::V6(aaaa.0),
                _ => continue,
            };
            map.insert(
                ip,
                ReverseEntry {
                    domain: codec::normalize_name(&answer.name.to_string()),
                    expires: received + Duration::from_secs(answer.ttl as u64),
                },
            );
        }
    }

    /// Reference `LookupReverseMapping`: the domain an IP was last answered
    /// under, while that answer's TTL still holds.
    pub fn reverse_domain(&self, ip: IpAddr) -> Option<String> {
        let map = self.reverse.as_ref()?.read().ok()?;
        let entry = map.get(&ip)?;
        (entry.expires > Instant::now()).then(|| entry.domain.clone())
    }

    /// Run the rule walk and produce the raw response for `query`.
    ///
    /// `allow_fakeip` is false for address lookups (outbound server
    /// resolution) — fakeip routes are skipped, as in sing-box.
    pub async fn exchange(
        self: &Arc<Self>,
        meta: &QueryMeta,
        query: &[u8],
        allow_fakeip: bool,
    ) -> std::io::Result<Vec<u8>> {
        self.exchange_inner(meta, query, allow_fakeip, false).await
    }

    async fn exchange_inner(
        self: &Arc<Self>,
        meta: &QueryMeta,
        query: &[u8],
        allow_fakeip: bool,
        skip_cache_read: bool,
    ) -> std::io::Result<Vec<u8>> {
        self.exchange_parsed(
            meta,
            query,
            allow_fakeip,
            skip_cache_read,
            codec::parse_query(query)?,
        )
        .await
    }

    async fn exchange_parsed(
        self: &Arc<Self>,
        meta: &QueryMeta,
        query: &[u8],
        allow_fakeip: bool,
        skip_cache_read: bool,
        (query_msg, info): (hickory_proto::op::Message, QueryInfo),
    ) -> std::io::Result<Vec<u8>> {
        crate::logging::debug(format_args!(
            "[DNS-TRACE] query: {} ({:?}) from {:?} allow_fakeip={}",
            info.name, info.qtype, meta.source, allow_fakeip
        ));
        let mut opts = WalkOptions::default();
        let mut target: Option<Arc<ServerConfig>> = None;
        // what the last `evaluate` resolved: the response rules after it test
        // this answer, and `respond` hands it back to the client
        let mut evaluated: Option<Evaluated> = None;
        let mut answer_ips: Vec<std::net::IpAddr> = Vec::new();
        for (rule_idx, rule) in self.rules.iter().enumerate() {
            let ips = evaluated.as_ref().map(|_| answer_ips.as_slice());
            if !rule.matches_stage(meta, &info, ips) {
                continue;
            }
            crate::logging::debug(format_args!(
                "[DNS-TRACE] rule [{}] MATCHED for {} action={:?}",
                rule_idx, info.name, rule.action
            ));
            match &rule.action {
                Action::RouteOptions {
                    rewrite_ttl,
                    disable_cache,
                } => {
                    if let Some(ttl) = rewrite_ttl {
                        opts.rewrite_ttl = Some(*ttl);
                    }
                    if *disable_cache {
                        opts.disable_cache = true;
                    }
                }
                Action::Route {
                    server,
                    rewrite_ttl,
                    disable_cache,
                } => {
                    // an empty server is the reference default: dns.final
                    let tag = if server.is_empty() {
                        self.final_tag.as_str()
                    } else {
                        server.as_str()
                    };
                    let Some(cfg) = self.servers.get(tag) else {
                        crate::logging::warn(format_args!("dns: transport not found: {tag}"));
                        continue;
                    };
                    if cfg.is_fakeip() && !allow_fakeip {
                        continue;
                    }
                    if let Some(ttl) = rewrite_ttl {
                        opts.rewrite_ttl = Some(*ttl);
                    }
                    if *disable_cache || cfg.is_fakeip() {
                        opts.disable_cache = true;
                    }
                    if matches!(info.qtype, RecordType::A | RecordType::AAAA)
                        && !rule.strategy.query_types().contains(&info.qtype)
                    {
                        return codec::empty_success(&query_msg).map_err(std::io::Error::other);
                    }
                    opts.client_subnet = rule.client_subnet;
                    target = Some(Arc::clone(cfg));
                    break;
                }
                Action::Reject => {
                    return match rule.reject_method {
                        RejectMethod::Refused => {
                            codec::refused_response(&query_msg).map_err(std::io::Error::other)
                        }
                        RejectMethod::Drop => Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "dns: query dropped by rule",
                        )),
                    };
                }
                Action::Predefined(predefined) => {
                    let raw = codec::predefined_response(&query_msg, predefined)
                        .map_err(std::io::Error::other)?;
                    // a rule answer has no transport behind it, and the
                    // reference records those as well
                    self.record_reverse(&raw, false);
                    return Ok(raw);
                }
                Action::Evaluate {
                    server,
                    rewrite_ttl,
                    disable_cache,
                } => {
                    let tag = if server.is_empty() {
                        self.final_tag.as_str()
                    } else {
                        server.as_str()
                    };
                    let Some(cfg) = self.servers.get(tag) else {
                        crate::logging::warn(format_args!(
                            "dns: transport not found for evaluate: {tag}"
                        ));
                        continue;
                    };
                    if cfg.is_fakeip() && !allow_fakeip {
                        continue;
                    }
                    let mut eval_opts = opts.clone();
                    if let Some(ttl) = rewrite_ttl {
                        eval_opts.rewrite_ttl = Some(*ttl);
                    }
                    eval_opts.disable_cache |= *disable_cache;
                    match self
                        .exchange_target(
                            &query_msg,
                            &info,
                            meta,
                            query,
                            allow_fakeip,
                            skip_cache_read,
                            Arc::clone(cfg),
                            eval_opts,
                        )
                        .await
                    {
                        Ok((raw, from_fakeip, received)) => {
                            answer_ips = codec::answer_ips(&raw).unwrap_or_default();
                            evaluated = Some(Evaluated {
                                raw,
                                from_fakeip,
                                received,
                            });
                        }
                        // a transport that cannot stage the answer stages
                        // nothing: the walk goes on and a rule that needs
                        // the answer reports it itself
                        Err(e) => {
                            crate::logging::warn(format_args!(
                                "dns: evaluate transport {tag} failed: {e}"
                            ));
                            continue;
                        }
                    }
                }
                Action::Respond => {
                    let Some(answer) = evaluated.as_ref() else {
                        return Err(std::io::Error::other(
                            "dns: respond without an evaluated response",
                        ));
                    };
                    let raw = match opts.rewrite_ttl {
                        Some(ttl) => codec::rewrite_ttl(&answer.raw, ttl)?,
                        None => answer.raw.clone(),
                    };
                    self.record_reverse_at(&raw, answer.from_fakeip, answer.received);
                    return codec::set_id(&raw, info.id);
                }
            }
        }
        let target = match target {
            Some(cfg) => cfg,
            None => Arc::clone(
                self.servers
                    .get(&self.final_tag)
                    .ok_or_else(|| std::io::Error::other("dns: final server missing"))?,
            ),
        };
        let (raw, from_fakeip, received) = self
            .exchange_target(
                &query_msg,
                &info,
                meta,
                query,
                allow_fakeip,
                skip_cache_read,
                target,
                opts,
            )
            .await?;
        // only the answer handed to the client earns a reverse entry; an
        // evaluated one that no rule picked is discarded with the walk
        self.record_reverse_at(&raw, from_fakeip, received);
        Ok(raw)
    }

    /// Everything below the rule walk: transport selection, the wire cache,
    /// TTL rewriting and the id stamp, shared by `evaluate` and by the route
    /// the walk settles on so both see the same options.
    ///
    /// The tuple carries the answer, whether it came out of a fakeip store,
    /// and when that answer was produced — a cache hit reports the original
    /// insert, so repeated hits cannot push a reverse entry past its TTL.
    #[allow(clippy::too_many_arguments)]
    async fn exchange_target(
        self: &Arc<Self>,
        query_msg: &hickory_proto::op::Message,
        info: &QueryInfo,
        meta: &QueryMeta,
        query: &[u8],
        allow_fakeip: bool,
        skip_cache_read: bool,
        target: Arc<ServerConfig>,
        opts: WalkOptions,
    ) -> std::io::Result<(Vec<u8>, bool, Instant)> {
        let grouped = target
            .fallback
            .as_ref()
            .is_some_and(|plan| plan.clients.len() > 1);
        let exchange = async |member: &Arc<ServerConfig>,
                              parallel: Option<&OnceLock<Arc<[u8]>>>| {
            let started = crate::logging::dns_enabled().then(Instant::now);
            let answer = self
                .exchange_answer(
                    query_msg,
                    info,
                    meta,
                    query,
                    allow_fakeip,
                    skip_cache_read,
                    member,
                    &opts,
                    parallel,
                )
                .await;
            if let Some(started) = started {
                let name = &info.name;
                let tag = &member.tag;
                match &answer {
                    Ok((raw, received)) => {
                        let status = if *received < started {
                            "cache HIT"
                        } else {
                            "got answer"
                        };
                        let ips = codec::answer_ips(raw).unwrap_or_default();
                        crate::logging::dns(format_args!("{tag} {status}: {name} -> {ips:?}"));
                    }
                    Err(err) => crate::logging::dns(format_args!(
                        "{tag} query failed: {name} <{}>",
                        err.kind()
                    )),
                }
            }
            let (raw, received) = answer?;
            let (raw, found) = match &member.policy {
                Some(policy) => {
                    policy.filter(raw, info.qtype, grouped, received.elapsed().as_secs())?
                }
                None => (raw, true),
            };
            Ok::<_, std::io::Error>(((raw, member.is_fakeip(), received), found))
        };
        let (raw, from_fakeip, received) = if let Some(plan) = &target.fallback {
            let empty = || codec::empty_success(query_msg).map(|raw| (raw, false, Instant::now()));
            if !plan.strategy.allows(info.qtype) {
                return empty();
            }
            if let Some(answer) = plan.hosts.get(&info.name) {
                let raw = match answer {
                    panel::Answer::Addresses(ips) => codec::synth_addresses(query_msg, &ips, 10)?,
                    panel::Answer::NotFound => codec::name_error(query_msg)?,
                    panel::Answer::Alias(name) => {
                        // Hosts already followed all static replacements. Resolve only the final name.
                        let wire = codec::build_query(info.id, name, info.qtype)?;
                        let (msg, replacement) = codec::parse_query(&wire)?;
                        let (raw, fake, at) = Box::pin(self.exchange_target(
                            &msg,
                            &replacement,
                            meta,
                            &wire,
                            allow_fakeip,
                            skip_cache_read,
                            Arc::clone(&target),
                            opts,
                        ))
                        .await?;
                        let raw = codec::alias_response(query_msg, &raw)?;
                        return Ok((raw, fake, at));
                    }
                };
                return Ok((raw, false, Instant::now()));
            }
            if !allow_fakeip && let Some(local) = &plan.bootstrap {
                return exchange(local, None).await.map(|(answer, _)| answer);
            }
            let order = plan.order(meta, info);
            let eligible = |i: usize| {
                let client = &plan.clients[i];
                (allow_fakeip || !client.server.is_fakeip()) && client.strategy.allows(info.qtype)
            };
            let mut last = None;
            if plan.parallel && order.len() > 1 {
                // Start every eligible upstream together. A lower priority
                // answer waits until all earlier policies have failed.
                let shared = OnceLock::new();
                let mut pending = Vec::with_capacity(order.len());
                for (rank, batch) in order
                    .chunk_by(|&a, &b| plan.clients[a].priority == plan.clients[b].priority)
                    .enumerate()
                {
                    for &i in batch {
                        if eligible(i) {
                            pending.push((
                                (rank, pending.len()),
                                Box::pin(exchange(&plan.clients[i].server, Some(&shared))),
                            ));
                        }
                    }
                }
                // While a group is blocked, earlier servers in that group
                // can still supersede a ready answer. An active group races.
                let mut winner = (usize::MAX, usize::MAX);
                std::future::poll_fn(|cx| {
                    use std::task::Poll;
                    pending.retain_mut(|(position, request)| {
                        let Poll::Ready(result) = request.as_mut().poll(cx) else {
                            return *position < winner;
                        };
                        if *position < winner && matches!(result, Ok((_, true))) {
                            winner = *position;
                            last = Some(result);
                        } else if winner.0 == usize::MAX {
                            last = Some(result);
                        }
                        false
                    });
                    if pending
                        .first()
                        .is_none_or(|((rank, _), _)| *rank >= winner.0)
                    {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            } else {
                for &i in order.iter() {
                    if !eligible(i) {
                        continue;
                    }
                    last = Some(exchange(&plan.clients[i].server, None).await);
                    if matches!(last, Some(Ok((_, true)))) {
                        break;
                    }
                }
            }
            let Some(result) = last else { return empty() };
            result?.0
        } else {
            exchange(&target, None).await?.0
        };
        // rewrite_ttl covers the hosts, local and fakeip answers as well,
        // which never reach the wire; running it a second time over an answer
        // the wire path already rewrote leaves that one unchanged
        let raw = match opts.rewrite_ttl {
            Some(ttl) => codec::rewrite_ttl(&raw, ttl)?,
            None => raw,
        };
        Ok((raw, from_fakeip, received))
    }

    /// The transport half of an exchange, without the rule walk. Reverse
    /// mapping is the caller's business: it records what it returns.
    #[allow(clippy::too_many_arguments)]
    async fn exchange_answer(
        self: &Arc<Self>,
        query_msg: &hickory_proto::op::Message,
        info: &QueryInfo,
        meta: &QueryMeta,
        query: &[u8],
        allow_fakeip: bool,
        skip_cache_read: bool,
        target: &Arc<ServerConfig>,
        opts: &WalkOptions,
        parallel: Option<&OnceLock<Arc<[u8]>>>,
    ) -> std::io::Result<(Vec<u8>, Instant)> {
        // the hosts and local transports answer without touching the wire
        match target.kind {
            Kind::Hosts => {
                let sources = target
                    .hosts
                    .as_ref()
                    .ok_or_else(|| std::io::Error::other("dns: hosts server without sources"))?;
                let addrs = sources.lookup(&info.name);
                if addrs.is_empty() {
                    return codec::name_error(query_msg)
                        .map(|raw| (raw, Instant::now()))
                        .map_err(std::io::Error::other);
                }
                let raw = codec::synth_addresses(query_msg, &addrs, codec::DEFAULT_TTL)
                    .map_err(std::io::Error::other)?;
                return codec::set_id(&raw, info.id).map(|raw| (raw, Instant::now()));
            }
            Kind::Local => {
                if mdns::is_local_domain(&info.name) {
                    let raw = Self::local_zone_mdns(query).await?;
                    return codec::set_id(&raw, info.id).map(|raw| (raw, Instant::now()));
                }
                let addrs = match self.neighbor_lookup(target, &info.name) {
                    Some(addresses) => addresses,
                    None => system_lookup(&info.name).await,
                };
                if addrs.is_empty() {
                    return codec::name_error(query_msg)
                        .map(|raw| (raw, Instant::now()))
                        .map_err(std::io::Error::other);
                }
                let raw = codec::synth_addresses(query_msg, &addrs, codec::DEFAULT_TTL)
                    .map_err(std::io::Error::other)?;
                return codec::set_id(&raw, info.id).map(|raw| (raw, Instant::now()));
            }
            _ => {}
        }

        let prepared;
        let client_subnet = target
            .policy
            .as_ref()
            .and_then(|p| p.client_subnet)
            .or(opts.client_subnet)
            .or(self.client_subnet);
        let query = if let Some((subnet, bits)) = client_subnet {
            prepared = codec::set_client_subnet(query_msg, subnet, bits)?;
            &prepared[..]
        } else {
            query
        };

        if let Some(group) = &target.group {
            let service: Arc<DnsService> = Arc::clone(self);
            let members: Arc<dyn group::Members> = service;
            let raw = group.exchange(members, query).await?;
            return codec::set_id(&raw, info.id).map(|raw| (raw, Instant::now()));
        }

        if target.is_fakeip() {
            if !allow_fakeip {
                return Err(std::io::Error::other("dns: no real resolver configured"));
            }
            let raw = self.fakeip_answer(query_msg, info, target, opts.rewrite_ttl)?;
            return Ok((raw, Instant::now()));
        }

        let use_cache = !self.disable_cache
            && !opts.disable_cache
            && !target.policy.as_ref().is_some_and(|p| p.disable_cache);
        let key = CacheKey {
            tag: target.tag.clone().into(),
            name: info.name.clone().into(),
            qtype: u16::from(info.qtype),
        };
        if use_cache && !skip_cache_read {
            let now = std::time::Instant::now();
            let hit = {
                let mut cache = self.cache.write().expect("dns cache");
                cache.get(&key, now).or_else(|| {
                    let stale_for = target.policy.as_ref()?.stale_for?;
                    let (raw, received) = cache.get_stale_fallback(&key, now, stale_for)?;
                    Some((CacheHit::Stale(raw), received))
                })
            };
            if let Some((hit, received)) = hit {
                let raw = match hit {
                    CacheHit::Fresh(raw) => raw,
                    CacheHit::Stale(raw) => {
                        self.spawn_refresh(meta.clone(), query.to_vec(), allow_fakeip, key);
                        raw
                    }
                };
                return codec::set_id(&raw, info.id).map(|raw| (raw, received));
            }
        }

        let lock = {
            let mut inflight = self.inflight.lock().expect("dns inflight");
            inflight.retain(|_, weak| weak.strong_count() > 0);
            match inflight.get(&key).and_then(Weak::upgrade) {
                Some(lock) => lock,
                None => {
                    let lock = Arc::new(InflightQuery::new(None));
                    inflight.insert(key.clone(), Arc::downgrade(&lock));
                    lock
                }
            }
        };
        let mut guard = lock.lock_owned().await;
        // Xray coalesces lookups even with disableCache. Compare all wire
        // options except the ID so different EDNS subnets stay isolated.
        let uncached = !use_cache && target.policy.is_some() && opts.rewrite_ttl.is_none();
        if (use_cache || uncached)
            && let Some(shared) = guard.as_ref()
            && shared.query.as_deref() == uncached.then_some(&query[2..])
        {
            let (raw, received) = shared
                .result
                .as_ref()
                .map_err(|error| std::io::Error::new(error.kind(), Arc::clone(error)))?;
            return codec::set_id(raw, info.id).map(|raw| (raw, *received));
        }
        if use_cache && !skip_cache_read {
            let now = std::time::Instant::now();
            let hit = {
                let mut cache = self.cache.write().expect("dns cache");
                cache.get(&key, now)
            };
            if let Some((CacheHit::Fresh(raw), received)) = hit {
                return codec::set_id(&raw, info.id).map(|raw| (raw, received));
            }
        }

        let mut complete =
            move |service: &Self,
                  key: &CacheKey,
                  query: &[u8],
                  result: std::io::Result<(Arc<[u8]>, Instant)>| {
                // Detach before waking waiters. A new lookup must be able to retry.
                if guard.is_none()
                    && (uncached || (use_cache && result.is_err()))
                    && let Some(lock) = service.inflight.lock().expect("dns inflight").remove(key)
                    && lock.strong_count() > 1
                {
                    let shared = result.map_err(Arc::new);
                    *guard = Some(InflightResult {
                        query: uncached.then(|| query[2..].into()),
                        result: shared.clone(),
                    });
                    return shared.map_err(|error| std::io::Error::new(error.kind(), error));
                }
                result
            };
        // Keep only a real cache miss alive after a parallel winner. Move
        // the lock with it so concurrent callers reuse the late answer.
        let (raw, received) = if use_cache
            && let Some(shared) = parallel
            && let Ok(permit) = PARALLEL_FILLS.try_acquire()
        {
            let service = Arc::clone(self);
            let target = Arc::clone(target);
            let query = if client_subnet.is_some() {
                Arc::from(query)
            } else {
                Arc::clone(shared.get_or_init(|| Arc::from(query)))
            };
            let ttl = opts.rewrite_ttl;
            tokio::spawn(async move {
                let _hold = permit;
                // Include endpoint resolution in Xray's background deadline.
                let result = tokio::time::timeout(
                    target.timeout.saturating_mul(2),
                    service.fetch_answer(&target, &query, &key, true, ttl),
                )
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
                complete(&service, &key, &query, result)
            })
            .await
            .map_err(std::io::Error::other)??
        } else {
            let result = self
                .fetch_answer(target, query, &key, use_cache, opts.rewrite_ttl)
                .await;
            complete(self, &key, query, result)?
        };
        codec::set_id(&raw, info.id).map(|raw| (raw, received))
    }

    async fn fetch_answer(
        self: &Arc<Self>,
        target: &ServerConfig,
        query: &[u8],
        key: &CacheKey,
        use_cache: bool,
        rewrite_ttl: Option<u32>,
    ) -> std::io::Result<(Arc<[u8]>, Instant)> {
        let response = match self.exchange_remote(target, query).await {
            Ok(resp) => {
                if self.serve_stale
                    && use_cache
                    && let Ok(meta) = codec::response_meta(&resp)
                    && meta.rcode == hickory_proto::op::ResponseCode::ServFail
                {
                    let now = Instant::now();
                    let stale_hit = {
                        let mut cache = self.cache.write().expect("dns cache");
                        cache.get_stale_fallback(key, now, self.serve_stale_duration)
                    };
                    if let Some((stale_raw, rec)) = stale_hit {
                        crate::logging::debug(format_args!(
                            "dns: upstream {} returned SERVFAIL, returning stale cached response",
                            target.tag
                        ));
                        return Ok((stale_raw, rec));
                    }
                }
                resp
            }
            Err(e) => {
                if self.serve_stale && use_cache {
                    let now = Instant::now();
                    let stale_hit = {
                        let mut cache = self.cache.write().expect("dns cache");
                        cache.get_stale_fallback(key, now, self.serve_stale_duration)
                    };
                    if let Some((stale_raw, rec)) = stale_hit {
                        crate::logging::debug(format_args!(
                            "dns: upstream {} failed ({e}), returning stale cached response",
                            target.tag
                        ));
                        return Ok((stale_raw, rec));
                    }
                }
                return Err(e);
            }
        };

        let rewritten: Arc<[u8]> = match rewrite_ttl {
            Some(ttl) => codec::rewrite_ttl(&response, ttl)?.into(),
            None => response.into(),
        };

        let mut received = Instant::now();
        if use_cache && let Ok(meta_resp) = codec::response_meta(&rewritten) {
            let cacheable = matches!(
                meta_resp.rcode,
                hickory_proto::op::ResponseCode::NoError
                    | hickory_proto::op::ResponseCode::NXDomain
            );
            if cacheable {
                let mut cache = self.cache.write().expect("dns cache");
                // disable_expire pins entries (ttl checked against optimistic window only).
                let meta_for_insert = if self.disable_expire {
                    codec::ResponseMeta {
                        rcode: meta_resp.rcode,
                        min_answer_ttl: Some(u32::MAX),
                    }
                } else {
                    meta_resp
                };
                received = cache.insert(
                    key.clone(),
                    Arc::clone(&rewritten),
                    &meta_for_insert,
                    self.optimistic_timeout,
                );
            }
        }
        Ok((rewritten, received))
    }

    fn spawn_refresh(
        self: &Arc<Self>,
        meta: QueryMeta,
        query: Vec<u8>,
        allow_fakeip: bool,
        key: CacheKey,
    ) {
        if !self
            .refreshing
            .lock()
            .expect("refresh set")
            .insert(key.clone())
        {
            return;
        }
        let service = Arc::clone(self);
        tokio::spawn(async move {
            // the key is cleared from any exit: a panic inside exchange_inner
            // would otherwise leave this name stuck as "refreshing" forever
            struct ClearRefresh {
                service: Arc<DnsService>,
                key: CacheKey,
            }
            impl Drop for ClearRefresh {
                fn drop(&mut self) {
                    let mut refreshing = self
                        .service
                        .refreshing
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    refreshing.remove(&self.key);
                }
            }
            let _clear = ClearRefresh {
                service: Arc::clone(&service),
                key,
            };
            if let Some(target) = service.servers.get(_clear.key.tag.as_ref())
                && target.policy.is_some()
            {
                if let Ok((msg, info)) = codec::parse_query(&query) {
                    let _ = service
                        .exchange_answer(
                            &msg,
                            &info,
                            &meta,
                            &query,
                            allow_fakeip,
                            true,
                            target,
                            &WalkOptions::default(),
                            None,
                        )
                        .await;
                }
            } else {
                let _ = service
                    .exchange_inner(&meta, &query, allow_fakeip, true)
                    .await;
            }
        });
    }

    fn fakeip_answer(
        &self,
        query_msg: &hickory_proto::op::Message,
        info: &QueryInfo,
        target: &ServerConfig,
        rewrite_ttl: Option<u32>,
    ) -> std::io::Result<Vec<u8>> {
        let v6 = match info.qtype {
            RecordType::A => false,
            RecordType::AAAA => true,
            _ => {
                return Err(std::io::Error::other(
                    "dns: fakeip only supports A/AAAA queries",
                ));
            }
        };
        let stores = if let Some(store) = &target.store {
            std::slice::from_ref(store)
        } else {
            &self.fake_stores[..]
        };
        let mut matching = stores
            .iter()
            .filter(|s| if v6 { s.has_v6() } else { s.has_v4() });
        let Some(first) = matching.next() else {
            return codec::empty_success(query_msg);
        };
        let addr = first.create(&info.name, v6)?;
        let ttl = rewrite_ttl.unwrap_or(codec::DEFAULT_TTL);
        if let Some(second) = matching.next() {
            let mut addrs = vec![addr, second.create(&info.name, v6)?];
            for store in matching {
                addrs.push(store.create(&info.name, v6)?);
            }
            codec::synth_addresses(query_msg, &addrs, ttl)
        } else {
            codec::synth_address(query_msg, addr, ttl)
        }
    }

    async fn exchange_remote(
        self: &Arc<Self>,
        cfg: &ServerConfig,
        query: &[u8],
    ) -> std::io::Result<Vec<u8>> {
        let addr = self.resolve_server_addr(cfg, 0).await?;
        transport::exchange(cfg, addr, query, &self.dialer(cfg)).await
    }

    async fn local_zone_mdns(query: &[u8]) -> std::io::Result<Vec<u8>> {
        let ifaces = mdns::interfaces()?;
        mdns::exchange(query, &ifaces, MDNS_TIMEOUT).await
    }

    /// Resolve the transport's own address (domain servers via
    /// `domain_resolver`, otherwise the system resolver with a warning).
    ///
    /// Boxed future: `resolve_server_addr` ↔ `lookup_via` recurse through
    /// each other (domain_resolver chains), which needs indirection.
    fn resolve_server_addr<'a>(
        self: &'a Arc<Self>,
        cfg: &'a ServerConfig,
        depth: u8,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<SocketAddr>> + Send + 'a>>
    {
        Box::pin(async move {
            if let Some(ip) = transport::is_ip_literal(&cfg.server) {
                return Ok(SocketAddr::new(ip, cfg.port));
            }
            if depth > 4 {
                return Err(std::io::Error::other(format!(
                    "dns: server address chain too deep for {:?}",
                    cfg.tag
                )));
            }
            if let Some(resolver_tag) = &cfg.domain_resolver {
                let resolver = self.servers.get(resolver_tag).ok_or_else(|| {
                    std::io::Error::other(format!(
                        "dns: domain_resolver {resolver_tag:?} not found (server {:?})",
                        cfg.tag
                    ))
                })?;
                if resolver.is_fakeip() {
                    return Err(std::io::Error::other(
                        "dns: domain_resolver must not be a fakeip server",
                    ));
                }
                let cache_key = (resolver_tag.clone(), cfg.server.clone());
                let stale = |this: &Self| {
                    this.server_addrs
                        .lock()
                        .ok()
                        .and_then(|map| map.get(&cache_key).copied())
                        .map(|(addr, _)| SocketAddr::new(addr.ip(), cfg.port))
                };
                let fresh = |this: &Self| {
                    this.server_addrs
                        .lock()
                        .ok()
                        .and_then(|map| map.get(&cache_key).copied())
                        .filter(|(_, at)| at.elapsed() < SERVER_ADDR_TTL)
                        .map(|(addr, _)| SocketAddr::new(addr.ip(), cfg.port))
                };
                if let Some(addr) = fresh(self) {
                    return Ok(addr);
                }
                // only the outermost lookup takes the lock: a chained resolver
                // resolving its own address would otherwise wait on itself
                let _once = match depth {
                    0 => {
                        let lock = {
                            let mut locks =
                                self.server_addr_locks.lock().expect("server addr locks");
                            locks.retain(|_, weak| weak.strong_count() > 0);
                            match locks.get(&cache_key).and_then(Weak::upgrade) {
                                Some(lock) => lock,
                                None => {
                                    let lock = Arc::new(tokio::sync::Mutex::new(()));
                                    locks.insert(cache_key.clone(), Arc::downgrade(&lock));
                                    lock
                                }
                            }
                        };
                        Some(lock.lock_owned().await)
                    }
                    _ => None,
                };
                if let Some(addr) = fresh(self) {
                    return Ok(addr);
                }
                // A resolver that just timed out must not take the transport
                // down with it: the last known address keeps serving until a
                // refresh succeeds. One dropped UDP probe used to kill the
                // whole dns-server transport every TTL window.
                let stale_or_err = |e: std::io::Error| -> std::io::Result<SocketAddr> {
                    if let Some(addr) = stale(self) {
                        crate::logging::warn(format_args!(
                            "dns: domain_resolver {resolver_tag:?} failed for {:?} ({e}), reusing stale address {addr}",
                            cfg.server
                        ));
                        return Ok(addr);
                    }
                    Err(std::io::Error::other(format!(
                        "dns: domain_resolver {resolver_tag:?} failed for {:?}: {e}",
                        cfg.server
                    )))
                };
                match self.lookup_via(resolver, &cfg.server, depth + 1).await {
                    Ok(addrs) if !addrs.is_empty() => {
                        let ip = pick_address(addrs, self.strategy)
                            .ok_or_else(|| std::io::Error::other("dns: no addresses resolved"))?;
                        let addr = SocketAddr::new(ip, cfg.port);
                        if let Ok(mut map) = self.server_addrs.lock() {
                            map.insert(cache_key.clone(), (addr, Instant::now()));
                        }
                        return Ok(addr);
                    }
                    Ok(_) => {
                        return stale_or_err(std::io::Error::other(format!(
                            "dns: domain_resolver {:?} returned no address for {:?}",
                            resolver_tag, cfg.server
                        )));
                    }
                    Err(e) => return stale_or_err(e),
                }
            }
            crate::logging::warn(format_args!(
                "dns: server {:?} host {:?} resolved via system (no domain_resolver or fallback)",
                cfg.tag, cfg.server
            ));
            let mut addrs = tokio::net::lookup_host((cfg.server.as_str(), cfg.port)).await?;
            addrs
                .next()
                .ok_or_else(|| std::io::Error::other("dns: system resolution returned nothing"))
        })
    }

    /// The `local` transport's `neighbor_domain`: `<host><suffix>` answered from
    /// the neighbour tables, the way the reference's
    /// `PreferredDomainResolver` answers before it falls back to the system.
    fn neighbor_lookup(&self, cfg: &ServerConfig, name: &str) -> Option<Vec<IpAddr>> {
        if cfg.neighbor_domain.is_empty() {
            return None;
        }
        let resolver = crate::route::neighbor::current()?;
        let canonical = codec::normalize_name(name);
        for entry in &cfg.neighbor_domain {
            // the entries keep their leading dot (`check` insists on it), so
            // the suffix is matched as written
            let suffix = codec::normalize_name(entry);
            if !suffix.starts_with('.') {
                continue;
            }
            let Some(host) = canonical.strip_suffix(&suffix) else {
                continue;
            };
            let addresses = resolver.lookup_addresses(host);
            if !addresses.is_empty() {
                return Some(addresses);
            }
        }
        None
    }

    /// One member exchange for a group: straight to the transport, with no
    /// rule walk and no cache of its own — the group owns both, and a nested
    /// group runs its own selection.
    async fn exchange_member(
        self: &Arc<Self>,
        tag: &str,
        query: &[u8],
    ) -> std::io::Result<Vec<u8>> {
        let cfg = self
            .servers
            .get(tag)
            .ok_or_else(|| std::io::Error::other(format!("DNS server not found: {tag}")))?;
        if cfg.is_fakeip() {
            let (msg, info) = codec::parse_query(query)?;
            return self.fakeip_answer(&msg, &info, cfg, None);
        }
        if let Some(group) = cfg.group.clone() {
            let service: Arc<DnsService> = Arc::clone(self);
            let members: Arc<dyn group::Members> = service;
            return group.exchange(members, query).await;
        }
        if cfg.kind == Kind::Local {
            let (query_msg, info) = codec::parse_query(query)?;
            if mdns::is_local_domain(&info.name) {
                return Self::local_zone_mdns(query).await;
            }
            let addrs = match self.neighbor_lookup(cfg, &info.name) {
                Some(addresses) => addresses,
                None => system_lookup(&info.name).await,
            };
            if addrs.is_empty() {
                return codec::name_error(&query_msg).map_err(std::io::Error::other);
            }
            return codec::synth_addresses(&query_msg, &addrs, codec::DEFAULT_TTL)
                .map_err(std::io::Error::other);
        }
        self.exchange_remote(cfg, query).await
    }

    /// Address lookup strictly through `resolver` (bootstrap), bypassing the
    /// rule walk so the chain cannot loop back onto itself.
    async fn lookup_via(
        self: &Arc<Self>,
        resolver: &Arc<ServerConfig>,
        host: &str,
        depth: u8,
    ) -> std::io::Result<Vec<IpAddr>> {
        if resolver.kind == Kind::Hosts {
            if let Some(sources) = resolver.hosts.as_ref() {
                return Ok(sources.lookup(host));
            }
            return Ok(Vec::new());
        }
        if resolver.kind == Kind::Local {
            let addrs = match self.neighbor_lookup(resolver, host) {
                Some(addresses) => addresses,
                None => system_lookup(host).await,
            };
            return Ok(addrs);
        }
        // Both families in flight at once, the way resolve_with already
        // queries: a sequential A-then-AAAA walk let a v6 probe the uplink
        // silently drops hold the server_addr_lock for its whole retransmit
        // schedule, and the bootstrap lookup behind it died at the 5s mark.
        let qtypes = self.strategy.query_types();
        let mut handles = Vec::with_capacity(qtypes.len());
        for &qtype in qtypes {
            let this = Arc::clone(self);
            let resolver = Arc::clone(resolver);
            let host = host.to_string();
            handles.push(tokio::spawn(async move {
                let query = codec::build_query(rand_id(), &host, qtype)?;
                let addr = this.resolve_server_addr(&resolver, depth).await?;
                let raw =
                    transport::exchange(&resolver, addr, &query, &this.dialer(&resolver)).await?;
                codec::answer_ips(&raw)
            }));
        }
        let mut order: Vec<_> = qtypes.iter().copied().zip(handles).collect();
        if matches!(self.strategy, Strategy::PreferIPv6) {
            order.reverse();
        }
        let mut out = Vec::new();
        let mut last_err = None;
        for (_qtype, mut handle) in order {
            // If we already have addresses for one family, don't hang indefinitely
            // on a second family that the uplink or DNS server drops.
            if !out.is_empty() {
                if self.strategy.preferred_family().is_some() {
                    handle.abort();
                    break;
                }
                // For AsIs, give the other family a short grace period (50ms)
                // so concurrent replies are not lost, but abort if it's lagging or dropped.
                match tokio::time::timeout(Duration::from_millis(50), &mut handle).await {
                    Ok(Ok(Ok(ips))) => out.extend(ips),
                    Ok(Ok(Err(e))) => last_err = Some(e),
                    Ok(Err(e)) => {
                        last_err = Some(std::io::Error::other(format!("dns: resolve task: {e}")))
                    }
                    Err(_) => {
                        handle.abort();
                        break;
                    }
                }
            } else {
                match handle.await {
                    Ok(Ok(ips)) => out.extend(ips),
                    Ok(Err(e)) => last_err = Some(e),
                    Err(e) => {
                        last_err = Some(std::io::Error::other(format!("dns: resolve task: {e}")))
                    }
                }
            }
        }
        match (out.is_empty(), last_err) {
            (true, Some(e)) => Err(e),
            _ => Ok(out),
        }
    }

    /// `resolve` rule action with an explicit server tag: lookup bypasses the
    /// dns rule walk and goes straight through that transport.
    pub async fn resolve_via(
        self: &Arc<Self>,
        server_tag: &str,
        host: &str,
    ) -> std::io::Result<Vec<IpAddr>> {
        self.resolve_via_with(server_tag, host, None).await
    }

    /// The same through one server, with the strategy the caller wants instead of
    /// the service default (`domain_strategy` on a dialer).
    pub async fn resolve_via_with(
        self: &Arc<Self>,
        server_tag: &str,
        host: &str,
        strategy: Option<Strategy>,
    ) -> std::io::Result<Vec<IpAddr>> {
        if let Some(ip) = transport::is_ip_literal(host) {
            return Ok(vec![ip]);
        }
        let cfg = self
            .servers
            .get(server_tag)
            .ok_or_else(|| std::io::Error::other(format!("DNS server not found: {server_tag}")))?;
        if cfg.is_fakeip() {
            return Err(std::io::Error::other(format!(
                "DNS server not found: {server_tag}"
            )));
        }
        let addrs = self.lookup_via(cfg, host, 0).await?;
        Ok(order_addresses(addrs, strategy.unwrap_or(self.strategy)))
    }

    /// Resolve a hostname to addresses through the dns section
    /// (system-mode fallback lives in [`connect_tcp`]).
    pub async fn resolve(self: &Arc<Self>, host: &str) -> std::io::Result<Vec<IpAddr>> {
        self.resolve_with(host, None).await
    }

    /// The same with the strategy the caller wants, which is the service default
    /// when it has none: `domain_strategy` on a dialer asks for exactly this.
    pub async fn resolve_with(
        self: &Arc<Self>,
        host: &str,
        strategy: Option<Strategy>,
    ) -> std::io::Result<Vec<IpAddr>> {
        let strategy = strategy.unwrap_or(self.strategy);
        let fut = async {
            if let Some(ip) = transport::is_ip_literal(host) {
                return Ok(vec![ip]);
            }
            let qtypes = strategy.query_types();
            let mut handles = Vec::with_capacity(qtypes.len());
            for qtype in qtypes {
                let host = host.to_string();
                let service = Arc::clone(self);
                handles.push(tokio::spawn(async move {
                    let query = codec::build_query(rand_id(), &host, *qtype)?;
                    let meta = QueryMeta::default();
                    let raw = service
                        .exchange(&meta, &query, false)
                        .await
                        .map_err(std::io::Error::other)?;
                    codec::answer_ips(&raw)
                }));
            }
            let mut collected = Vec::new();
            for handle in handles {
                let ips = handle
                    .await
                    .map_err(|e| std::io::Error::other(format!("dns: resolve task: {e}")))?;
                collected.extend(ips?);
            }
            if collected.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("dns: no addresses for {host:?}"),
                ));
            }
            Ok(order_addresses(collected, strategy))
        };
        tokio::time::timeout(RESOLVE_TIMEOUT_GUARD, fut)
            .await
            .map_err(|_| std::io::Error::other(format!("dns: resolve timeout for {host:?}")))?
    }
}

/// Reference `TransportManager.Start`: every group member must exist, must be
/// a transport that can fail over (`fakeip` and `hosts` cannot), and the
/// dependencies must resolve — what is left over is a cycle, reported with the
/// same text the reference's start loop produces.
fn start_dns_groups(
    servers: &HashMap<String, Arc<ServerConfig>>,
    order: &[String],
) -> anyhow::Result<()> {
    for tag in order {
        let Some(cfg) = servers.get(tag) else {
            continue;
        };
        let Some(group) = cfg.group.as_ref() else {
            continue;
        };
        for member in &group.members {
            let Some(other) = servers.get(member) else {
                anyhow::bail!("group[{tag}]: DNS server not found: {member}");
            };
            let kind = match other.kind {
                Kind::Fakeip => "fakeip",
                Kind::Hosts => "hosts",
                _ => continue,
            };
            anyhow::bail!("group[{tag}]: server type {kind} is not allowed in a group: {member}");
        }
    }
    // white/grey/black walk over the group dependencies; grey is a cycle
    let mut done: HashSet<&str> = HashSet::new();
    for tag in order {
        let mut path: Vec<&str> = Vec::new();
        if let Some(cycle) = group_cycle(servers, tag, &mut path, &mut done) {
            anyhow::bail!("circular server dependency: {}", cycle.join(" -> "));
        }
    }
    Ok(())
}

fn group_cycle<'a>(
    servers: &'a HashMap<String, Arc<ServerConfig>>,
    tag: &'a str,
    path: &mut Vec<&'a str>,
    done: &mut HashSet<&'a str>,
) -> Option<Vec<String>> {
    if done.contains(tag) {
        return None;
    }
    if let Some(at) = path.iter().position(|seen| *seen == tag) {
        let mut cycle: Vec<String> = path[at..].iter().map(|tag| tag.to_string()).collect();
        cycle.push(tag.to_string());
        return Some(cycle);
    }
    path.push(tag);
    let members: Vec<String> = servers
        .get(tag)
        .and_then(|cfg| cfg.group.as_ref())
        .map(|group| group.members.clone())
        .unwrap_or_default();
    for member in members {
        let found = servers.get_key_value(&member).map(|(key, _)| key.as_str());
        let Some(key) = found else { continue };
        if let Some(cycle) = group_cycle(servers, key, path, done) {
            return Some(cycle);
        }
    }
    path.pop();
    done.insert(tag);
    None
}

impl group::Members for DnsService {
    fn exchange(
        self: Arc<Self>,
        tag: String,
        query: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<u8>>> + Send>> {
        Box::pin(async move { self.exchange_member(&tag, &query).await })
    }
}

/// `dns.client_subnet`: a CIDR, or a bare address which the reference turns
/// into a host prefix. Returns the masked address and its prefix length.
fn parse_client_subnet(value: Option<&Value>) -> anyhow::Result<Option<(IpAddr, u8)>> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let Some(raw) = value.as_str() else {
        anyhow::bail!("dns.client_subnet: must be a string");
    };
    let bad = || anyhow::anyhow!("dns.client_subnet: {raw:?} is not an IP prefix");
    let (addr, bits) = match raw.rsplit_once('/') {
        Some((addr, bits)) => (
            transport::is_ip_literal(addr).ok_or_else(bad)?,
            bits.parse().map_err(|_| bad())?,
        ),
        None => {
            let addr = transport::is_ip_literal(raw).ok_or_else(bad)?;
            (addr, if addr.is_ipv4() { 32 } else { 128 })
        }
    };
    if bits > if addr.is_ipv4() { 32 } else { 128 } {
        return Err(bad());
    }
    Ok(Some((mask_host_bits(addr, bits), bits)))
}

/// Zero the host bits, the way `netip.ParsePrefix` stores a prefix.
fn mask_host_bits(addr: IpAddr, bits: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let masked = match bits {
                0 => 0,
                bits => u32::from(v4) & (!0u32 << (32 - bits)),
            };
            IpAddr::V4(masked.into())
        }
        IpAddr::V6(v6) => {
            let masked = match bits {
                0 => 0,
                bits => u128::from(v6) & (!0u128 << (128 - bits)),
            };
            IpAddr::V6(masked.into())
        }
    }
}

pub(crate) fn order_addresses(mut addrs: Vec<IpAddr>, strategy: Strategy) -> Vec<IpAddr> {
    match strategy {
        Strategy::PreferIPv6 | Strategy::IPv6Only => {
            addrs.sort_by_key(|a| if a.is_ipv6() { 0 } else { 1 });
        }
        Strategy::PreferIPv4 | Strategy::IPv4Only | Strategy::AsIs => {
            addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
        }
    }
    addrs
}

fn pick_address(addrs: Vec<IpAddr>, strategy: Strategy) -> Option<IpAddr> {
    order_addresses(addrs, strategy).into_iter().next()
}

fn rand_id() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static COUNTER: AtomicU16 = AtomicU16::new(1);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Process-wide service handle + outbound dialing helper
// ---------------------------------------------------------------------------

static SERVICE: RwLock<Option<Arc<DnsService>>> = RwLock::new(None);
static DEFAULT_DOMAIN_RESOLVER: RwLock<Option<String>> = RwLock::new(None);

/// Install (or clear) the process-wide dns service; called from `start()`.
pub fn set_service(service: Option<Arc<DnsService>>) {
    let mut slot = SERVICE.write().unwrap_or_else(|e| e.into_inner());
    *slot = service;
}

pub fn current() -> Option<Arc<DnsService>> {
    SERVICE.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// `route.default_domain_resolver` tag used when dialing outbound servers
/// (reference `networkManager.DefaultOptions().DomainResolver`).
pub fn set_default_domain_resolver(tag: Option<String>) {
    let mut slot = DEFAULT_DOMAIN_RESOLVER
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *slot = tag;
}

pub fn default_domain_resolver() -> Option<String> {
    DEFAULT_DOMAIN_RESOLVER
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// The `local` transport hands the question to the system resolver.
pub(crate) async fn system_lookup(host: &str) -> Vec<std::net::IpAddr> {
    match tokio::net::lookup_host((host, 0)).await {
        Ok(addrs) => addrs.map(|addr| addr.ip()).collect(),
        Err(_) => Vec::new(),
    }
}
