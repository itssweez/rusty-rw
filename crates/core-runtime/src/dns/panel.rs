//! Remnawave DNS endpoints, static hosts and per-domain fallback groups.
use super::{
    Action, FakeIpStore, Kind, RejectMethod, Rule, ServerConfig, Settings, Strategy, codec,
    mask_host_bits, transport,
};
use crate::route::{
    panel::{Domains, raw_strings, string_list},
    rule_set::RuleSetRegistry,
};
use anyhow::{Context, Result, bail, ensure};
use hickory_proto::rr::{RData, RecordType};
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Dns {
    servers: Vec<Endpoint>,
    hosts: std::collections::BTreeMap<String, Host>,
    #[serde(alias = "clientIP")]
    client_ip: Option<IpAddr>,
    query_strategy: Option<String>,
    disable_cache: bool,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    enable_parallel_query: bool,
    use_system_hosts: bool,
    serve_stale: bool,
    #[serde(rename = "serveExpiredTTL")]
    serve_expired_ttl: u32,
    tag: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Host {
    One(IpAddr),
    Many(Vec<IpAddr>),
    Name(String),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Endpoint {
    Address(String),
    Config(Box<Server>),
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Server {
    address: String,
    id: Option<String>,
    port: Option<u16>,
    #[serde(deserialize_with = "string_list")]
    domains: Option<Vec<String>>,
    query_strategy: Option<String>,
    skip_fallback: bool,
    final_query: bool,
    timeout_ms: Option<u64>,
    disable_cache: Option<bool>,
    serve_stale: Option<bool>,
    #[serde(rename = "serveExpiredTTL")]
    serve_expired_ttl: Option<u32>,
    #[serde(rename = "expectedIPs", deserialize_with = "string_list")]
    expected_ips: Option<Vec<String>>,
    #[serde(rename = "expectIPs", deserialize_with = "string_list")]
    expect_ips: Option<Vec<String>>,
    #[serde(rename = "unexpectedIPs", deserialize_with = "string_list")]
    unexpected_ips: Option<Vec<String>>,
    #[serde(alias = "clientIP")]
    client_ip: Option<IpAddr>,
    tag: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pool<'a> {
    ip_pool: &'a str,
    pool_size: Option<usize>,
}

fn fake_pools(config: Option<&Value>, strategy: Strategy) -> Result<Vec<Arc<FakeIpStore>>> {
    let mut stores: Vec<Arc<FakeIpStore>> = Vec::new();
    if let Some(config) = config {
        let pools = config
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_else(|| std::slice::from_ref(config));
        ensure!(!pools.is_empty(), "fakedns: empty pools");
        for (i, pool) in pools.iter().enumerate() {
            let at = format!("fakedns[{i}]");
            let pool =
                Pool::deserialize(pool).map_err(|_| anyhow::anyhow!("{at}: invalid pool"))?;
            let store = FakeIpStore::panel(pool.ip_pool, pool.pool_size.unwrap_or(65535))
                .map_err(|_| anyhow::anyhow!("{at}: invalid ipPool or poolSize"))?;
            ensure!(
                !stores.iter().any(|other| other.overlaps(&store)),
                "{at}.ipPool: overlapping pools"
            );
            stores.push(Arc::new(store));
        }
    } else {
        let size = if strategy == Strategy::AsIs {
            32768
        } else {
            65535
        };
        if strategy != Strategy::IPv6Only {
            stores.push(Arc::new(FakeIpStore::panel("198.18.0.0/15", size)?));
        }
        if strategy != Strategy::IPv4Only {
            stores.push(Arc::new(FakeIpStore::panel("2001:2::/48", size)?));
        }
    }
    Ok(stores)
}

pub(crate) fn tags(root: &Value) -> HashSet<&str> {
    let dns = &root["dns"];
    dns["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s["tag"].as_str())
        .chain(dns["tag"].as_str())
        .collect()
}

struct Filter {
    matcher: crate::route::Rule,
    expected: bool,
    prefer: bool,
}

pub(super) struct Policy {
    pub disable_cache: bool,
    pub stale_for: Option<Duration>,
    pub client_subnet: Option<(IpAddr, u8)>,
    filters: Vec<Filter>,
}

impl Policy {
    // Xray applies hard exclusions before preferences. A wildcard keeps
    // the previous candidates when a preference would remove all of them.
    pub fn filter(
        &self,
        raw: Vec<u8>,
        qtype: RecordType,
        fallback: bool,
        age: u64,
    ) -> std::io::Result<(Vec<u8>, bool)> {
        if (age == 0 && !fallback && self.filters.is_empty())
            || !matches!(qtype, RecordType::A | RecordType::AAAA)
        {
            return Ok((raw, true));
        }
        let mut msg = codec::parse_message(&raw)?;
        let address = |data: &RData| match data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        };
        let original = msg.answers.len();
        // Xray reports the remaining TTL, or one second during a refresh.
        if age > 0
            && let Some(ttl) = msg.answers.iter().map(|r| r.ttl).min()
        {
            let remaining = u64::from(ttl).saturating_sub(age).max(1) as u32;
            for answer in &mut msg.answers {
                answer.ttl = remaining;
            }
        }
        for filter in &self.filters {
            let keep = |ip: IpAddr| {
                let ctx = crate::route::ConnContext {
                    destination: crate::route::Target::Ip((ip, 0).into()),
                    ..Default::default()
                };
                filter.matcher.matches(&ctx) == filter.expected
            };
            if !filter.prefer
                || msg
                    .answers
                    .iter()
                    .any(|r| address(&r.data).is_some_and(keep))
            {
                msg.answers.retain(|r| address(&r.data).is_none_or(keep));
            }
        }
        let found = msg
            .answers
            .iter()
            .any(|r| address(&r.data).is_some_and(|ip| ip.is_ipv4() == (qtype == RecordType::A)));
        let raw = if age == 0 && msg.answers.len() == original {
            raw
        } else {
            msg.to_vec().map_err(std::io::Error::other)?
        };
        Ok((raw, found))
    }
}

pub(super) struct Client {
    pub server: Arc<ServerConfig>,
    pub strategy: QueryStrategy,
    pub priority: usize,
    domains: Option<Box<Rule>>,
    final_query: bool,
}

#[derive(Default)]
pub(super) struct Hosts {
    exact: HashMap<String, Host>,
    domains: HashMap<String, Host>,
    patterns: Vec<(regex::Regex, Host)>,
}

pub(super) enum Answer<'a> {
    Addresses(Cow<'a, [IpAddr]>),
    Alias(&'a str),
    NotFound,
}

impl Hosts {
    pub fn get(&self, name: &str) -> Option<Answer<'_>> {
        let mut name = name;
        let mut alias = None;
        for _ in 0..=5 {
            let mut addrs: Option<Cow<'_, [IpAddr]>> = None;
            let mut next = None;
            let suffixes =
                std::iter::successors(Some(name), |s| s.split_once('.').map(|(_, tail)| tail))
                    .take_while(|_| !self.domains.is_empty())
                    .filter_map(|s| self.domains.get(s));
            let patterns = self
                .patterns
                .iter()
                .filter_map(|(re, host)| re.is_match(name).then_some(host));
            for host in self
                .exact
                .get(name)
                .into_iter()
                .chain(suffixes)
                .chain(patterns)
            {
                let ips = match host {
                    Host::One(ip) => std::slice::from_ref(ip),
                    Host::Many(ips) => ips.as_slice(),
                    Host::Name(target) if target == "#3" => return Some(Answer::NotFound),
                    Host::Name(target) => {
                        next = Some(target.as_str());
                        continue;
                    }
                };
                match &mut addrs {
                    Some(found) => found.to_mut().extend_from_slice(ips),
                    None => addrs = Some(Cow::Borrowed(ips)),
                }
            }
            if let Some(ips) = addrs {
                return Some(Answer::Addresses(ips));
            }
            let Some(target) = next else {
                return alias.map(Answer::Alias);
            };
            alias = Some(target);
            name = target;
        }
        // Never forward a cyclic replacement to another resolver.
        Some(Answer::NotFound)
    }
}

pub(super) struct Plan {
    pub strategy: QueryStrategy,
    pub clients: Vec<Client>,
    pub hosts: Hosts,
    pub parallel: bool,
    pub bootstrap: Option<Arc<ServerConfig>>,
    defaults: Vec<usize>,
    fallback_on_match: bool,
}

impl Plan {
    // All matching servers precede fallback, even ones marked skipFallback.
    // The usual case without a match borrows the order built at load time.
    pub fn order(&self, meta: &super::QueryMeta, info: &codec::QueryInfo) -> Cow<'_, [usize]> {
        let mut order = Vec::new();
        for (i, client) in self.clients.iter().enumerate() {
            if client
                .domains
                .as_ref()
                .is_some_and(|rule| rule.matches(meta, info))
            {
                order.push(i);
                if client.final_query {
                    return Cow::Owned(order);
                }
            }
        }
        if order.is_empty() {
            return Cow::Borrowed(&self.defaults);
        }
        if self.fallback_on_match {
            let matched = order.len();
            for &i in &self.defaults {
                if order[..matched].binary_search(&i).is_err() {
                    order.push(i);
                }
            }
        }
        Cow::Owned(order)
    }
}

fn subnet(ip: IpAddr) -> (IpAddr, u8) {
    let bits = if ip.is_ipv4() { 24 } else { 96 };
    (mask_host_bits(ip, bits), bits)
}

// Headless Xray probes once per process on the first UseSystem lookup.
static SYSTEM_ROUTES: LazyLock<(bool, bool)> = LazyLock::new(|| {
    let probe = |bind: &str, peer: &str| {
        std::net::UdpSocket::bind(bind)
            .and_then(|socket| socket.connect(peer))
            .is_ok()
    };
    (
        probe("0.0.0.0:0", "192.33.4.12:53"),
        probe("[::]:0", "[2001:500:2::c]:53"),
    )
});

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct QueryStrategy {
    configured: Strategy,
    system: bool,
}

impl QueryStrategy {
    pub fn allows(self, kind: RecordType) -> bool {
        self.allows_on(kind, &SYSTEM_ROUTES)
    }

    fn allows_on(self, kind: RecordType, routes: &LazyLock<(bool, bool)>) -> bool {
        match (kind, self.system) {
            (RecordType::A, true) => routes.0,
            (RecordType::AAAA, true) => routes.1,
            (RecordType::A, false) => self.configured != Strategy::IPv6Only,
            (RecordType::AAAA, false) => self.configured != Strategy::IPv4Only,
            _ => true,
        }
    }
}

fn strategy(value: Option<&str>) -> Result<QueryStrategy> {
    let (configured, system) = match value.unwrap_or("UseIP").to_ascii_lowercase().as_str() {
        "useip" | "use_ip" | "use-ip" => (Strategy::AsIs, false),
        "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4" | "use-ipv4"
        | "use-ip-v4" => (Strategy::IPv4Only, false),
        "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6" | "use-ipv6"
        | "use-ip-v6" => (Strategy::IPv6Only, false),
        "usesys" | "usesystem" | "use_sys" | "use_system" | "use-sys" | "use-system" => {
            (Strategy::AsIs, true)
        }
        _ => bail!("dns.queryStrategy: unsupported strategy"),
    };
    Ok(QueryStrategy { configured, system })
}

pub(super) fn server(tag: String, kind: Kind) -> ServerConfig {
    ServerConfig {
        tag,
        kind,
        server: String::new(),
        port: 0,
        tls: None,
        path: "/dns-query".into(),
        domain_resolver: None,
        timeout: transport::DEFAULT_DNS_TIMEOUT,
        inet4: None,
        inet6: None,
        store: None,
        detour: None,
        hosts: None,
        headers: Vec::new(),
        group: None,
        policy: None,
        fallback: None,
        neighbor_domain: Vec::new(),
    }
}

fn endpoint(entry: &Server, tag: String, at: &str) -> Result<(ServerConfig, bool)> {
    ensure!(
        entry.id.as_deref() != Some("")
            && entry.tag.as_deref() != Some("")
            && entry.port != Some(0),
        "{at}: invalid id, tag or port"
    );
    let address = entry.address.as_str();
    if address.eq_ignore_ascii_case("fakedns") {
        return Ok((server(tag, Kind::Fakeip), true));
    }
    if address == "localhost" {
        return Ok((server(tag, Kind::Local), true));
    }
    let mut local = false;
    let mut port = entry.port;
    let mut path = None;
    let (kind, host) = if let Some((scheme, rest)) = address.split_once("://") {
        let scheme = if let Some(name) = scheme.strip_suffix("+local") {
            local = true;
            name
        } else {
            scheme
        };
        let kind = match scheme {
            "udp" => Kind::Udp,
            "tcp" => Kind::Tcp,
            "tls" => Kind::Tls,
            "https" => Kind::Https,
            "quic" => Kind::Quic,
            "h3" => Kind::H3,
            _ => bail!("{at}.address: unsupported DNS transport"),
        };
        let invalid = || anyhow::anyhow!("{at}.address: invalid DNS URL");
        let uri = address.parse::<http::Uri>().ok().ok_or_else(invalid)?;
        let host = uri.host().filter(|s| !s.is_empty()).ok_or_else(invalid)?;
        ensure!(
            !rest.contains('#') && uri.authority().is_some_and(|a| !a.as_str().contains('@')),
            "{at}.address: invalid DNS URL"
        );
        if let Some(p) = uri.port_u16() {
            ensure!(
                p != 0 && port.is_none_or(|value| value == p),
                "{at}.port: conflicting DNS ports"
            );
            port = Some(p);
        } else if uri.authority().is_some_and(|a| a.as_str() != host) {
            bail!("{at}.address: invalid DNS port");
        }
        if let Some(p) = uri.path_and_query().filter(|p| p.as_str() != "/") {
            ensure!(
                matches!(kind, Kind::Https | Kind::H3),
                "{at}.address: path requires DNS over HTTPS"
            );
            path = Some(p.to_string());
        }
        (kind, host.trim_matches(['[', ']']).to_owned())
    } else {
        ensure!(
            address.parse::<IpAddr>().is_ok(),
            "{at}.address: expected DNS IP or URL"
        );
        (Kind::Udp, address.to_owned())
    };
    let mut cfg = server(tag, kind);
    cfg.server = host;
    cfg.port = port.unwrap_or(match kind {
        Kind::Https | Kind::H3 => 443,
        Kind::Tls | Kind::Quic => 853,
        _ => 53,
    });
    if let Some(path) = path {
        cfg.path = path;
    }
    cfg.timeout = Duration::from_millis(entry.timeout_ms.filter(|&ms| ms > 0).unwrap_or(4000));
    if matches!(kind, Kind::Tls | Kind::Https | Kind::Quic | Kind::H3) {
        let options = serde_json::json!({"tls":{"enabled":true}});
        cfg.tls = crate::tls_client::TlsOptions::from_outbound(
            options.as_object().unwrap(),
            &cfg.server,
            at,
        )?;
    }
    Ok((cfg, local))
}

fn rule() -> Rule {
    Rule {
        strategy: Strategy::AsIs,
        client_subnet: None,
        inbound: Vec::new(),
        query_type: Vec::new(),
        domain: Vec::new(),
        domain_suffix: Vec::new(),
        domain_keyword: Vec::new(),
        domain_regex: Vec::new(),
        ip_cidr: Vec::new(),
        source_ip_cidr: Vec::new(),
        source_mac: Vec::new(),
        source_hostname: Vec::new(),
        network: Vec::new(),
        rule_sets: Vec::new(),
        invert: false,
        match_response: false,
        action: Action::Route {
            server: String::new(),
            rewrite_ttl: None,
            disable_cache: false,
        },
        reject_method: RejectMethod::Refused,
        sub_rules: Vec::new(),
        logical: false,
        mode_or: false,
    }
}

pub(super) fn domain_rule(domains: Domains, registry: &RuleSetRegistry) -> Result<Rule> {
    let mut out = rule();
    let mut alternatives = Vec::new();
    if !domains.exact.is_empty() {
        alternatives.push(Rule {
            domain: domains.exact,
            ..rule()
        });
    }
    if !domains.suffix.is_empty() {
        alternatives.push(Rule {
            domain_suffix: super::rules::normalize_suffixes(domains.suffix),
            ..rule()
        });
    }
    if !domains.keyword.is_empty() {
        alternatives.push(Rule {
            domain_keyword: domains.keyword,
            ..rule()
        });
    }
    if !domains.regex.is_empty() {
        alternatives.push(Rule {
            domain_regex: domains.regex,
            ..rule()
        });
    }
    if !domains.sets.is_empty() {
        alternatives.push(Rule {
            rule_sets: registry.resolve(&domains.sets)?,
            ..rule()
        });
    }
    if alternatives.len() == 1 {
        out = alternatives.pop().unwrap();
    } else {
        out.logical = true;
        out.mode_or = true;
        out.sub_rules = alternatives;
    }
    Ok(out)
}

pub(super) fn build(root: &Value, registry: &RuleSetRegistry) -> Result<Option<Settings>> {
    let mut outbounds = HashMap::new();
    for (i, entry) in root["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        if entry["protocol"] == "dns" {
            let tag = entry["tag"].as_str().unwrap_or_default();
            let at = format!("outbounds[{i}].settings");
            let policy = super::outbound::Policy::build(entry.get("settings"), registry, &at)?;
            // Only the first anonymous exit can be reached, as the default.
            if i == 0 || !tag.is_empty() {
                outbounds.insert(tag.to_owned(), policy);
            }
        }
    }
    ensure!(
        root.get("fakeDns").is_none() || root.get("fakedns").is_none(),
        "fakeDns: duplicate pools"
    );
    let pools = root.get("fakeDns").or_else(|| root.get("fakedns"));
    ensure!(
        root["dns"].get("script").is_none(),
        "dns.script: unsupported"
    );
    let dns = match root.get("dns") {
        Some(value) => Dns::deserialize(value)
            .map_err(|_| anyhow::anyhow!("dns: invalid settings, hosts or server"))?,
        None if matches!(
            root["routing"]["domainStrategy"].as_str(),
            Some("IPIfNonMatch" | "IPOnDemand")
        ) && root["routing"]["rules"]
            .as_array()
            .is_some_and(|rules| rules.iter().any(|r| r.get("ip").is_some())) =>
        {
            Dns::default()
        }
        None if !outbounds.is_empty() || pools.is_some() => Dns::default(),
        None => return Ok(None),
    };
    ensure!(dns.tag.as_deref() != Some(""), "dns.tag: empty tag");
    let global = strategy(dns.query_strategy.as_deref())?;
    let mut servers = HashMap::new();
    let mut hosts = Hosts::default();
    for (domain, mut host) in dns.hosts {
        match &mut host {
            Host::Many(ips) => ensure!(!ips.is_empty(), "dns.hosts: empty address list"),
            Host::Name(name) if name != "#3" => {
                if name.ends_with('.') {
                    name.pop();
                }
                ensure!(
                    !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                        && hickory_proto::rr::Name::from_ascii(&*name).is_ok(),
                    "dns.hosts: invalid replacement name"
                );
                name.make_ascii_lowercase();
            }
            _ => {}
        }
        if let Some(expr) = domain.strip_prefix("regexp:") {
            ensure!(!expr.is_empty(), "dns.hosts: empty expression");
            let re = regex::Regex::new(expr).context("dns.hosts: invalid expression")?;
            hosts.patterns.push((re, host));
            continue;
        }
        let (table, name) = match domain.strip_prefix("domain:") {
            Some(name) => (&mut hosts.domains, name),
            None => (
                &mut hosts.exact,
                domain.strip_prefix("full:").unwrap_or(&domain),
            ),
        };
        ensure!(
            !name.is_empty()
                && !name.contains(['*', ':'])
                && table.insert(name.to_lowercase(), host).is_none(),
            "dns.hosts: expected unique hostnames"
        );
    }
    if dns.use_system_hosts {
        let text = std::fs::read_to_string(transport::default_hosts_path())
            .context("dns.useSystemHosts: cannot read system hosts")?;
        for (name, mut ips) in transport::parse_hosts(&text) {
            let host = hosts
                .exact
                .entry(name)
                .or_insert_with(|| Host::Many(Vec::new()));
            match host {
                Host::Many(found) => found.append(&mut ips),
                Host::One(ip) => {
                    ips.insert(0, *ip);
                    *host = Host::Many(ips);
                }
                Host::Name(_) => {}
            }
        }
    }
    let mut entries: Vec<Server> = dns
        .servers
        .into_iter()
        .map(|e| match e {
            Endpoint::Address(address) => Server {
                address,
                ..Server::default()
            },
            Endpoint::Config(server) => *server,
        })
        .collect();
    if entries.is_empty() {
        entries.push(Server {
            address: "localhost".into(),
            ..Server::default()
        });
    }
    let default = root["outbounds"][0]["tag"].as_str().unwrap_or_default();
    let dns_tags = tags(root);
    let mut detours = Vec::new();
    if !dns_tags.is_empty() {
        for (i, r) in root["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if raw_strings(&r["inboundTag"]).any(|tag| dns_tags.contains(tag)) {
                detours.push(crate::route::panel::dns_rule(r, registry, i)?);
            }
        }
    }
    let mut defaults = Vec::new();
    let mut clients = Vec::with_capacity(entries.len());
    let mut priorities = HashMap::new();
    let mut bootstrap_hosts = transport::Hosts::default();
    for (i, entry) in entries.iter_mut().enumerate() {
        let at = format!("dns.servers[{i}]");
        let (mut cfg, local) = endpoint(entry, format!("dns-{i}"), &at)?;
        let query = strategy(entry.query_strategy.as_deref())?;
        ensure!(
            query.configured == Strategy::AsIs
                || global.configured == Strategy::AsIs
                || query == global,
            "{at}.queryStrategy: conflicting query strategy"
        );
        let priority = if dns.enable_parallel_query {
            // Xray groups adjacent servers by policy, independent of list order.
            let normalized = |v: &str| v.trim().to_ascii_lowercase();
            let lists = [
                &entry.domains,
                &entry.expected_ips,
                &entry.expect_ips,
                &entry.unexpected_ips,
            ]
            .map(|values| {
                let mut keys: Vec<_> = values.iter().flatten().map(|s| normalized(s)).collect();
                keys.sort_unstable();
                keys
            });
            let key = (
                entry.client_ip,
                entry.skip_fallback,
                normalized(entry.query_strategy.as_deref().unwrap_or_default()),
                normalized(entry.tag.as_deref().unwrap_or_default()),
                lists,
            );
            let next = priorities.len();
            *priorities.entry(key).or_insert(next)
        } else {
            i
        };
        let domains = entry
            .domains
            .take()
            .filter(|v| !v.is_empty())
            .map(|domains| {
                let names = Domains::parse(domains, &format!("{at}.domains"), false)?;
                domain_rule(names, registry).map(Box::new)
            })
            .transpose()?;
        let expected = entry
            .expected_ips
            .take()
            .filter(|v| !v.is_empty())
            .or_else(|| entry.expect_ips.take());
        let mut filters = Vec::new();
        for (expected, values) in [(true, expected), (false, entry.unexpected_ips.take())] {
            let Some(mut values) = values else { continue };
            let count = values.len();
            values.retain(|v| v != "*");
            if !values.is_empty() {
                let prefer = values.len() < count;
                let matcher = crate::route::Rule::panel_ips(values, registry, &at)?;
                filters.push(Filter {
                    matcher,
                    expected,
                    prefer,
                });
            }
        }
        filters.sort_by_key(|filter| filter.prefer);
        let stale_for = entry.serve_stale.unwrap_or(dns.serve_stale).then(|| {
            match entry.serve_expired_ttl.unwrap_or(dns.serve_expired_ttl) {
                0 => Duration::MAX,
                seconds => Duration::from_secs(u64::from(seconds)),
            }
        });
        cfg.policy = Some(Policy {
            disable_cache: entry.disable_cache.unwrap_or(dns.disable_cache),
            stale_for,
            client_subnet: entry.client_ip.map(subnet),
            filters,
        });
        if !local {
            let tag = entry
                .tag
                .as_deref()
                .or(dns.tag.as_deref())
                .unwrap_or_default();
            let mut via = default;
            if !tag.is_empty() && !detours.is_empty() {
                use crate::route::{ConnContext, Target, rule::Action};
                let ctx = ConnContext {
                    inbound: Some(tag.to_owned()),
                    network: match cfg.kind {
                        Kind::Udp | Kind::Quic | Kind::H3 => "udp",
                        _ => "tcp",
                    },
                    destination: match cfg.server.parse::<IpAddr>() {
                        Ok(ip) => Target::Ip((ip, cfg.port).into()),
                        Err(_) => Target::Domain(cfg.server.clone(), cfg.port),
                    },
                    ..Default::default()
                };
                if let Some(Action::Route { outbound, .. }) =
                    detours.iter().find(|r| r.matches(&ctx)).map(|r| r.action())
                {
                    via = outbound;
                }
            }
            cfg.detour = Some(via.to_owned());
        }
        if !matches!(cfg.kind, Kind::Local | Kind::Fakeip) && cfg.server.parse::<IpAddr>().is_err()
        {
            let name = cfg.server.to_lowercase();
            cfg.domain_resolver = Some(match hosts.get(&name) {
                Some(Answer::Addresses(ips)) => {
                    bootstrap_hosts.predefined.push((name, ips.into_owned()));
                    "dns-hosts".into()
                }
                Some(Answer::NotFound) => bail!("{at}: DNS server blocked by dns.hosts"),
                alias => {
                    if let Some(Answer::Alias(target)) = alias {
                        cfg.server = target.to_owned();
                    }
                    servers
                        .entry("dns-bootstrap".into())
                        .or_insert_with(|| Arc::new(server("dns-bootstrap".into(), Kind::Local)));
                    "dns-bootstrap".into()
                }
            });
        }
        let server = Arc::new(cfg);
        servers.insert(server.tag.clone(), Arc::clone(&server));
        clients.push(Client {
            server,
            domains,
            priority,
            strategy: query,
            final_query: entry.final_query,
        });
        if !entry.skip_fallback && !dns.disable_fallback {
            defaults.push(i);
        }
    }
    if !bootstrap_hosts.predefined.is_empty() {
        let mut cfg = server("dns-hosts".into(), Kind::Hosts);
        cfg.hosts = Some(bootstrap_hosts);
        servers.insert(cfg.tag.clone(), Arc::new(cfg));
    }
    let fallback_on_match = !defaults.is_empty() && !dns.disable_fallback_if_match;
    if defaults.is_empty() {
        // Xray uses its first client when neither rules nor fallback select one.
        defaults.push(0);
    }
    if let Some(i) = defaults.iter().position(|&i| clients[i].final_query) {
        defaults.truncate(i + 1);
    }
    let fake_stores = if pools.is_some() || clients.iter().any(|c| c.server.is_fakeip()) {
        fake_pools(pools, global.configured)?
    } else {
        Vec::new()
    };
    // A fake-only profile still needs real addresses to dial proxy hosts.
    let bootstrap = clients
        .iter()
        .all(|c| c.server.is_fakeip())
        .then(|| Arc::new(server("dns-bootstrap".into(), Kind::Local)));
    let final_tag = String::from("dns-default");
    let mut group = server(final_tag.clone(), Kind::Group);
    group.fallback = Some(Box::new(Plan {
        strategy: global,
        clients,
        defaults,
        fallback_on_match,
        hosts,
        parallel: dns.enable_parallel_query,
        bootstrap,
    }));
    servers.insert(final_tag.clone(), Arc::new(group));
    Ok(Some(Settings {
        fake_stores,
        outbounds,
        servers,
        rules: Vec::new(),
        final_tag,
        strategy: global.configured,
        disable_cache: false,
        serve_stale: false,
        client_subnet: dns.client_ip.map(subnet),
    }))
}
