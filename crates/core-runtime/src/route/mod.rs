//! Routing engine: rule walk with actions (route / route-options / reject /
//! hijack-dns / sniff / resolve), connection context, and outbound dispatch.

pub mod mmap_set;
pub mod neighbor;
pub(crate) mod panel;
pub use panel::{archive_url, asset_tag, set_name};
pub mod process;
mod recheck;
mod reverse;
pub mod rule;
pub mod rule_set;
pub mod rule_set_index;
pub mod rule_set_remote;
pub mod sniff;
mod sniff_quic;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use crate::inbound::Target;
pub use rule::{
    Action, RejectFlood, RejectMethod, ResolveAction, RouteOptions, Rule, apply_route_options,
};

use crate::dns::{self, QueryMeta};
use crate::inbound::{AnyStream, Conn};
use crate::logging;
use crate::outbound::block::Block;
use crate::outbound::direct::Direct;
use crate::outbound::hysteria2::Hysteria2;
use crate::outbound::masque::Masque;
use crate::outbound::proxy::{HttpOut, Socks};
use crate::outbound::secure::{Trojan, Vless};
use crate::outbound::shadowsocks::stream::Shadowsocks;
use crate::outbound::urltest::Urltest;
use crate::outbound::vmess::Vmess;
use crate::outbound::wireguard::WireGuard;

/// Result of a completed rule walk for one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Outbound(usize),
    HijackDns,
}

/// A denied UDP flow has no upstream socket. Freedom drains for a fixed
/// duration, whereas a silent blackhole drains until inactivity.
pub(crate) enum UdpDial {
    Socket(tokio::net::UdpSocket),
    /// The peer inside the tunnel, distinct from the local UDP bridge.
    Tunnel(tokio::net::UdpSocket, SocketAddr),
    Blocked(Duration),
    Blackhole,
}

impl UdpDial {
    pub(crate) fn into_socket(self) -> io::Result<tokio::net::UdpSocket> {
        match self {
            Self::Socket(socket) | Self::Tunnel(socket, _) => Ok(socket),
            _ => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "blocked by outbound",
            )),
        }
    }
}

/// Preserve the actual peer or a finalRules block through Freedom detours.
#[derive(Default)]
pub(crate) struct DialInfo {
    pub peer: Option<SocketAddr>,
    pub blocked: bool,
}

pub(crate) type TrackedDial<'a> = (&'a ConnContext, &'a mut DialInfo);

/// Sniff outcome recorded on the context for duplicate-skip logic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffError {
    NeedMore,
    Failed(String),
}

/// Per-connection metadata visible to rule matchers and actions.
#[derive(Debug, Clone)]
pub struct ConnContext {
    pub inbound: Option<String>,
    pub source: SocketAddr,
    pub local: Option<SocketAddr>,
    pub vless_route: Option<u16>,
    pub http_attrs: Option<Arc<HashMap<String, String>>>,
    pub destination: Target,
    pub origin_destination: Option<Target>,
    pub network: &'static str,
    pub protocol: Option<String>,
    pub domain: Option<String>,
    pub auth_user: Option<String>,
    pub client: Option<String>,
    pub destination_addresses: Vec<IpAddr>,
    pub fakeip: bool,
    pub dns_outbound: Option<Arc<str>>,
    pub watched: bool,
    pub sniff_prefix: Vec<u8>,
    pub sniff_error: Option<SniffError>,
    pub sniffer_names: Vec<String>,
    /// A packet sniff that wants another datagram: how long to wait for it.
    pub sniff_timeout: Option<Duration>,
    pub ip_version: Option<u8>,
    pub route_original_destination: Option<Target>,
    /// Effective target of the recorded Freedom chain, retained for policy rechecks.
    pub freedom_redirect: Option<Box<Target>>,
    /// `route.find_neighbor`: the client's hardware address, when the
    /// neighbour tables know it.
    pub source_mac: Option<neighbor::MacAddr>,
    /// `route.find_neighbor`: the client's DHCP hostname.
    pub source_hostname: Option<String>,
    /// `route.find_process`: the process that opened the connection.
    pub process: Option<process::ProcessInfo>,
    pub udp_timeout: Option<Duration>,
    pub udp_disable_domain_unmapping: Option<bool>,
    pub tls_fragment: Option<bool>,
    pub tls_record_fragment: Option<bool>,
}

use std::net::IpAddr;

impl Default for ConnContext {
    fn default() -> Self {
        Self {
            inbound: None,
            local: None,
            vless_route: None,
            http_attrs: None,
            source: SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            destination: Target::Ip(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                0,
            )),
            origin_destination: None,
            network: "tcp",
            protocol: None,
            domain: None,
            auth_user: None,
            client: None,
            destination_addresses: Vec::new(),
            fakeip: false,
            dns_outbound: None,
            watched: false,
            sniff_prefix: Vec::new(),
            sniff_error: None,
            sniffer_names: Vec::new(),
            sniff_timeout: None,
            ip_version: None,
            route_original_destination: None,
            freedom_redirect: None,
            source_mac: None,
            source_hostname: None,
            process: None,
            udp_timeout: None,
            udp_disable_domain_unmapping: None,
            tls_fragment: None,
            tls_record_fragment: None,
        }
    }
}

impl ConnContext {
    pub fn new(
        inbound: &str,
        source: SocketAddr,
        destination: Target,
        network: &'static str,
    ) -> Self {
        Self {
            inbound: Some(inbound.to_string()),
            source,
            destination,
            network,
            ..Default::default()
        }
    }
}

pub enum Outbound {
    Direct(Direct),
    Loopback(String),
    Portal(crate::outbound::secure::Portal),
    Freedom(crate::outbound::freedom::Freedom),
    Block(Block),
    Dns(Arc<str>),
    Socks(Socks),
    Http(HttpOut),
    Shadowsocks(Shadowsocks),
    Vless(Vless),
    Trojan(Trojan),
    Vmess(Vmess),
    Hysteria2(Hysteria2),
    Masque(Arc<Masque>),
    WireGuard(WireGuard),
    Urltest(Urltest),
}

impl Outbound {
    pub async fn connect(&self, router: &Router, target: &Target) -> io::Result<Conn> {
        match self {
            Outbound::Urltest(urltest) => urltest.connect(router, target).await,
            _ => self.connect_peer(target, None).await,
        }
    }

    pub(crate) async fn connect_peer(
        &self,
        target: &Target,
        tracked: Option<TrackedDial<'_>>,
    ) -> io::Result<Conn> {
        match self {
            Outbound::Direct(direct) => direct.connect(target, tracked).await.map(Conn::Plain),
            Outbound::Freedom(f) => f.connect(target, tracked).await.map(Conn::Plain),
            Outbound::Portal(p) => p.connect(target).await.map(Conn::Plain),
            Outbound::Loopback(_) => Err(io::Error::other("loopback requires routing")),
            Outbound::Dns(_) => Err(io::Error::other("dns: outbound requires a DNS query")),
            Outbound::Block(block) => block.connect().map(Conn::Plain),
            Outbound::Socks(socks) => socks.connect(target).await.map(Conn::Plain),
            Outbound::Http(http) => http.connect(target).await.map(Conn::Plain),
            Outbound::Shadowsocks(ss) => ss
                .connect(target)
                .await
                .map(|(reader, writer)| Conn::Shadowsocks(Box::new(reader), writer)),
            Outbound::Vless(vless) => vless.connect(target).await.map(Conn::Plain),
            Outbound::Trojan(trojan) => trojan.connect(target).await.map(Conn::Plain),
            Outbound::Vmess(vmess) => vmess.connect(target).await.map(Conn::Plain),
            Outbound::Hysteria2(hy2) => hy2.connect(target).await.map(Conn::Plain),
            Outbound::Masque(masque) => masque.connect(target).await.map(Conn::Plain),
            Outbound::WireGuard(wg) => wg.connect(target).await.map(Conn::Plain),
            Outbound::Urltest(_) => Err(io::Error::other("proxy hop must be a concrete outbound")),
        }
    }

    /// UDP dial; only outbounds that can carry datagrams implement it.
    pub async fn connect_udp(
        &self,
        router: &Router,
        target: &Target,
    ) -> io::Result<tokio::net::UdpSocket> {
        match self {
            Outbound::Urltest(urltest) => urltest.connect_udp(router, target).await,
            _ => self.connect_udp_peer(target).await,
        }
    }

    pub(crate) async fn connect_udp_peer(
        &self,
        target: &Target,
    ) -> io::Result<tokio::net::UdpSocket> {
        self.connect_udp_flow(target, None).await?.into_socket()
    }

    pub(crate) async fn connect_udp_flow(
        &self,
        target: &Target,
        inbound: Option<&str>,
    ) -> io::Result<UdpDial> {
        let socket = match self {
            Outbound::Direct(direct) => return direct.connect_udp(target, inbound).await,
            Outbound::Freedom(f) => return f.connect_udp(target, inbound).await,
            Outbound::Portal(p) => p.connect_udp(target).await,
            Outbound::Socks(socks) => socks.connect_udp(target).await,
            Outbound::Shadowsocks(ss) => ss.connect_udp(target).await,
            Outbound::Hysteria2(hy2) => hy2.connect_udp(target).await,
            Outbound::Masque(masque) => masque.connect_udp(target).await,
            Outbound::Vless(vless) => vless.connect_udp(target).await,
            Outbound::Vmess(vmess) => vmess.connect_udp(target).await,
            Outbound::Trojan(trojan) => trojan.connect_udp(target).await,
            Outbound::WireGuard(wg) => {
                let (sock, peer) = wg.connect_udp(target).await?;
                return Ok(UdpDial::Tunnel(sock, peer));
            }
            Outbound::Block(Block::Silent) => return Ok(UdpDial::Blackhole),
            Outbound::Block(block) => block.connect_udp().await,
            _ => Err(io::Error::other("udp not supported by this outbound")),
        }?;
        Ok(UdpDial::Socket(socket))
    }

    pub fn apply_dial_defaults(
        &mut self,
        default_mark: Option<u32>,
        default_interface: Option<&str>,
    ) {
        if let Some(dial) = self.dial_mut() {
            if dial.routing_mark.is_none() {
                dial.routing_mark = default_mark;
            }
            if dial.bind_interface.is_none() {
                dial.bind_interface = default_interface.map(str::to_string);
            }
        }
    }

    fn dial_mut(&mut self) -> Option<&mut crate::outbound::dial::DialOptions> {
        match self {
            Outbound::Direct(d) => Some(&mut d.dial),
            Outbound::Freedom(f) => Some(&mut f.direct.dial),
            Outbound::Vless(v) => Some(&mut v.dial),
            Outbound::Trojan(t) => Some(&mut t.dial),
            Outbound::Shadowsocks(s) => Some(&mut s.dial),
            Outbound::Vmess(m) => Some(&mut m.dial),
            Outbound::Hysteria2(h) => Some(&mut h.dial),
            Outbound::Socks(s) => Some(&mut s.dial),
            Outbound::Http(h) => Some(&mut h.dial),
            _ => None,
        }
    }

    pub fn detour(&self) -> Option<&str> {
        match self {
            Outbound::Direct(d) => d.dial.detour.as_deref(),
            Outbound::Freedom(f) => f.direct.dial.detour.as_deref(),
            Outbound::Vless(v) => v.dial.detour.as_deref(),
            Outbound::Trojan(t) => t.dial.detour.as_deref(),
            Outbound::Shadowsocks(s) => s.dial.detour.as_deref(),
            Outbound::Vmess(m) => m.dial.detour.as_deref(),
            Outbound::Hysteria2(h) => h.dial.detour.as_deref(),
            Outbound::Socks(s) => s.dial.detour.as_deref(),
            Outbound::Http(h) => h.dial.detour.as_deref(),
            _ => None,
        }
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, Outbound::Direct(_) | Outbound::Block(_))
    }

    fn build(obj: &Value, at: &str) -> anyhow::Result<Outbound> {
        let ty = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}: missing type"))?;
        let obj = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: must be an object"))?;
        match ty {
            "direct" => Ok(Outbound::Direct(Direct::build(obj, at)?)),
            "block" => Ok(Outbound::Block(Block::Silent)),
            "socks" => Ok(Outbound::Socks(Socks::build(obj, at)?)),
            "http" => Ok(Outbound::Http(HttpOut::build(obj, at)?)),
            "shadowsocks" => Ok(Outbound::Shadowsocks(Shadowsocks::build(obj, at)?)),
            "vless" => Ok(Outbound::Vless(Vless::build(obj, at)?)),
            "trojan" => Ok(Outbound::Trojan(Trojan::build(obj, at)?)),
            "vmess" => Ok(Outbound::Vmess(Vmess::build(obj, at)?)),
            "hysteria2" => Ok(Outbound::Hysteria2(Hysteria2::build(obj, at)?)),
            "masque" => Ok(Outbound::Masque(Masque::build(obj, at)?)),
            other => Err(anyhow::anyhow!(
                "{at}: outbound type {other:?} not implemented yet"
            )),
        }
    }
}

/// `route` section fields accepted by check but not yet honored at runtime.
/// `route.rule_set`: the inline, local and remote variants. Inline and local
/// sets load here; a remote set needs the downloader and is reported instead of
/// being silently ignored.
pub(crate) fn build_rule_sets(
    route: &serde_json::Map<String, Value>,
    clients: &crate::http_client::Registry,
) -> anyhow::Result<rule_set::RuleSetRegistry> {
    let Some(list) = route.get("rule_set").filter(|value| !value.is_null()) else {
        return Ok(Default::default());
    };
    let entries = list
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("route.rule_set: must be an array"))?;
    let mut registry = rule_set::RuleSetRegistry::new();
    let mut remotes = rule_set_remote::RemoteRegistry::new();
    for (i, entry) in entries.iter().enumerate() {
        let at = format!("route.rule_set[{i}]");
        let entry = entry
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: must be an object"))?;
        let ty = entry
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("inline");
        let tags = rule_set_tags(entry, &at)?;
        let use_mmap = entry.get("mmap").and_then(Value::as_bool).unwrap_or(false);
        let mode_str = entry.get("mode").and_then(Value::as_str).unwrap_or("auto");
        let mode = match mode_str {
            "memory" => mmap_set::MmapMode::Memory,
            "mmap" => mmap_set::MmapMode::Mmap,
            _ => mmap_set::MmapMode::Auto,
        };

        match ty {
            "inline" => {
                let rules = entry
                    .get("rules")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if use_mmap {
                    let mut compiler = mmap_set::RuleSetCompiler::new();
                    let tsrs_bytes = compiler.compile(&rules)?;
                    let cache_file = entry.get("cache_file").and_then(Value::as_str);
                    let target_path = if let Some(cf) = cache_file {
                        std::path::PathBuf::from(cf)
                    } else {
                        rule_set_remote::default_tsrs_cache_path(&tags[0])
                    };
                    if let Some(parent) = target_path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let already_identical = target_path.exists()
                        && std::fs::read(&target_path).is_ok_and(|existing| existing == tsrs_bytes);
                    if !already_identical {
                        std::fs::write(&target_path, &tsrs_bytes)?;
                    }
                    let mmap_set = std::sync::Arc::new(mmap_set::MmapRuleSet::open_with_mode(
                        &target_path,
                        mode,
                    )?);
                    logging::info(format_args!(
                        "compiled and mmapped inline rule-set {}",
                        tags.join(",")
                    ));
                    registry.insert(std::sync::Arc::new(rule_set::RuleSet::new_with_mmap(
                        tags, mmap_set,
                    )));
                } else {
                    logging::info(format_args!("loaded rule-set {}", tags.join(",")));
                    registry.insert(std::sync::Arc::new(rule_set::RuleSet::new(tags, rules)));
                }
            }
            "local" => {
                let path = entry.get("path").and_then(Value::as_str).unwrap_or("");
                let resolved_path = resolve_rule_set_path(path, &tags);
                let data = std::fs::read(&resolved_path)
                    .map_err(|err| anyhow::anyhow!("{at}: read {path}: {err}"))?;
                if data.starts_with(b"TSRS") {
                    let mmap_set = std::sync::Arc::new(mmap_set::MmapRuleSet::open_with_mode(
                        &resolved_path,
                        mode,
                    )?);
                    logging::info(format_args!(
                        "loaded rule-set {} via mmap from {}",
                        tags.join(","),
                        resolved_path
                    ));
                    registry.insert(std::sync::Arc::new(rule_set::RuleSet::new_with_mmap(
                        tags, mmap_set,
                    )));
                } else {
                    let rules = parse_rule_set_payload(&data, entry, &at)?;
                    if use_mmap {
                        let mut compiler = mmap_set::RuleSetCompiler::new();
                        let tsrs_bytes = compiler.compile(&rules)?;
                        let cache_file = entry.get("cache_file").and_then(Value::as_str);
                        let target_path = if let Some(cf) = cache_file {
                            std::path::PathBuf::from(cf)
                        } else {
                            rule_set_remote::default_tsrs_cache_path(&tags[0])
                        };
                        if let Some(parent) = target_path.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        let already_identical = target_path.exists()
                            && std::fs::read(&target_path)
                                .is_ok_and(|existing| existing == tsrs_bytes);
                        if !already_identical {
                            std::fs::write(&target_path, &tsrs_bytes)?;
                        }
                        let mmap_set = std::sync::Arc::new(mmap_set::MmapRuleSet::open_with_mode(
                            &target_path,
                            mode,
                        )?);
                        logging::info(format_args!(
                            "compiled and mmapped rule-set {} ({} rules)",
                            tags.join(","),
                            rules.len()
                        ));
                        registry.insert(std::sync::Arc::new(rule_set::RuleSet::new_with_mmap(
                            tags, mmap_set,
                        )));
                    } else {
                        logging::info(format_args!("loaded rule-set {}", tags.join(",")));
                        registry.insert(std::sync::Arc::new(rule_set::RuleSet::new(tags, rules)));
                    }
                }
            }
            "remote" => {
                let url = entry
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .replace("{tag}", &tags[0]);
                if url.is_empty() {
                    anyhow::bail!("{at}: missing url");
                }
                let client_spec = entry.get("http_client").filter(|v| !v.is_null());
                let detour = entry
                    .get("download_detour")
                    .and_then(Value::as_str)
                    .filter(|tag| !tag.is_empty());
                let client = if client_spec.is_some() {
                    if detour.is_some() {
                        anyhow::bail!(
                            "{at}: http_client is conflict with deprecated download_detour field"
                        );
                    }
                    let spec = clients.resolve(client_spec, &at)?;
                    crate::http_client::HttpClient::from_config(spec.as_ref(), &at)?
                } else if let Some(detour) = detour {
                    logging::warn(format_args!(
                        "{at}: download_detour is deprecated, use http_client"
                    ));
                    let mut wrapper = serde_json::Map::new();
                    wrapper.insert("detour".into(), Value::String(detour.into()));
                    crate::http_client::HttpClient::from_config(Some(&Value::Object(wrapper)), &at)?
                } else {
                    let spec = clients.default_client(route)?;
                    crate::http_client::HttpClient::from_config(spec.as_ref(), &at)?
                };
                let update_interval = crate::outbound::urltest::parse_duration(
                    entry.get("update_interval"),
                    std::time::Duration::ZERO,
                    &at,
                )?;
                let cache_interval = crate::outbound::urltest::parse_duration(
                    entry.get("cache_interval"),
                    std::time::Duration::ZERO,
                    &at,
                )?;
                let delta_update = entry
                    .get("delta_update")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let cache_file = entry
                    .get("cache_file")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let initial_path = entry
                    .get("initial_path")
                    .and_then(Value::as_str)
                    .filter(|path| !path.is_empty())
                    .and_then(|path| std::path::absolute(resolve_rule_set_path(path, &tags)).ok())
                    .map(|path| path.to_string_lossy().replace('\\', "/"));
                let set = std::sync::Arc::new(rule_set::RuleSet::new(tags.clone(), Vec::new()));
                remotes.push(rule_set_remote::RemoteRuleSet {
                    tags: tags.clone(),
                    spec: rule_set_remote::RemoteSpec {
                        url,
                        initial_path,
                        update_interval,
                        client,
                        format: entry
                            .get("format")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        mmap: use_mmap,
                        delta_update,
                        cache_interval,
                        cache_file,
                        mode,
                    },
                    set: set.clone(),
                    etag: None,
                    last_updated: None,
                });
                registry.insert(set);
            }
            other => anyhow::bail!("{at}: unknown rule-set type: {other}"),
        }
    }
    registry.attach_remotes(remotes);
    Ok(registry)
}

/// `option.RuleSet.tag`: a listable of non-empty strings.
fn rule_set_tags(entry: &serde_json::Map<String, Value>, at: &str) -> anyhow::Result<Vec<String>> {
    let mut tags = Vec::new();
    match entry.get("tag") {
        Some(Value::String(text)) => tags.push(text.clone()),
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(text) = item.as_str() {
                    tags.push(text.to_string());
                }
            }
        }
        _ => {}
    }
    if tags.is_empty() || tags.iter().any(|tag| tag.is_empty()) {
        anyhow::bail!("{at}: missing tag");
    }
    Ok(tags)
}

/// A multi-tag set interpolates `{tag}` per tag; the first tag loads by default.
fn resolve_rule_set_path(path: &str, tags: &[String]) -> String {
    if !path.contains("{tag}") {
        return path.to_string();
    }
    path.replace("{tag}", &tags[0])
}

/// The payload of a local rule set: the binary container or the source JSON.
fn parse_rule_set_payload(
    data: &[u8],
    entry: &serde_json::Map<String, Value>,
    at: &str,
) -> anyhow::Result<Vec<Value>> {
    let format = entry.get("format").and_then(Value::as_str).unwrap_or("");
    if format == "tsrs" || data.starts_with(b"TSRS") {
        return Ok(Vec::new());
    }
    let binary = format == "binary"
        || (format.is_empty() && data.starts_with(b"SRS"))
        || (format.is_empty()
            && entry
                .get("path")
                .and_then(Value::as_str)
                .is_some_and(|path| path.ends_with(".srs")));
    if binary {
        return core_config::srs::read(data).map_err(|err| anyhow::anyhow!("{at}: {err}"));
    }
    let text = std::str::from_utf8(data).map_err(|_| anyhow::anyhow!("{at}: not utf-8"))?;
    let value: Value =
        serde_json::from_str(text).map_err(|err| anyhow::anyhow!("{at}: parse source: {err}"))?;
    Ok(value
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

const ROUTE_UNIMPL_FIELDS: &[&str] = &[
    "geoip",
    "geosite",
    "override_android_vpn",
    "default_network_strategy",
    "default_network_type",
    "default_fallback_network_type",
    "default_fallback_delay",
];

/// Parsed `route` section dialing defaults (reference `NetworkOptions`).
#[derive(Debug, Clone, Default)]
pub struct RouteDefaults {
    pub auto_detect_interface: bool,
    pub default_interface: Option<String>,
    pub default_mark: Option<u32>,
    /// `route.default_domain_resolver` server tag (string form or `.server`).
    pub default_domain_resolver: Option<String>,
    /// `route.find_neighbor`: learn the client's MAC and DHCP hostname.
    pub find_neighbor: bool,
}

impl RouteDefaults {
    fn parse(route: Option<&Value>) -> anyhow::Result<Self> {
        let Some(map) = route.and_then(Value::as_object) else {
            return Ok(Self::default());
        };
        let mut out = Self {
            auto_detect_interface: map
                .get("auto_detect_interface")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            default_interface: map
                .get("default_interface")
                .and_then(Value::as_str)
                .map(str::to_string),
            default_mark: map
                .get("default_mark")
                .and_then(Value::as_u64)
                .map(|v| v as u32),
            default_domain_resolver: None,
            find_neighbor: map
                .get("find_neighbor")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        match map.get("default_domain_resolver") {
            None | Some(Value::Null) => {}
            Some(Value::String(tag)) => out.default_domain_resolver = Some(tag.clone()),
            Some(obj @ Value::Object(_)) => {
                out.default_domain_resolver = obj
                    .get("server")
                    .and_then(Value::as_str)
                    .map(str::to_string);
            }
            Some(_) => anyhow::bail!(
                "route.default_domain_resolver: json: cannot unmarshal into option._DomainResolveOptions"
            ),
        }
        Ok(out)
    }

    /// Interface to bind outbound dials to: explicit `default_interface`
    /// wins, otherwise the auto-detected default route NIC when
    /// `auto_detect_interface` is set (reference `DefaultDialer`).
    pub fn bind_interface(&self) -> Option<String> {
        if let Some(name) = &self.default_interface {
            return Some(name.clone());
        }
        if self.auto_detect_interface {
            return detect_default_interface();
        }
        None
    }
}

/// Detect the default-route NIC (Linux `/proc/net/route`); other platforms
/// have no portable equivalent and return `None`.
fn detect_default_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let table = std::fs::read_to_string("/proc/net/route").ok()?;
        for line in table.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let iface = cols.next()?;
            let dest = cols.next()?;
            // Destination 00000000 = default route.
            if dest == "00000000" {
                return Some(iface.to_string());
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ProxyHop {
    inner: std::sync::Weak<RouterInner>,
    index: usize,
}

impl PartialEq for ProxyHop {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && self.inner.ptr_eq(&other.inner)
    }
}

impl ProxyHop {
    fn router(&self) -> io::Result<Arc<RouterInner>> {
        self.inner
            .upgrade()
            .ok_or_else(|| io::Error::other("proxy profile retired"))
    }

    pub(crate) fn connect<'a>(
        &'a self,
        target: &'a Target,
        tracked: Option<TrackedDial<'a>>,
    ) -> Pin<Box<dyn Future<Output = io::Result<AnyStream>> + Send + 'a>> {
        Box::pin(async move {
            let router = self.router()?;
            router.outbounds[self.index]
                .connect_peer(target, tracked)
                .await?
                .into_plain()
        })
    }

    pub(crate) async fn connect_udp(&self, target: &Target) -> io::Result<tokio::net::UdpSocket> {
        self.connect_udp_flow(target, None).await?.into_socket()
    }

    pub(crate) fn connect_udp_flow<'a>(
        &'a self,
        target: &'a Target,
        inbound: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = io::Result<UdpDial>> + Send + 'a>> {
        Box::pin(async move {
            let router = self.router()?;
            router.outbounds[self.index]
                .connect_udp_flow(target, inbound)
                .await
        })
    }
}

pub struct RouterInner {
    bridges: Vec<reverse::Endpoint>,
    http_keys: Vec<String>,
    panel: bool,
    pub(crate) outbounds: Vec<Outbound>,
    pub(crate) tags: HashMap<String, usize>,
    outbound_tags: Vec<Option<Box<str>>>,
    pub(crate) default: usize,
    pub(crate) rules: Vec<Rule>,
    pub(crate) defaults: RouteDefaults,
    pub(crate) rule_sets: Option<Arc<rule_set::RuleSetRegistry>>,
    /// `route.find_process`, or any rule that names a process: the `/proc`
    /// walk per connection is only worth it when something will read it.
    pub(crate) find_process: bool,
    pub(crate) probe_tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    pub(crate) probe_tls: tokio_rustls::TlsConnector,
}

pub struct Router {
    bridge_tasks: std::sync::Mutex<HashMap<reverse::Endpoint, tokio::task::JoinHandle<()>>>,
    pub(crate) xudp: crate::inbound::xudp::Registry,
    inner: std::sync::RwLock<Arc<RouterInner>>,
}

/// A `local` DNS server with `neighbor_domain` answers from the same tables.
fn neighbor_domain_configured(root: &Value) -> bool {
    root.get("dns")
        .and_then(|dns| dns.get("servers"))
        .and_then(Value::as_array)
        .is_some_and(|servers| {
            servers.iter().any(|server| {
                server.get("type").and_then(Value::as_str) == Some("local")
                    && server
                        .get("neighbor_domain")
                        .is_some_and(|value| !value.is_null())
            })
        })
}

impl RouterInner {
    /// The registry both routers share, remote sets included.
    pub fn rule_sets(&self) -> &rule_set::RuleSetRegistry {
        self.rule_sets
            .as_ref()
            .expect("route registry built in Router::new")
    }

    /// Route dialing defaults (`route.auto_detect_interface`, …).
    pub fn defaults(&self) -> &RouteDefaults {
        &self.defaults
    }

    /// Abort the urltest probe loops (called on instance shutdown).
    pub fn take_probe_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        std::mem::take(&mut *self.probe_tasks.lock().expect("probe tasks"))
    }

    /// Track a background task (probe, updater, recovery) so it is aborted on reload/shutdown.
    pub fn track_background_task(&self, handle: tokio::task::JoinHandle<()>) {
        self.probe_tasks.lock().expect("probe tasks").push(handle);
    }

    pub fn background_tasks_count(&self) -> usize {
        self.probe_tasks.lock().expect("probe tasks").len()
    }

    pub(crate) fn build(root: &Value) -> anyhow::Result<Self> {
        let panel = root.get("_node").is_some();
        let route = if panel { None } else { root.get("route") };
        let defaults = RouteDefaults::parse(route)?;
        let bind_iface = defaults.bind_interface();
        let empty = Vec::new();
        let outbounds_list = root
            .get("outbounds")
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        let mut outbounds = Vec::with_capacity(outbounds_list.len());
        let mut tags = HashMap::new();
        for (i, obj) in outbounds_list.iter().enumerate() {
            let tag = obj
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let at = format!("outbounds[{i}]");
            if panel && !tag.is_empty() {
                panel::check_tag(&tag, &at)?;
            }
            if !tag.is_empty() && tags.insert(tag, i).is_some() {
                anyhow::bail!("{at}: duplicate outbound tag");
            }
            let outbound = if panel {
                crate::panel::outbound::from_profile(root, obj, &at)?
            } else {
                let mut outbound = Outbound::build(obj, &at)?;
                outbound.apply_dial_defaults(defaults.default_mark, bind_iface.as_deref());
                outbound
            };
            outbounds.push(outbound);
        }
        let mut rules = Vec::new();
        let mut bridges = Vec::new();
        let mut http_keys = Vec::new();
        let mut registry = rule_set::RuleSetRegistry::new();
        if panel {
            let plan = panel::build(root, &mut tags, &mut outbounds)?;
            rules = plan.rules;
            bridges = plan.bridges;
            http_keys = plan.http_keys;
            registry = plan.registry;
            for outbound in &outbounds {
                if let Outbound::Urltest(group) = outbound {
                    group.resolve(&tags)?;
                }
            }
        } else if let Some(map) = route.and_then(Value::as_object) {
            for key in ROUTE_UNIMPL_FIELDS {
                if map.get(*key).is_some_and(|v| !v.is_null()) {
                    logging::warn(format_args!("route.{key} is not implemented yet (ignored)"));
                }
            }
            registry = build_rule_sets(map, &crate::http_client::Registry::from_config(root)?)?;
            if let Some(list) = map.get("rules").and_then(Value::as_array) {
                for (i, obj) in list.iter().enumerate() {
                    rules.push(Rule::build_with_rule_sets(
                        obj,
                        &format!("route.rules[{i}]"),
                        true,
                        &registry,
                    )?);
                }
            }
        }

        let default = match route.and_then(|r| r.get("final")).and_then(Value::as_str) {
            Some(final_tag) => {
                let idx = *tags.get(final_tag).ok_or_else(|| {
                    anyhow::anyhow!("route.final: unknown outbound {final_tag:?}")
                })?;
                logging::info(format_args!("routing final: {final_tag}"));
                idx
            }
            None => 0,
        };

        let lease_files: Vec<String> = route
            .and_then(|route| route.get("dhcp_lease_files"))
            .map(|value| match value {
                Value::String(path) => vec![path.clone()],
                Value::Array(list) => list
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
                _ => Vec::new(),
            })
            .unwrap_or_default();
        let find_process = route
            .and_then(|route| route.get("find_process"))
            .and_then(Value::as_bool)
            == Some(true)
            || rules.iter().any(Rule::needs_process);
        if defaults.find_neighbor
            || rules.iter().any(Rule::needs_neighbor)
            || neighbor_domain_configured(root)
        {
            let resolver = neighbor::NeighborResolver::new(&lease_files);
            resolver.start();
            neighbor::install(resolver);
        }
        // Include generated panel aliases and keep untagged slots empty.
        let mut outbound_tags = vec![None; outbounds.len()];
        for (tag, &index) in &tags {
            outbound_tags[index] = Some(tag.as_str().into());
        }
        // DNS detours and session rechecks use the empty string for an
        // unnamed default. Never expose it to rules, balancers or proxy hops.
        if panel && outbound_tags[default].is_none() {
            tags.insert(String::new(), default);
        }
        Ok(RouterInner {
            outbound_tags,
            bridges,
            http_keys,
            panel,
            outbounds,
            tags,
            default,
            rules,
            defaults,
            rule_sets: Some(Arc::new(registry)),
            find_process,
            probe_tasks: std::sync::Mutex::new(Vec::new()),
            probe_tls: crate::tls_client::probe_connector(root)?,
        })
    }

    /// Start listening endpoints (e.g. WireGuard server listeners).
    pub async fn start_endpoints(&self) -> io::Result<()> {
        for outbound in &self.outbounds {
            if let Outbound::WireGuard(wg) = outbound {
                wg.start_listen().await?;
            }
        }
        Ok(())
    }

    /// Index of the outbound `route.final` points at (the direct default).
    pub fn default_index(&self) -> usize {
        self.default
    }

    pub fn index_of(&self, tag: &str) -> Option<usize> {
        self.tags.get(tag).copied()
    }

    /// (index, tag, outbound) for every built outbound.
    pub fn outbound_table(&self) -> impl Iterator<Item = (usize, &str, &Outbound)> {
        self.outbounds
            .iter()
            .enumerate()
            .map(|(i, outbound)| (i, self.tag_of(i).unwrap_or_default(), outbound))
    }

    pub fn default_tag(&self) -> &str {
        self.tag_of(self.default).unwrap_or_default()
    }

    pub fn tag_of(&self, index: usize) -> Option<&str> {
        self.outbound_tags.get(index)?.as_deref()
    }
}

fn is_direct_or_skip(tag: &str) -> bool {
    let t = tag.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("direct")
        || t.eq_ignore_ascii_case("bypass")
        || t.eq_ignore_ascii_case("skip")
        || t.eq_ignore_ascii_case("none")
        || t.eq_ignore_ascii_case("default")
}

impl RouterInner {
    // Resolve panel hops once against this immutable profile. A weak link keeps
    // dialers copied into transport pools from retaining the entire router.
    fn into_arc(mut self) -> Arc<Self> {
        if !self.panel {
            return Arc::new(self);
        }
        Arc::new_cyclic(|inner| {
            for outbound in &mut self.outbounds {
                if let Some(dial) = outbound.dial_mut()
                    && let Some(tag) = &dial.detour
                {
                    dial.hop = Some(ProxyHop {
                        inner: inner.clone(),
                        index: self.tags[tag],
                    });
                }
            }
            self
        })
    }

    pub(crate) fn detour_index(&self, outbound: &Outbound) -> Option<usize> {
        let tag = outbound.detour()?;
        if self.panel {
            return self.index_of(tag);
        }
        let index = self.index_of(tag)?;
        (!is_direct_or_skip(tag) && !self.outbounds[index].is_direct()).then_some(index)
    }

    pub(crate) fn freedom_redirect(
        &self,
        mut index: usize,
        target: &Target,
    ) -> Option<Box<Target>> {
        let mut redirected = None;
        // Only consecutive Freedom hops carry the user's destination.
        for _ in 0..64 {
            let Some(outbound) = self.outbounds.get(index) else {
                break;
            };
            match outbound {
                Outbound::Freedom(f) => {
                    if let Some(next) = f.redirect(redirected.as_ref().unwrap_or(target)) {
                        redirected = Some(next);
                    }
                }
                Outbound::Direct(_) => {}
                _ => break,
            }
            let Some(next) = self.detour_index(outbound) else {
                break;
            };
            index = next;
        }
        redirected.map(Box::new)
    }

    // A panel balancer can advance on every dial. Keep the chosen member for accounting.
    pub(crate) fn resolve_peer(&self, index: usize) -> io::Result<(&Outbound, Option<usize>)> {
        let exit = self.resolve_detour_chain(index)?;
        let outbound = self
            .outbounds
            .get(exit)
            .ok_or_else(|| io::Error::other("outbound index out of range"))?;
        Ok((outbound, (self.panel && index != exit).then_some(exit)))
    }

    // Indices belong to this table, even when a reload overlaps the dial.
    pub(crate) fn connect_index<'a>(
        self: Arc<Self>,
        index: usize,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<Conn>> + Send + 'a>> {
        Box::pin(async move {
            let (outbound, _) = self.resolve_peer(index)?;
            outbound.connect_peer(target, None).await
        })
    }

    pub(crate) fn connect_udp_index<'a>(
        self: Arc<Self>,
        index: usize,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<tokio::net::UdpSocket>> + Send + 'a>> {
        Box::pin(async move {
            let (outbound, _) = self.resolve_peer(index)?;
            outbound.connect_udp_peer(target).await
        })
    }

    /// Resolve groups and native cascades. Panel dialers own their next hop.
    pub fn resolve_detour_chain(&self, mut index: usize) -> io::Result<usize> {
        // Panel groups only contain concrete exits, validated at build time.
        if self.panel {
            return match self.outbounds.get(index) {
                Some(Outbound::Urltest(group)) => group
                    .next_index()
                    .ok_or_else(|| io::Error::other("no available balancer member")),
                Some(_) => Ok(index),
                None => Err(io::Error::other("outbound index out of range")),
            };
        }
        let mut visited = std::collections::HashSet::new();
        for _ in 0..64 {
            let Some(outbound) = self.outbounds.get(index) else {
                return Err(io::Error::other("outbound index out of range"));
            };
            match self.detour_index(outbound) {
                Some(next_idx) => {
                    if !visited.insert(index) {
                        return Err(io::Error::other("detour cycle detected"));
                    }
                    index = next_idx;
                }
                None => return Ok(index),
            }
        }
        Err(io::Error::other("detour chain exceeded max depth 64"))
    }

    // Keep only requested attributes for route rechecks, never the request body.
    pub(crate) fn http_attrs(&self, bytes: &[u8]) -> Option<Arc<HashMap<String, String>>> {
        if self.http_keys.is_empty() {
            return None;
        }
        let end = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
        let mut headers = std::str::from_utf8(&bytes[..end]).ok()?.lines();
        let mut request = headers.next()?.split_ascii_whitespace();
        let method = request.next();
        let path = request.next();
        let values = self
            .http_keys
            .iter()
            .filter_map(|key| {
                let value = match key.as_str() {
                    ":method" => method,
                    ":path" => path,
                    _ => headers
                        .clone()
                        .rev()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case(key))
                        .map(|(_, v)| v.trim()),
                }?;
                Some((key.clone(), value.to_owned()))
            })
            .collect();
        Some(Arc::new(values))
    }

    pub(crate) async fn route_packet(
        &self,
        ctx: &mut ConnContext,
        datagrams: &[&[u8]],
    ) -> io::Result<Decision> {
        self.walk::<tokio::net::TcpStream>(None, Some(datagrams), ctx, None)
            .await
    }

    pub async fn route_walk<S>(
        &self,
        client: Option<&mut S>,
        ctx: &mut ConnContext,
    ) -> io::Result<Decision>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.walk(client, None, ctx, None).await
    }

    /// One walk of the rules. A `sniff` action reads the stream when there is
    /// one, and looks at the datagrams when there are those instead.
    async fn walk<S>(
        &self,
        mut client: Option<&mut S>,
        datagrams: Option<&[&[u8]]>,
        ctx: &mut ConnContext,
        recheck: Option<tokio::time::Instant>,
    ) -> io::Result<Decision>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        prepare(ctx, self.find_process, self.panel)?;
        let mut result = self
            .walk_once(client.as_deref_mut(), datagrams, ctx, recheck)
            .await;
        let mut original = None;
        let mut depth = 0;
        while let Ok(Decision::Outbound(index)) = result
            && let Outbound::Loopback(tag) = &self.outbounds[index]
        {
            if depth == 64 || ctx.inbound.as_ref() == Some(tag) {
                result = Err(io::Error::other("loopback routing cycle"));
                break;
            }
            original.get_or_insert_with(|| ctx.inbound.take());
            ctx.inbound = Some(tag.clone());
            depth += 1;
            result = self
                .walk_once(client.as_deref_mut(), datagrams, ctx, recheck)
                .await;
        }
        // Statistics and later route rechecks belong to the physical listener.
        if let Some(inbound) = original {
            ctx.inbound = inbound;
        }
        result
    }

    async fn walk_once<S>(
        &self,
        mut client: Option<&mut S>,
        datagrams: Option<&[&[u8]]>,
        ctx: &mut ConnContext,
        recheck: Option<tokio::time::Instant>,
    ) -> io::Result<Decision>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        for (i, rule) in self.rules.iter().enumerate() {
            if !rule.matches(ctx) {
                continue;
            }
            let action = rule.action();
            logging::debug(format_args!(
                "route: match[{i}] {} => {}",
                ctx.destination,
                action.type_name()
            ));

            if let Some(opts) = action.route_options() {
                apply_route_options(ctx, opts);
            }

            match action {
                Action::Sniff {
                    fake_dns,
                    route_only,
                    sniffer,
                    timeout,
                    override_protocols,
                    exclude,
                } => {
                    let missing = *fake_dns != rule::FakeDns::Disabled
                        && prepare_dns(
                            ctx,
                            exclude.as_ref(),
                            *fake_dns == rule::FakeDns::WithSniffing,
                        )?;
                    if *fake_dns != rule::FakeDns::Disabled && sniffer.is_empty() && !missing {
                        continue;
                    }
                    let original_domain = ctx.domain.take();
                    if let Some(c) = client.as_deref_mut() {
                        sniff::action_sniff(c, ctx, sniffer, *timeout).await;
                        if !self.http_keys.is_empty()
                            && ctx.http_attrs.is_none()
                            && matches!(ctx.protocol.as_deref(), Some("http" | "dns"))
                        {
                            ctx.http_attrs = self.http_attrs(&ctx.sniff_prefix);
                        }
                    } else if let Some(datagrams) = datagrams {
                        sniff::action_sniff_packet(datagrams, ctx, sniffer, *timeout);
                    }
                    // Panel protocol rules may sniff more than destOverride permits.
                    let selected = ctx
                        .protocol
                        .as_ref()
                        .is_some_and(|p| override_protocols.contains(p));
                    if ctx.domain.is_none()
                        || (self.panel && !selected && !missing)
                        || exclude.as_ref().is_some_and(|rule| rule.matches(ctx))
                    {
                        ctx.domain = original_domain;
                    } else if let Some(name) = &ctx.domain
                        && (missing || (selected && !route_only))
                    {
                        if missing {
                            ctx.origin_destination = Some(ctx.destination.clone());
                            ctx.fakeip = true;
                        }
                        ctx.destination = Target::Domain(name.clone(), ctx.destination.port());
                        ctx.destination_addresses.clear();
                        ctx.ip_version = None;
                    }
                    if missing && !ctx.fakeip {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            "missing fakeip record",
                        ));
                    }
                }
                Action::Resolve(res) => {
                    // An expired recheck follows the same fallback rules as a DNS timeout.
                    let resolve = action_resolve(ctx, res);
                    let result = if let Some(deadline) = recheck {
                        if tokio::time::Instant::now() >= deadline {
                            continue;
                        }
                        tokio::time::timeout_at(deadline, resolve)
                            .await
                            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                    } else {
                        resolve.await
                    };
                    if let Err(err) = result {
                        logging::debug(format_args!(
                            "route: resolve failed for {}: {err}",
                            ctx.destination
                        ));
                    }
                }
                _ => {}
            }

            match action {
                Action::Route {
                    outbound, watched, ..
                } => {
                    ctx.watched = *watched;
                    let index = self.outbound_index(outbound)?;
                    // UDP tracks even silent drops when the flow opens. A split
                    // QUIC hello can still change this preliminary route.
                    if datagrams.is_none()
                        && recheck.is_none()
                        && matches!(self.outbounds[index], Outbound::Block(_))
                    {
                        crate::clash_state::record_blocked(ctx, outbound);
                    }
                    return Ok(self.decision(ctx, index));
                }
                Action::Bypass { outbound, .. } if !outbound.is_empty() => {
                    return Ok(Decision::Outbound(self.outbound_index(outbound)?));
                }
                Action::Reject {
                    method,
                    no_drop,
                    flood,
                } => {
                    return Err(reject_error(*method, *no_drop, flood));
                }
                Action::HijackDns => return Ok(Decision::HijackDns),
                _ => {}
            }
        }
        ctx.watched = false;
        Ok(self.decision(ctx, self.default))
    }

    fn decision(&self, ctx: &mut ConnContext, index: usize) -> Decision {
        if let Outbound::Dns(tag) = &self.outbounds[index] {
            ctx.dns_outbound = Some(tag.clone());
            Decision::HijackDns
        } else {
            Decision::Outbound(index)
        }
    }

    fn outbound_index(&self, tag: &str) -> io::Result<usize> {
        self.index_of(tag)
            .ok_or_else(|| io::Error::other(format!("outbound not found: {tag}")))
    }
}

impl Router {
    pub fn new(root: &Value) -> anyhow::Result<Arc<Router>> {
        let inner = RouterInner::build(root)?;
        dns::set_default_domain_resolver(inner.defaults.default_domain_resolver.clone());
        let router = Arc::new(Router {
            bridge_tasks: Default::default(),
            xudp: Default::default(),
            inner: std::sync::RwLock::new(inner.into_arc()),
        });
        router.start_background(&router.inner());
        Ok(router)
    }

    pub fn inner(&self) -> Arc<RouterInner> {
        self.inner.read().expect("router inner lock").clone()
    }

    pub(crate) fn check_route(&self, selected: &Arc<RouterInner>) -> io::Result<()> {
        self.guard_route(selected).map(drop)
    }

    pub(crate) fn guard_route(
        &self,
        selected: &Arc<RouterInner>,
    ) -> io::Result<std::sync::RwLockReadGuard<'_, Arc<RouterInner>>> {
        let current = self.inner.read().expect("router inner lock");
        if Arc::ptr_eq(selected, &current) {
            Ok(current)
        } else {
            Err(io::Error::other("route changed during connection setup"))
        }
    }

    pub fn rule_sets(&self) -> Arc<rule_set::RuleSetRegistry> {
        self.inner()
            .rule_sets
            .as_ref()
            .expect("route registry built in Router::new")
            .clone()
    }

    pub fn defaults(&self) -> RouteDefaults {
        self.inner().defaults.clone()
    }

    pub fn take_probe_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut tasks = self.inner().take_probe_tasks();
        tasks.extend(
            self.bridge_tasks
                .lock()
                .expect("bridge tasks")
                .drain()
                .map(|(_, task)| task),
        );
        tasks
    }

    pub fn track_background_task(&self, handle: tokio::task::JoinHandle<()>) {
        self.inner().track_background_task(handle);
    }

    pub fn background_tasks_count(&self) -> usize {
        self.inner().background_tasks_count()
            + self.bridge_tasks.lock().expect("bridge tasks").len()
    }

    pub fn default_index(&self) -> usize {
        self.inner().default_index()
    }

    pub fn index_of(&self, tag: &str) -> Option<usize> {
        self.inner().index_of(tag)
    }

    pub fn default_tag(&self) -> String {
        self.inner().default_tag().to_string()
    }

    pub fn start_endpoints<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        let inner = self.inner();
        Box::pin(async move { inner.start_endpoints().await })
    }

    pub fn connect<'a>(
        &'a self,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<Conn>> + Send + 'a>> {
        let inner = self.inner();
        let index = inner.default_index();
        inner.connect_index(index, target)
    }

    pub fn resolve_detour_chain(&self, index: usize) -> io::Result<usize> {
        self.inner().resolve_detour_chain(index)
    }

    pub fn connect_index<'a>(
        &'a self,
        index: usize,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<Conn>> + Send + 'a>> {
        self.inner().connect_index(index, target)
    }

    pub fn connect_udp_index<'a>(
        &'a self,
        index: usize,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<tokio::net::UdpSocket>> + Send + 'a>> {
        self.inner().connect_udp_index(index, target)
    }

    pub async fn route<S>(&self, client: &mut S, ctx: &mut ConnContext) -> io::Result<Decision>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.inner().route_walk(Some(client), ctx).await
    }

    pub async fn route_raw(&self, ctx: &mut ConnContext) -> io::Result<Decision> {
        self.inner()
            .route_walk::<tokio::net::TcpStream>(None, ctx)
            .await
    }

    /// Route a UDP flow by its datagrams so far (first one first). They are
    /// only looked at: nothing is consumed or changed.
    pub async fn route_packet(
        &self,
        ctx: &mut ConnContext,
        datagrams: &[&[u8]],
    ) -> io::Result<Decision> {
        self.inner().route_packet(ctx, datagrams).await
    }

    pub fn build_inner(root: &Value) -> anyhow::Result<RouterInner> {
        RouterInner::build(root)
    }

    pub async fn apply_inner(self: &Arc<Self>, mut new_inner: RouterInner) -> anyhow::Result<()> {
        let old_inner = self.inner();

        // Preserve the selected member across balancer reloads.
        for (tag, &old_idx) in &old_inner.tags {
            if let Some(Outbound::Urltest(old_url)) = old_inner.outbounds.get(old_idx)
                && let Some(&new_idx) = new_inner.tags.get(tag)
                && let Some(Outbound::Urltest(new_url)) = new_inner.outbounds.get(new_idx)
            {
                let _ = new_url.select(old_url.now());
            } else if let Some(Outbound::Portal(old)) = old_inner.outbounds.get(old_idx)
                && let Some(&new_idx) = new_inner.tags.get(tag)
                && let Some(Outbound::Portal(new)) = new_inner.outbounds.get_mut(new_idx)
            {
                new.reuse(old);
            }
        }

        // Stop old urltest probe tasks
        let old_tasks = old_inner.take_probe_tasks();
        for task in old_tasks {
            task.abort();
        }

        // Atomically install new inner router
        dns::set_default_domain_resolver(new_inner.defaults.default_domain_resolver.clone());
        let new_inner = new_inner.into_arc();
        *self.inner.write().expect("router inner lock") = Arc::clone(&new_inner);

        self.start_background(&new_inner);
        Ok(())
    }

    fn start_background(self: &Arc<Self>, inner: &Arc<RouterInner>) {
        // Unlike probes, a live bridge owns established TCP and UDP sessions.
        {
            let mut tasks = self.bridge_tasks.lock().expect("bridge tasks");
            tasks.retain(|bridge, task| {
                if inner.bridges.contains(bridge) {
                    return true;
                }
                task.abort();
                false
            });
            for bridge in &inner.bridges {
                tasks
                    .entry(bridge.clone())
                    .or_insert_with(|| bridge.spawn(self.clone()));
            }
        }
        for outbound in &inner.outbounds {
            if let Outbound::Urltest(urltest) = outbound
                && urltest.needs_probe()
            {
                inner.track_background_task(urltest.spawn(Arc::clone(inner)));
            } else if let Outbound::WireGuard(wg) = outbound {
                wg.attach_router(self.clone());
            }
        }
    }

    pub async fn reload(self: &Arc<Self>, root: &Value) -> anyhow::Result<()> {
        let new_inner = RouterInner::build(root)?;
        self.apply_inner(new_inner).await
    }
}

/// A stale FakeDNS address may still be recoverable from the payload.
fn prepare_dns(ctx: &mut ConnContext, exclude: Option<&Rule>, fallback: bool) -> io::Result<bool> {
    if let Target::Ip(addr) = ctx.destination
        && let Some(dns) = dns::current()
    {
        if let Some(domain) = dns.fakeip_domain(addr.ip()) {
            let original = ctx.domain.replace(domain);
            let excluded = exclude.is_some_and(|rule| rule.matches(ctx));
            let domain = std::mem::replace(&mut ctx.domain, original).unwrap();
            if excluded {
                return Ok(false);
            }
            ctx.origin_destination = Some(ctx.destination.clone());
            ctx.destination = Target::Domain(domain, addr.port());
            ctx.fakeip = true;
            ctx.ip_version = None;
            ctx.destination_addresses.clear();
            logging::debug(format_args!(
                "route: found fakeip domain: {}",
                ctx.destination
            ));
        } else if dns.is_fakeip(addr.ip()) {
            if fallback {
                return Ok(true);
            }
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "missing fakeip record",
            ));
        } else if ctx.domain.is_none()
            && let Some(domain) = dns.reverse_domain(addr.ip())
        {
            // Reverse DNS affects domain matching, not the dial destination.
            ctx.domain = Some(domain.clone());
            logging::debug(format_args!("route: found reverse mapped domain: {domain}"));
        }
    }
    Ok(false)
}

fn prepare(ctx: &mut ConnContext, want_process: bool, panel: bool) -> io::Result<()> {
    // A panel listener opts into FakeDNS through sniffing.destOverride.
    if !panel {
        prepare_dns(ctx, None, false)?;
    }
    // `route.find_neighbor`: the client's own identity, for the
    // `source_mac_address` / `source_hostname` rule items
    if let Some(resolver) = neighbor::current() {
        ctx.source_mac = resolver.lookup_mac(ctx.source.ip());
        ctx.source_hostname = resolver.lookup_hostname(ctx.source.ip());
    }
    // `route.find_process`: the process behind the socket, for the
    // `process_name` / `process_path` / `user` rule items
    let destination = match ctx.origin_destination.as_ref().unwrap_or(&ctx.destination) {
        Target::Ip(addr) => Some(*addr),
        Target::Domain(..) => None,
    };
    if want_process && let Some(info) = process::find_owner(ctx.network, ctx.source, destination) {
        // per-connection, so debug: at the default level this costs nothing —
        // and the user suffix is built inside the format, not before it
        match &info.user_name {
            Some(name) => logging::debug(format_args!(
                "found process path: {}, user: {}",
                info.path, name
            )),
            None => logging::debug(format_args!("found process path: {}", info.path)),
        }
        ctx.process = Some(info);
    }
    ctx.ip_version = match ctx.destination {
        Target::Ip(a) => Some(if a.is_ipv6() { 6 } else { 4 }),
        Target::Domain(..) => None,
    };
    Ok(())
}

fn reject_error(method: RejectMethod, no_drop: bool, flood: &rule::RejectFlood) -> io::Error {
    match method {
        RejectMethod::Drop => io::Error::new(io::ErrorKind::ConnectionReset, "dropped by rule"),
        RejectMethod::Reply => {
            io::Error::other("reject method `reply` is not supported for TCP connections")
        }
        RejectMethod::Default => {
            if !no_drop && flood.trigger() {
                logging::debug(format_args!("dropped due to flooding"));
                return io::Error::new(io::ErrorKind::ConnectionReset, "dropped by rule");
            }
            io::Error::new(io::ErrorKind::ConnectionRefused, "rejected by rule")
        }
    }
}

async fn action_resolve(ctx: &mut ConnContext, action: &ResolveAction) -> io::Result<()> {
    let host = match &ctx.destination {
        Target::Domain(host, _) => host.clone(),
        Target::Ip(_) => match &ctx.domain {
            Some(d) => d.clone(),
            None => return Ok(()),
        },
    };
    let Some(dns) = dns::current() else {
        return Err(io::Error::other("resolve action requires dns section"));
    };
    let resolve_fut = async {
        match &action.server {
            Some(tag) => dns.resolve_via_with(tag, &host, action.strategy).await,
            None => dns.resolve_with(&host, action.strategy).await,
        }
    };
    let addrs = if let Some(timeout) = action.timeout {
        tokio::time::timeout(timeout, resolve_fut)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("resolve timeout for {host}"),
                )
            })?
    } else {
        resolve_fut.await
    }?;
    logging::debug(format_args!(
        "route: resolved [{}] for {host}",
        addrs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    ));
    if ctx.ip_version.is_none() && !addrs.is_empty() {
        ctx.ip_version = Some(if addrs[0].is_ipv6() { 6 } else { 4 });
    }
    if !action.route_only
        && let Some(&ip) = addrs.first()
    {
        if ctx.domain.is_none()
            && let Target::Domain(ref h, _) = ctx.destination
        {
            ctx.domain = Some(h.clone());
        }
        let port = ctx.destination.port();
        ctx.destination = Target::Ip(SocketAddr::new(ip, port));
    }
    ctx.destination_addresses = addrs;
    Ok(())
}

const DNS_HIJACK_TIMEOUT: Duration = Duration::from_secs(10);

/// Serve length-prefixed TCP DNS queries through the dns service
/// (`action: hijack-dns`); `prefix` is sniffed bytes already read.
fn is_doh_request(buf: &[u8]) -> bool {
    buf.starts_with(b"GET ") || buf.starts_with(b"POST ") || buf.starts_with(b"HEAD ")
}

fn hijack_resolver() -> io::Result<Arc<dns::DnsService>> {
    dns::current().ok_or_else(|| io::Error::other("hijack-dns: dns service not configured"))
}

async fn handle_doh_request<S>(
    client: &mut S,
    buf: &mut Vec<u8>,
    ctx: &ConnContext,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut chunk = vec![0u8; 4096];
    loop {
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            if buf.len() > 64 * 1024 {
                return Err(io::Error::other("doh-trap: header too large"));
            }
            match tokio::time::timeout(DNS_HIJACK_TIMEOUT, client.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    if buf.is_empty() {
                        return Ok(());
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "doh-trap: eof in header",
                    ));
                }
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "doh-trap: read timeout",
                    ));
                }
            }
        }
        let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = header_str.lines();
        let req_line = lines.next().unwrap_or_default();
        let mut req_parts = req_line.split_whitespace();
        let method = req_parts.next().unwrap_or_default();
        let path = req_parts.next().unwrap_or_default();

        let mut content_length = 0usize;
        let mut is_close = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k_trim = k.trim();
                let v_trim = v.trim();
                if k_trim.eq_ignore_ascii_case("content-length") {
                    content_length = v_trim.parse().unwrap_or(0);
                } else if k_trim.eq_ignore_ascii_case("connection")
                    && v_trim.eq_ignore_ascii_case("close")
                {
                    is_close = true;
                }
            }
        }

        let body_start = header_end + 4;
        let query_bytes = if method.eq_ignore_ascii_case("GET") {
            buf.drain(..body_start);
            if let Some((_, query_part)) = path.split_once('?') {
                let mut dns_b64 = None;
                for param in query_part.split('&') {
                    if let Some((k, v)) = param.split_once('=')
                        && k == "dns"
                    {
                        dns_b64 = Some(v);
                        break;
                    }
                }
                if let Some(b64) = dns_b64 {
                    use base64::Engine;
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(b64)
                        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(b64))
                        .map_err(|e| io::Error::other(format!("doh-trap: base64 decode: {e}")))?
                } else {
                    return Err(io::Error::other("doh-trap: missing ?dns= in GET"));
                }
            } else {
                return Err(io::Error::other("doh-trap: no query string in GET"));
            }
        } else if method.eq_ignore_ascii_case("POST") {
            while buf.len() < body_start + content_length {
                match tokio::time::timeout(DNS_HIJACK_TIMEOUT, client.read(&mut chunk)).await {
                    Ok(Ok(0)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "doh-trap: truncated body",
                        ));
                    }
                    Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "doh-trap: read timeout",
                        ));
                    }
                }
            }
            let query = buf[body_start..body_start + content_length].to_vec();
            buf.drain(..body_start + content_length);
            query
        } else {
            return Err(io::Error::other(format!(
                "doh-trap: unsupported method {method}"
            )));
        };

        let meta = QueryMeta {
            inbound: ctx.inbound.clone(),
            source: Some(ctx.source.ip()),
            network: Some("tcp".to_string()),
        };
        let resp = hijack_resolver()?
            .exchange(&meta, &query_bytes, true)
            .await?;

        let conn_header = if is_close { "close" } else { "keep-alive" };
        let resp_head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
            resp.len(),
            conn_header
        );
        client.write_all(resp_head.as_bytes()).await?;
        client.write_all(&resp).await?;
        if is_close {
            return Ok(());
        }
    }
}

pub async fn hijack_dns<S>(client: &mut S, ctx: &ConnContext) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = ctx.sniff_prefix.clone();
    let mut chunk = vec![0u8; 4096];

    while buf.len() < 4 {
        match tokio::time::timeout(DNS_HIJACK_TIMEOUT, client.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "hijack-dns: read timeout",
                ));
            }
        }
    }
    if ctx.dns_outbound.is_none() && is_doh_request(&buf) {
        return handle_doh_request(client, &mut buf, ctx).await;
    }

    let meta = QueryMeta {
        inbound: ctx.inbound.clone(),
        source: Some(ctx.source.ip()),
        network: Some("tcp".to_string()),
    };
    loop {
        while buf.len() < 2 {
            match tokio::time::timeout(DNS_HIJACK_TIMEOUT, client.read(&mut chunk)).await {
                Ok(Ok(0)) => return Ok(()),
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "hijack-dns: read timeout",
                    ));
                }
            }
        }
        let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
        // A DNS outbound can skip a malformed frame and read the next question.
        if len < 12 && ctx.dns_outbound.is_none() {
            return Err(io::Error::other("hijack-dns: bad query length"));
        }
        while buf.len() < 2 + len {
            match tokio::time::timeout(DNS_HIJACK_TIMEOUT, client.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "hijack-dns: truncated query",
                    ));
                }
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "hijack-dns: read timeout",
                    ));
                }
            }
        }
        // The same connection can outlive a DNS policy reload.
        let resp = hijack_resolver()?
            .exchange_outbound(
                ctx.dns_outbound.as_deref(),
                &ctx.destination,
                &meta,
                &buf[2..2 + len],
            )
            .await?;
        buf.drain(..2 + len);
        let Some(mut resp) = resp else { continue };
        dns::codec::prefix_length(&mut resp)?;
        client.write_all(&resp).await?;
    }
}
