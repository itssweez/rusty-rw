//! Compile Remnawave routing directly into runtime rules. Listener metadata
//! includes dormant listeners so adding the first user does not rebuild DNS.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

use super::{
    Block, Outbound, Rule,
    mmap_set::MmapRuleSet,
    rule::FakeDns,
    rule_set::{RuleSet, RuleSetRegistry},
    rule_set_remote::{
        RemoteRegistry, RemoteRuleSet, RemoteSpec, panel_tsrs_cache_path, parse_payload,
    },
};
use crate::dns::transport::IpPrefix;
use crate::outbound::urltest::{Balancer, Observatory};

const BLOCK: &str = "RW_TB_OUTBOUND_BLOCK";
pub(crate) const WATCH: &str = "RW_TB_RULE_";

pub(super) fn check_tag(tag: &str, at: &str) -> Result<()> {
    ensure!(
        !tag.is_empty() && tag != BLOCK && !tag.starts_with(WATCH),
        "{at}.tag: missing or reserved tag"
    );
    Ok(())
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Routing {
    domain_strategy: Option<String>,
    domain_matcher: Option<String>,
    #[serde(rename = "rules")]
    _rules: Option<serde::de::IgnoredAny>,
    balancers: Vec<Balancer>,
}

pub(crate) fn raw_strings(value: &Value) -> impl Iterator<Item = &str> {
    value.as_str().into_iter().flat_map(|s| s.split(',')).chain(
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str),
    )
}

pub(crate) fn string_list<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Strings {
        One(String),
        Many(Vec<String>),
    }
    Ok(Option::<Strings>::deserialize(d)?.map(|v| match v {
        Strings::One(s) => s.split(',').map(str::to_owned).collect(),
        Strings::Many(items) => items,
    }))
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Field {
    #[serde(rename = "type")]
    kind: Option<String>,
    rule_tag: Option<String>,
    outbound_tag: Option<String>,
    balancer_tag: Option<String>,
    #[serde(deserialize_with = "string_list")]
    pub inbound_tag: Option<Vec<String>>,
    #[serde(deserialize_with = "string_list")]
    pub user: Option<Vec<String>>,
    #[serde(deserialize_with = "string_list")]
    pub network: Option<Vec<String>>,
    #[serde(deserialize_with = "string_list")]
    pub protocol: Option<Vec<String>>,
    #[serde(alias = "domains")]
    #[serde(deserialize_with = "string_list")]
    pub domain: Option<Vec<String>>,
    domain_matcher: Option<String>,
    #[serde(deserialize_with = "string_list")]
    pub ip: Option<Vec<String>>,
    #[serde(alias = "sourceIP")]
    #[serde(deserialize_with = "string_list")]
    pub source: Option<Vec<String>>,
    pub port: Option<Value>,
    pub source_port: Option<Value>,
    pub local_port: Option<Value>,
    #[serde(deserialize_with = "string_list")]
    pub process: Option<Vec<String>>,
    #[serde(rename = "localIP")]
    #[serde(deserialize_with = "string_list")]
    pub local_ip: Option<Vec<String>>,
    #[serde(rename = "localOS")]
    #[serde(deserialize_with = "string_list")]
    pub local_os: Option<Vec<String>>,
    pub attrs: Option<HashMap<String, String>>,
    pub vless_route: Option<Value>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Torrent {
    enabled: bool,
    rule_position: usize,
    include_rule_tags: HashSet<String>,
}

#[derive(Deserialize)]
struct Listener {
    tag: String,
    sniffing: Option<Sniffing>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Sniffing {
    enabled: bool,
    #[serde(deserialize_with = "string_list")]
    dest_override: Option<Vec<String>>,
    #[serde(deserialize_with = "string_list")]
    domains_excluded: Option<Vec<String>>,
    #[serde(deserialize_with = "string_list")]
    ips_excluded: Option<Vec<String>>,
    metadata_only: bool,
    route_only: bool,
}

pub(super) struct Plan {
    pub bridges: Vec<super::reverse::Endpoint>,
    pub http_keys: Vec<String>,
    pub rules: Vec<Rule>,
    pub registry: RuleSetRegistry,
}

fn valid_matcher(name: Option<&str>) -> bool {
    matches!(name, None | Some("hybrid" | "linear"))
}

fn list(values: &[String]) -> bool {
    !values.is_empty() && values.iter().all(|v| !v.is_empty())
}

fn check_hops(outbounds: &[Outbound], tags: &HashMap<String, usize>) -> Result<()> {
    let mut depths = vec![0; outbounds.len()];
    for start in 0..outbounds.len() {
        let mut i = start;
        let mut path = Vec::new();
        while depths[i] == 0 {
            let Some(hop) = outbounds[i].detour() else {
                break;
            };
            ensure!(
                path.len() < 63 && !path.contains(&i),
                "outbounds[{start}]: cyclic or overlong proxy chain"
            );
            path.push(i);
            i = *tags
                .get(hop)
                .with_context(|| format!("outbounds[{i}]: unknown proxy hop"))?;
            ensure!(
                !matches!(
                    outbounds[i],
                    Outbound::Block(_) | Outbound::Dns(_) | Outbound::Loopback(_)
                ),
                "outbounds[{start}]: blocked proxy hop"
            );
        }
        let mut depth = depths[i];
        ensure!(
            depth + path.len() < 64,
            "outbounds[{start}]: overlong proxy chain"
        );
        for i in path.into_iter().rev() {
            depth += 1;
            depths[i] = depth;
        }
    }
    Ok(())
}

fn groups(
    root: &Value,
    config: &Routing,
    tags: &mut HashMap<String, usize>,
    outbounds: &mut Vec<Outbound>,
) -> Result<()> {
    if config.balancers.is_empty() {
        ensure!(
            root.get("observatory").is_none(),
            "observatory: missing balancers"
        );
        ensure!(
            root.get("burstObservatory").is_none(),
            "burstObservatory: missing balancers"
        );
        return Ok(());
    }
    // Preserve registration order for round-robin, including virtual exits.
    let mut exits = vec![""; outbounds.len()];
    for (tag, &index) in tags.iter() {
        if !matches!(outbounds[index], Outbound::Dns(_) | Outbound::Loopback(_)) {
            exits[index] = tag;
        }
    }
    let observer = Observatory::build(root, &exits)?;
    let mut groups = Vec::with_capacity(config.balancers.len());
    for (i, b) in config.balancers.iter().enumerate() {
        let at = format!("routing.balancers[{i}]");
        check_tag(&b.tag, &at)?;
        ensure!(list(&b.selector), "{at}.selector: empty selector");
        groups.push(b.build(&exits, observer.as_ref(), &at)?);
    }
    // One probe loop per profile, even when balancers share subjects.
    if let Some(obs) = observer {
        let index = groups.iter().position(|g| g.observed()).unwrap_or(0);
        groups[index].observe(obs);
    }
    for (i, (b, group)) in config.balancers.iter().zip(groups).enumerate() {
        ensure!(
            tags.insert(b.tag.clone(), outbounds.len()).is_none(),
            "routing.balancers[{i}].tag: duplicate tag"
        );
        outbounds.push(Outbound::Urltest(group));
    }
    Ok(())
}

pub(super) fn build(
    root: &Value,
    tags: &mut HashMap<String, usize>,
    outbounds: &mut Vec<Outbound>,
) -> Result<Plan> {
    ensure!(!outbounds.is_empty(), "outbounds: missing default outbound");
    check_hops(outbounds, tags)?;
    ensure!(
        root["routing"].get("script").is_none(),
        "routing.script: unsupported"
    );
    let routing = root
        .get("routing")
        .map(Routing::deserialize)
        .transpose()
        .map_err(|_| anyhow::anyhow!("routing: invalid fields or balancers"))?
        .unwrap_or_default();
    let strategy = routing.domain_strategy.as_deref().unwrap_or("AsIs");
    ensure!(
        matches!(strategy, "AsIs" | "IPOnDemand" | "IPIfNonMatch")
            && valid_matcher(routing.domain_matcher.as_deref()),
        "routing: unsupported domain strategy or matcher"
    );
    let bridges = super::reverse::build(root, tags, outbounds)?;
    let exits = outbounds.len();
    groups(root, &routing, tags, outbounds)?;
    let mut listeners = Vec::<Listener>::deserialize(&root["_node"]["listeners"])
        .map_err(|_| anyhow::anyhow!("inbounds.sniffing: invalid settings"))?;
    for (i, entry) in root["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        if let Outbound::Loopback(tag) = &outbounds[i] {
            let sniffing = entry["settings"]
                .get("sniffing")
                .map(Sniffing::deserialize)
                .transpose()
                .map_err(|_| {
                    anyhow::anyhow!("outbounds[{i}].settings.sniffing: invalid settings")
                })?;
            listeners.push(Listener {
                tag: tag.clone(),
                sniffing,
            });
        }
    }
    for bridge in &bridges {
        ensure!(
            !listeners.iter().any(|l| l.tag == bridge.tag),
            "reverse.bridges: duplicate inbound tag"
        );
        let listener = match bridge.link {
            super::reverse::Link::Routed(_) => Listener {
                tag: bridge.tag.clone(),
                sniffing: None,
            },
            super::reverse::Link::Vless { index, .. } => {
                Listener::deserialize(&root["outbounds"][index]["settings"]["reverse"]).map_err(
                    |_| anyhow::anyhow!("outbounds[{index}].settings.reverse: invalid settings"),
                )?
            }
        };
        listeners.push(listener);
    }
    let torrent = root["_node"]
        .get("torrent")
        .map(Torrent::deserialize)
        .transpose()
        .map_err(|_| anyhow::anyhow!("invalid torrent plugin settings"))?
        .unwrap_or_default();
    let raw_rules = root["routing"]
        .get("rules")
        .map(|v| v.as_array().context("routing.rules: expected list"))
        .transpose()?
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut fields = Vec::with_capacity(raw_rules.len() + 1);
    let known: HashSet<_> = listeners.iter().map(|l| l.tag.as_str()).collect();
    let dns_tags = crate::dns::panel::tags(root);
    for (i, raw) in raw_rules.iter().enumerate() {
        let at = format!("routing.rules[{i}]");
        ensure!(raw.get("webhook").is_none(), "{at}.webhook: unsupported");
        let mut rule = Field::deserialize(raw)
            .map_err(|_| anyhow::anyhow!("{at}: invalid field or conflicting matchers"))?;
        ensure!(
            rule.kind.as_deref().is_none_or(|k| k == "field")
                && valid_matcher(rule.domain_matcher.as_deref())
                && rule.rule_tag.as_deref() != Some(""),
            "{at}: invalid rule type, tag or matcher"
        );
        for items in [
            &rule.inbound_tag,
            &rule.user,
            &rule.domain,
            &rule.ip,
            &rule.source,
            &rule.local_ip,
            &rule.local_os,
            &rule.process,
            &rule.protocol,
            &rule.network,
        ]
        .into_iter()
        .flatten()
        {
            ensure!(list(items), "{at}: empty match list");
        }
        let (target, group) = match (rule.outbound_tag.take(), rule.balancer_tag.take()) {
            (Some(tag), None) => (tag, false),
            (None, Some(tag)) => (tag, true),
            _ => bail!("{at}: expected one outboundTag or balancerTag"),
        };
        ensure!(
            tags.get(&target)
                .is_some_and(|index| (*index >= exits) == group)
                && !target.starts_with(WATCH),
            "{at}: unknown outbound or balancer"
        );
        if let Some(scope) = &mut rule.inbound_tag {
            for name in scope.iter().filter(|name| dns_tags.contains(name.as_str())) {
                ensure!(
                    !known.contains(name.as_str())
                        && rule.protocol.is_none()
                        && rule.local_port.is_none()
                        && rule.domain.is_none()
                        && rule.source.is_none()
                        && rule.local_ip.is_none()
                        && rule.local_os.is_none()
                        && rule.vless_route.is_none()
                        && rule.attrs.is_none()
                        && rule.source_port.is_none()
                        && rule.user.is_none()
                        && rule.process.is_none()
                        && rule.domain_matcher.is_none(),
                    "{at}: expected dedicated DNS detour rule"
                );
            }
            scope.retain(|name| known.contains(name.as_str()));
        }
        // Shared panel profiles can contain rules for another node.
        if rule.inbound_tag.as_ref().is_some_and(Vec::is_empty) {
            continue;
        }
        fields.push((i, rule, target));
    }
    if torrent.enabled {
        tags.insert(BLOCK.into(), outbounds.len());
        outbounds.push(Outbound::Block(Block::Silent));
        let index = fields.partition_point(|(i, _, _)| *i < torrent.rule_position);
        fields.insert(
            index,
            (
                torrent.rule_position,
                Field {
                    protocol: Some(vec!["bittorrent".into()]),
                    ..Field::default()
                },
                BLOCK.into(),
            ),
        );
    }
    let mut http_keys = Vec::new();
    for (_, field, _) in &fields {
        if let Some(attrs) = &field.attrs {
            http_keys.extend(attrs.keys().map(|k| k.to_ascii_lowercase()));
        }
    }
    http_keys.sort_unstable();
    http_keys.dedup();
    let registry = geo_registry(root, fields.iter().map(|(_, rule, _)| rule))?;
    let reverse_tags = bridges
        .iter()
        .filter(|bridge| matches!(bridge.link, super::reverse::Link::Vless { .. }))
        .map(|bridge| bridge.tag.clone());
    crate::outbound::freedom::prepare_rules(root, outbounds, &registry, reverse_tags)?;
    let mut rules = Vec::with_capacity(fields.len() + listeners.len());
    for (i, l) in listeners.into_iter().enumerate() {
        let payload = l
            .sniffing
            .as_ref()
            .is_none_or(|s| s.enabled && !s.metadata_only);
        let sniff = l.sniffing.unwrap_or_default();
        let at = format!("inbounds[{i}].sniffing");
        let mut sniffers = Vec::new();
        for (_, rule, target) in &fields {
            if !payload && target != BLOCK {
                continue;
            }
            if rule.attrs.is_some()
                && rule
                    .inbound_tag
                    .as_ref()
                    .is_none_or(|tags| tags.contains(&l.tag))
                && !sniffers.iter().any(|name| name == "http")
            {
                sniffers.push("http".to_owned());
            }
            if let Some(protocols) = &rule.protocol
                && rule
                    .inbound_tag
                    .as_ref()
                    .is_none_or(|tags| tags.contains(&l.tag))
            {
                for name in protocols {
                    if !sniffers.contains(name) {
                        sniffers.push(name.clone());
                    }
                }
            }
        }
        let mut fake = false;
        let mut overrides = Vec::new();
        for mut name in sniff.dest_override.unwrap_or_default() {
            name.make_ascii_lowercase();
            let name = match name.as_str() {
                "fakedns" | "fakedns+others" => {
                    fake = sniff.enabled;
                    continue;
                }
                "https" | "ssl" => "tls".to_string(),
                "http" | "tls" | "quic" => name,
                _ => bail!("{at}.destOverride: invalid protocol"),
            };
            if !sniff.enabled || !payload {
                continue;
            }
            if !sniffers.contains(&name) {
                sniffers.push(name.clone());
            }
            overrides.push(name);
        }
        let exclude = Rule::panel_exclude(
            sniff.domains_excluded.unwrap_or_default(),
            sniff.ips_excluded.unwrap_or_default(),
            &at,
        )?;
        if !fake && sniffers.is_empty() && (!sniff.enabled || !payload) {
            continue;
        }
        let fake_dns = if !fake {
            FakeDns::Disabled
        } else if sniff.metadata_only {
            FakeDns::MetadataOnly
        } else {
            FakeDns::WithSniffing
        };
        let exclude = exclude.filter(|_| sniff.enabled);
        rules.push(Rule::panel_sniff(
            l.tag,
            fake_dns,
            sniff.route_only,
            sniffers,
            overrides,
            exclude,
        ));
    }
    let mut resolved = false;
    let mut fallback = Vec::new();
    for (i, field, outbound) in fields {
        let ip = field.ip.is_some();
        let watched = torrent.enabled
            && field
                .rule_tag
                .as_ref()
                .is_some_and(|tag| torrent.include_rule_tags.contains(tag));
        let rule = Rule::panel(
            field,
            outbound,
            watched,
            &registry,
            &format!("routing.rules[{i}]"),
        )?;
        if ip && strategy == "IPOnDemand" && !resolved {
            rules.push(Rule::panel_resolve());
            resolved = true;
        }
        if ip && strategy == "IPIfNonMatch" {
            fallback.push(rule.clone());
        }
        rules.push(rule);
    }
    if !fallback.is_empty() {
        rules.push(Rule::panel_resolve());
        rules.extend(fallback);
    }
    Ok(Plan {
        bridges,
        http_keys,
        rules,
        registry,
    })
}

pub(crate) fn dns_rule(raw: &Value, registry: &RuleSetRegistry, index: usize) -> Result<Rule> {
    let at = format!("routing.rules[{index}]");
    let mut field = Field::deserialize(raw).with_context(|| format!("{at}: invalid DNS rule"))?;
    let via = field
        .outbound_tag
        .take()
        .or(field.balancer_tag.take())
        .context("dns: missing detour tag")?;
    Rule::panel(field, via, false, registry, &at)
}

pub(crate) fn port_range(raw: &str, at: &str) -> Result<(u16, u16)> {
    let invalid = || anyhow::anyhow!("{at}: invalid port range");
    let parse = |s: &str| {
        s.parse::<u16>()
            .ok()
            .filter(|_| s.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(invalid)
    };
    if let Some((a, b)) = raw.split_once('-') {
        Ok((parse(a)?, parse(b)?))
    } else {
        let port = parse(raw)?;
        Ok((port, port))
    }
}

pub(crate) fn ranges(value: &Value, at: &str) -> Result<Vec<(u16, u16)>> {
    if let Some(port) = value
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n != 0)
    {
        return Ok(vec![(port, port)]);
    }
    value
        .as_str()
        .with_context(|| format!("{at}: invalid port range"))?
        .split(',')
        .map(|s| {
            let (min, max) = port_range(s.trim(), at)?;
            ensure!(min > 0 && min <= max, "{at}: invalid port range");
            Ok((min, max))
        })
        .collect()
}

fn geoip_parts(raw: &str) -> Option<(bool, Option<&str>, &str)> {
    let rule = raw.trim_start_matches('!');
    let (file, code) = if let Some(code) = rule.strip_prefix("geoip:") {
        (None, code)
    } else {
        let ext = rule
            .strip_prefix("ext:")
            .or_else(|| rule.strip_prefix("ext-ip:"))?;
        let (file, code) = ext.split_once(':').unwrap_or((ext, ""));
        (Some(file), code)
    };
    let category = code.trim_start_matches('!');
    let invert = (raw.len() - rule.len() + code.len() - category.len()) % 2 == 1;
    Some((invert, file, category))
}

pub(super) fn ip_matcher(value: &str) -> (bool, String) {
    let Some((invert, file, category)) = geoip_parts(value) else {
        let ip = value.trim_start_matches('!');
        return ((value.len() - ip.len()) % 2 == 1, ip.to_owned());
    };
    let normalized = match file {
        Some(file) => format!("ext:{file}:{category}"),
        None if category.eq_ignore_ascii_case("private") => "geoip:private".into(),
        None => format!("geoip:{category}"),
    };
    (invert, normalized)
}

/// UDP filters read the selected .dat category even for geoip:private.
pub(crate) fn geoip_rule(raw: &str) -> Result<Option<(bool, String, String)>> {
    let Some((invert, file, category)) = geoip_parts(raw) else {
        return Ok(None);
    };
    let file = file.unwrap_or("geoip.dat");
    ensure!(
        file.rsplit_once('.')
            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("dat")),
        "geodata: UDP filter requires a .dat archive"
    );
    let name = format!("ext:{file}:{category}");
    let (tag, _) = set_name("geoip", &name)?;
    Ok(Some((invert, name, tag)))
}

pub(crate) fn prefix(value: &str, at: &str) -> Result<IpPrefix> {
    let network = if let Ok(ip) = value.parse::<IpAddr>() {
        format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 })
    } else {
        value.to_owned()
    };
    IpPrefix::parse(&network).map_err(|_| anyhow::anyhow!("{at}: invalid IP or subnet"))
}

#[derive(Default)]
pub(crate) struct Domains {
    pub exact: Vec<String>,
    pub suffix: Vec<String>,
    pub keyword: Vec<String>,
    pub regex: Vec<Regex>,
    pub sets: Vec<String>,
}

fn geosite_alias(value: &str) -> Option<String> {
    let rule = value
        .strip_prefix("ext-domain:")
        .or_else(|| value.strip_prefix("ext-site:"))?;
    Some(format!("ext:{rule}"))
}

impl Domains {
    pub(crate) fn parse(values: Vec<String>, at: &str, excluded: bool) -> Result<Self> {
        let mut result = Self::default();
        for value in values {
            let value = geosite_alias(&value).unwrap_or(value);
            let (kind, pattern) = value.split_once(':').unwrap_or(("keyword", &value));
            ensure!(
                kind == "dotless" || !pattern.is_empty(),
                "{at}: empty domain"
            );
            match kind {
                "full" => result.exact.push(pattern.to_lowercase()),
                "domain" => result.suffix.push(pattern.to_lowercase()),
                "keyword" => result.keyword.push(pattern.to_owned()),
                "substr" if excluded => result.keyword.push(pattern.to_owned()),
                "geosite" | "ext" if !excluded => result.sets.push(set_name("geosite", &value)?.0),
                "regexp" | "dotless" => {
                    let expr = if kind == "dotless" {
                        ensure!(!pattern.contains('.'), "{at}: invalid dotless matcher");
                        format!("^[^.]*{pattern}[^.]*$")
                    } else {
                        pattern.to_owned()
                    };
                    result.regex.push(
                        Regex::new(&expr)
                            .map_err(|_| anyhow::anyhow!("{at}: invalid domain expression"))?,
                    );
                }
                _ => bail!("{at}: unsupported domain matcher"),
            }
        }
        Ok(result)
    }
}

// Local .dat references and categories also accept Cyrillic letters. Remote assets stay ASCII.
fn geo_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '\u{0400}'..='\u{0481}' | '\u{048a}'..='\u{052f}')
}

fn filename(file: &str) -> bool {
    file.starts_with(geo_alnum)
        && file.chars().all(|c| geo_alnum(c) || "_!@.-".contains(c))
        && file.rsplit_once('.').is_some_and(|(_, ext)| {
            ext.eq_ignore_ascii_case("dat")
                || (file.is_ascii()
                    && matches!(ext.to_ascii_lowercase().as_str(), "srs" | "json" | "trs"))
        })
}

pub(super) fn set_name<'a>(kind: &str, value: &'a str) -> Result<(String, Option<&'a str>)> {
    let (prefix, rest) = value
        .split_once(':')
        .context("routing: invalid geodata matcher")?;
    let (file, category) = if prefix == "ext" {
        let (f, c) = rest
            .split_once(':')
            .context("routing: missing external category")?;
        ensure!(filename(f), "routing: invalid external filename");
        (Some(f), c)
    } else {
        ensure!(prefix == kind, "routing: unexpected geodata matcher");
        (None, rest)
    };
    let code = category.strip_prefix('!').unwrap_or(category);
    ensure!(
        code.starts_with(geo_alnum)
            && code
                .split('@')
                .all(|part| !part.is_empty()
                    && part.chars().all(|c| geo_alnum(c) || "_!.-".contains(c))),
        "routing: invalid geodata category"
    );
    let category = category.to_lowercase();
    let mut tag = format!("{kind}-{category}");
    if let Some(f) = file {
        let (stem, ext) = f.rsplit_once('.').unwrap();
        if ext.eq_ignore_ascii_case("dat") {
            tag = format!("{kind}:{f}:{category}");
        } else {
            ensure!(
                stem.eq_ignore_ascii_case(&tag) || stem.eq_ignore_ascii_case(&category),
                "routing: external rule-set category mismatch"
            );
            tag = stem.to_ascii_lowercase();
        }
    }
    Ok((tag, file))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    file: String,
    url: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Geodata {
    cron: Option<String>,
    outbound: Option<String>,
    assets: Vec<Asset>,
}

#[derive(PartialEq)]
enum Source {
    Local(String),
    Remote { url: String, format: &'static str },
}

impl Source {
    fn load(self, tag: String, remotes: &mut RemoteRegistry) -> Result<Arc<RuleSet>> {
        let tags = vec![tag];
        match self {
            Self::Local(path) if path.to_ascii_lowercase().ends_with(".trs") => {
                let data = MmapRuleSet::open(path)?;
                Ok(Arc::new(RuleSet::new_with_mmap(tags, Arc::new(data))))
            }
            Self::Local(path) => {
                let data = std::fs::read(path)?;
                let rules = parse_payload(&data, None)?;
                Ok(Arc::new(RuleSet::new(tags, rules)))
            }
            Self::Remote { url, format } => {
                let cache_file = (format == "tsrs").then(|| panel_tsrs_cache_path(&tags[0], &url));
                let set = Arc::new(RuleSet::new(tags.clone(), Vec::new()));
                remotes.push(RemoteRuleSet {
                    tags,
                    set: set.clone(),
                    etag: None,
                    last_updated: None,
                    spec: RemoteSpec {
                        url,
                        format: Some(format.to_owned()),
                        initial_path: None,
                        update_interval: Default::default(),
                        client: Default::default(),
                        mmap: format == "tsrs",
                        delta_update: true,
                        cache_interval: Default::default(),
                        cache_file,
                        mode: Default::default(),
                    },
                });
                Ok(set)
            }
        }
    }
}

fn geo_registry<'a>(
    root: &Value,
    rules: impl Iterator<Item = &'a Field>,
) -> Result<RuleSetRegistry> {
    let mut assets = HashMap::new();
    let geodata = root
        .get("geodata")
        .map(Geodata::deserialize)
        .transpose()
        .map_err(|_| anyhow::anyhow!("geodata.assets: invalid settings"))?
        .unwrap_or_default();
    let scheduled = geodata.cron.as_ref().is_some_and(|cron| !cron.is_empty());
    ensure!(
        !scheduled || geodata.assets.len() <= 100,
        "geodata.assets: too many archives"
    );
    for asset in geodata.assets {
        ensure!(
            asset.file.is_ascii()
                && filename(&asset.file)
                && (!scheduled
                    || asset
                        .file
                        .rsplit_once('.')
                        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("dat")))
                && asset
                    .url
                    .parse::<http::Uri>()
                    .ok()
                    .is_some_and(|url| url.scheme_str() == Some("https")
                        && url.host().is_some()
                        && url
                            .authority()
                            .is_some_and(|auth| !auth.as_str().contains('@'))),
            "geodata.assets: invalid asset name or URL"
        );
        let (stem, ext) = asset.file.rsplit_once('.').unwrap();
        let tag = if ext.eq_ignore_ascii_case("dat") {
            format!("ext:{}", asset.file)
        } else {
            stem.to_ascii_lowercase()
        };
        ensure!(
            assets.insert(tag, asset).is_none(),
            "geodata.assets: duplicate asset"
        );
    }
    let mut entries = HashMap::<String, Source>::new();
    let mut register = |kind: &str, value: &str| -> Result<()> {
        let alias = if kind == "geosite" {
            geosite_alias(value)
        } else {
            None
        };
        let value = alias.as_deref().unwrap_or(value);
        if !(value.starts_with("ext:")
            || value.starts_with("geosite:")
            || value.starts_with("geoip:"))
            || value == "geoip:private"
        {
            return Ok(());
        }
        let (tag, file) = set_name(kind, value)?;
        let item = if let Some(path) = root["_node"]["geodata"].get(value).and_then(Value::as_str) {
            ensure!(
                std::path::Path::new(path).is_absolute() && path.ends_with(".json"),
                "geodata: invalid extracted category path"
            );
            Source::Local(path.to_owned())
        } else {
            let asset = assets.get(&tag);
            let name = match (file, asset) {
                (Some(f), Some(a)) if f != a.file => bail!("geodata: conflicting filenames"),
                (Some(f), _) => f.to_owned(),
                (_, Some(a)) => a.file.clone(),
                _ => format!("{tag}.srs"),
            };
            let format = match name
                .rsplit_once('.')
                .unwrap()
                .1
                .to_ascii_lowercase()
                .as_str()
            {
                "dat" => bail!("geodata: missing prepared archive category"),
                "json" => "source",
                "trs" => "tsrs",
                _ => "binary",
            };
            match asset {
                Some(a) => Source::Remote {
                    url: a.url.clone(),
                    format,
                },
                None => Source::Local(format!("/usr/local/share/tachyon/rules/{name}")),
            }
        };
        ensure!(
            entries.get(&tag).is_none_or(|old| old == &item),
            "geodata: ambiguous rule set"
        );
        entries.insert(tag, item);
        Ok(())
    };
    for field in rules {
        for value in field.domain.iter().flatten() {
            register("geosite", value)?;
        }
        for value in field
            .source
            .iter()
            .chain(field.local_ip.iter())
            .chain(field.ip.iter())
            .flatten()
        {
            register("geoip", &ip_matcher(value).1)?;
        }
    }
    for server in root["dns"]["servers"].as_array().into_iter().flatten() {
        for value in raw_strings(&server["domains"]) {
            register("geosite", value)?;
        }
        let expected = if raw_strings(&server["expectedIPs"]).next().is_some() {
            &server["expectedIPs"]
        } else {
            &server["expectIPs"]
        };
        for value in raw_strings(expected).chain(raw_strings(&server["unexpectedIPs"])) {
            register("geoip", &ip_matcher(value).1)?;
        }
    }
    for outbound in root["outbounds"].as_array().into_iter().flatten() {
        if outbound["protocol"] != "dns" {
            if outbound["streamSettings"]["sockopt"]
                .get("dialerProxy")
                .is_some()
                || outbound.get("proxySettings").is_some()
            {
                continue;
            }
            for rule in outbound["settings"]["finalRules"]
                .as_array()
                .into_iter()
                .flatten()
            {
                for value in raw_strings(&rule["ip"]) {
                    register("geoip", &ip_matcher(value).1)?;
                }
            }
            continue;
        }
        for rule in outbound["settings"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
        {
            for value in raw_strings(&rule["domain"]) {
                register("geosite", value)?;
            }
        }
    }
    let mut filter_sets = HashSet::new();
    let inactive = root["_node"]["inactive"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values());
    let inbound_masks = root["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(inactive)
        .filter_map(|entry| entry.get("obfs").or_else(|| entry["transport"].get("obfs")));
    // Xray validates the archive in both roles, but filters only listener reads.
    let outbound_masks = root["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry["streamSettings"]["finalmask"].get("udp"));
    for layers in inbound_masks.chain(outbound_masks) {
        for layer in layers.as_array().into_iter().flatten() {
            if !layer["type"]
                .as_str()
                .is_some_and(|t| t.eq_ignore_ascii_case("filter"))
            {
                continue;
            }
            let settings = &layer["settings"];
            for value in raw_strings(&settings["allowedSourceIPs"])
                .chain(raw_strings(&settings["blockedSourceIPs"]))
            {
                if let Some((_, name, tag)) = geoip_rule(value)? {
                    ensure!(
                        root["_node"]["geodata"][&name].is_string(),
                        "geodata: missing prepared UDP filter category"
                    );
                    register("geoip", &name)?;
                    filter_sets.insert(tag);
                }
            }
        }
    }
    let mut registry = RuleSetRegistry::new();
    if scheduled
        && !assets.is_empty()
        && let Some(outbound) = geodata.outbound.filter(|tag| !tag.is_empty())
    {
        ensure!(
            root["outbounds"]
                .as_array()
                .is_some_and(|exits| exits.iter().any(|entry| entry["tag"] == outbound)),
            "geodata.outbound: unknown outbound"
        );
        registry.archives = Some(super::rule_set::Archives {
            outbound,
            urls: assets
                .into_values()
                .map(|mut asset| {
                    // Match Xray's migration of legacy XTLS downloads on the proxy path.
                    let url = asset.url.to_ascii_lowercase();
                    if url.ends_with(".dat")
                        && (url.starts_with("https://github.com/xtls/xray-rules-dat/")
                            || url.starts_with(
                                "https://raw.githubusercontent.com/xtls/xray-rules-dat/",
                            ))
                    {
                        asset.url.push_str(".gz");
                    }
                    (asset.file, asset.url)
                })
                .collect(),
        });
    }
    let mut remotes = RemoteRegistry::new();
    for (tag, source) in entries {
        let filter = filter_sets.contains(&tag);
        let set = source
            .load(tag, &mut remotes)
            .map_err(|_| anyhow::anyhow!("geodata: failed to load a rule set"))?;
        ensure!(
            !filter || set.has_geoip(),
            "geodata: empty UDP filter category"
        );
        registry.insert(set);
    }
    registry.attach_remotes(remotes);
    Ok(registry)
}
