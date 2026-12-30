//! Direct constructors for panel matchers. Each field is a condition; multiple
//! entries within that field are alternatives.
use super::*;
use crate::route::{
    panel::{Domains, Field, ip_matcher, prefix, ranges, set_name},
    rule_set::{RuleSet, RuleSetRegistry, any_ip},
};
use anyhow::{Result, bail, ensure};

impl DefaultRule {
    fn panel() -> Self {
        Self {
            plain: Vec::new(),
            source_address: Vec::new(),
            source_port: Vec::new(),
            dest_address: Vec::new(),
            dest_ip_cidr: Vec::new(),
            dest_port: Vec::new(),
            has_items: true,
            rule_sets: Vec::new(),
            rule_set_ip_cidr_match_source: false,
            invert: false,
            action: Action::Direct,
        }
    }

    fn domains(names: Domains, registry: &RuleSetRegistry) -> Result<Self> {
        let mut rule = Self::panel();
        if !names.exact.is_empty() {
            rule.dest_address.push(DomainItem::Exact(names.exact));
        }
        if !names.suffix.is_empty() {
            rule.dest_address.push(DomainItem::Suffix(names.suffix));
        }
        if !names.keyword.is_empty() {
            rule.dest_address.push(DomainItem::Keyword(names.keyword));
        }
        if !names.regex.is_empty() {
            rule.dest_address.push(DomainItem::Regex(names.regex));
        }
        rule.rule_sets = registry.resolve(&names.sets)?;
        Ok(rule)
    }

    fn finish(self) -> Rule {
        Rule::Default(Box::new(self))
    }
}

fn ports(value: &Value, at: &str) -> Result<Vec<PortItem>> {
    let mut numbers = Vec::new();
    let mut intervals = Vec::new();
    for (a, b) in ranges(value, at)? {
        if a == b {
            numbers.push(a);
        } else {
            intervals.push((a, b));
        }
    }
    let mut items = Vec::new();
    if !numbers.is_empty() {
        items.push(PortItem::Ports(numbers));
    }
    if !intervals.is_empty() {
        items.push(PortItem::Ranges(intervals));
    }
    Ok(items)
}

#[derive(Debug, Clone)]
pub(super) struct ExcludedIps {
    source: bool,
    prefixes: Vec<IpPrefix>,
    private: bool,
    sets: Vec<Arc<RuleSet>>,
}

impl ExcludedIps {
    pub(super) fn matches(&self, ctx: &ConnContext) -> bool {
        // Xray inverts the CIDR and GeoIP unions separately, only for families they contain.
        fn outside(mut hits: impl Iterator<Item = bool>) -> bool {
            hits.next() == Some(false) && !hits.any(|hit| hit)
        }
        any_ip(ctx, self.source, |ip| {
            outside(
                self.prefixes
                    .iter()
                    .filter(|net| net.is_v4() == ip.is_ipv4())
                    .map(|net| net.contains(ip)),
            ) || outside(
                self.sets
                    .iter()
                    .filter_map(|set| set.match_geoip(ip))
                    .chain(self.private.then(|| !is_public_addr(ip))),
            )
        })
    }
}

fn ips(
    values: Vec<String>,
    source: bool,
    registry: Option<&RuleSetRegistry>,
    at: &str,
) -> Result<Rule> {
    let mut groups = Vec::new();
    let mut addresses = [Vec::new(), Vec::new()];
    for value in values {
        let (negative, value) = ip_matcher(&value);
        addresses[negative as usize].push(value);
    }
    for (i, values) in addresses.into_iter().enumerate() {
        if values.is_empty() {
            continue;
        }
        let mut part = DefaultRule::panel();
        let mut sets = Vec::new();
        let mut private = false;
        let mut prefixes = Vec::new();
        for v in values {
            if v == "geoip:private" || (registry.is_none() && v == "private") {
                private = true;
            } else if registry.is_some() && (v.starts_with("geoip:") || v.starts_with("ext:")) {
                sets.push(set_name("geoip", &v)?.0);
            } else {
                prefixes.push(prefix(&v, at)?);
            }
        }
        if let Some(registry) = registry {
            part.rule_sets = registry.resolve(&sets)?;
        }
        // Keep generic and remote rule sets on their regular matcher.
        if i == 1 && part.rule_sets.iter().all(|set| set.has_geoip()) {
            part.plain
                .push(PlainItem::ExcludedIps(Box::new(ExcludedIps {
                    source,
                    prefixes,
                    private,
                    sets: std::mem::take(&mut part.rule_sets),
                })));
            groups.push(part.finish());
            continue;
        }
        part.invert = i == 1;
        if source {
            if !prefixes.is_empty() {
                part.source_address.push(AddressItem::Cidr(prefixes));
            }
            if private {
                part.source_address.push(AddressItem::IsPrivate);
            }
            part.rule_set_ip_cidr_match_source = true;
        } else {
            if !prefixes.is_empty() {
                part.dest_ip_cidr.push(IpCidrItem {
                    prefixes,
                    is_private: false,
                });
            }
            if private {
                part.dest_ip_cidr.push(IpCidrItem {
                    prefixes: Vec::new(),
                    is_private: true,
                });
            }
        }
        if !source && part.invert {
            // Unresolved names are not IPs outside the excluded networks.
            let mut any = DefaultRule::panel();
            any.dest_ip_cidr.push(IpCidrItem {
                prefixes: vec![IpPrefix::parse("0.0.0.0/0")?, IpPrefix::parse("::/0")?],
                is_private: false,
            });
            groups.push(combine(LogicalMode::And, vec![any.finish(), part.finish()]));
        } else {
            groups.push(part.finish());
        }
    }
    Ok(combine(LogicalMode::Or, groups))
}

fn combine(mode: LogicalMode, mut rules: Vec<Rule>) -> Rule {
    debug_assert!(!rules.is_empty());
    if rules.len() == 1 {
        rules.pop().unwrap()
    } else {
        Rule::Logical(Box::new(LogicalRule {
            mode,
            rules,
            invert: false,
            action: Action::Direct,
        }))
    }
}

impl Rule {
    pub(crate) fn panel_ips(
        values: Vec<String>,
        registry: &RuleSetRegistry,
        at: &str,
    ) -> Result<Self> {
        ips(values, false, Some(registry), at)
    }

    pub(in crate::route) fn panel(
        field: Field,
        outbound: String,
        watched: bool,
        registry: &RuleSetRegistry,
        at: &str,
    ) -> Result<Self> {
        let mut base = DefaultRule::panel();
        if let Some(tags) = field.inbound_tag {
            base.plain.push(PlainItem::Inbound(tags));
        }
        if let Some(users) = field.user {
            if users.iter().any(|u| u.starts_with("regexp:")) {
                ensure!(
                    !users.iter().any(|u| u == "regexp:"),
                    "{at}.user: empty expression"
                );
                let set = regex::RegexSet::new(users.into_iter().map(|user| {
                    match user.strip_prefix("regexp:") {
                        Some(pattern) => pattern.to_owned(),
                        None => format!(r"\A{}\z", regex::escape(&user)),
                    }
                }))
                .map_err(|_| anyhow::anyhow!("{at}.user: invalid expression"))?;
                base.plain.push(PlainItem::UserRegex(set));
            } else {
                base.plain.push(PlainItem::AuthUser(users));
            }
        }
        if let Some(list) = field.local_os {
            let os = match std::env::consts::OS {
                "macos" => "darwin",
                name => name,
            };
            base.plain.push(PlainItem::LocalOs(
                list.iter().any(|v| v.eq_ignore_ascii_case(os)),
            ));
        }
        if let Some(list) = field.local_ip {
            let rule = ips(list, true, Some(registry), &format!("{at}.localIP"))?;
            base.plain.push(PlainItem::LocalIp(Box::new(rule)));
        }
        if let Some(value) = field.local_port {
            base.plain.push(PlainItem::LocalPort(ports(
                &value,
                &format!("{at}.localPort"),
            )?));
        }
        if let Some(value) = field.vless_route {
            base.plain.push(PlainItem::VlessRoute(ports(
                &value,
                &format!("{at}.vlessRoute"),
            )?));
        }
        if let Some(attrs) = field.attrs {
            ensure!(!attrs.is_empty(), "{at}.attrs: empty attributes");
            let mut tests = Vec::with_capacity(attrs.len());
            for (key, pattern) in attrs {
                ensure!(!key.is_empty(), "{at}.attrs: empty attribute");
                let re = Regex::new(&pattern)
                    .map_err(|_| anyhow::anyhow!("{at}.attrs: invalid expression"))?;
                tests.push((key.to_ascii_lowercase(), re));
            }
            base.plain.push(PlainItem::HttpAttrs(tests));
        }
        if let Some(network) = field.network {
            ensure!(
                network.iter().all(|n| matches!(n.as_str(), "tcp" | "udp")),
                "{at}.network: invalid network"
            );
            base.plain.push(PlainItem::Network(network));
        }
        if let Some(protocols) = field.protocol {
            ensure!(
                protocols.iter().all(|v| matches!(
                    v.as_str(),
                    "http"
                        | "tls"
                        | "quic"
                        | "bittorrent"
                        | "dns"
                        | "stun"
                        | "dtls"
                        | "ssh"
                        | "rdp"
                        | "ntp"
                )),
                "{at}.protocol: unsupported protocol"
            );
            base.plain.push(PlainItem::Protocol(protocols));
        }
        if let Some(value) = field.port {
            base.dest_port = ports(&value, at)?;
        }
        if let Some(value) = field.source_port {
            base.source_port = ports(&value, at)?;
        }
        let mut clauses = Vec::new();
        if !base.plain.is_empty() || !base.source_port.is_empty() || !base.dest_port.is_empty() {
            clauses.push(base.finish());
        }
        if let Some(values) = field.domain {
            clauses
                .push(DefaultRule::domains(Domains::parse(values, at, false)?, registry)?.finish());
        }
        if let Some(values) = field.ip {
            clauses.push(ips(values, false, Some(registry), at)?);
        }
        if let Some(values) = field.source {
            clauses.push(ips(values, true, Some(registry), at)?);
        }
        if let Some(processes) = field.process {
            if processes.iter().any(|v| v.ends_with('/')) {
                bail!("{at}.process: expected a file, not directory");
            }
            let (names, paths): (Vec<_>, Vec<_>) =
                processes.into_iter().partition(|p| !p.contains('/'));
            let mut alternatives = Vec::new();
            for item in [PlainItem::ProcessName(names), PlainItem::ProcessPath(paths)] {
                if matches!(&item,PlainItem::ProcessName(v)|PlainItem::ProcessPath(v) if v.is_empty())
                {
                    continue;
                }
                let mut proc = DefaultRule::panel();
                proc.plain.push(item);
                alternatives.push(proc.finish());
            }
            clauses.push(combine(LogicalMode::Or, alternatives));
        }
        ensure!(!clauses.is_empty(), "{at}: missing match condition");
        let mut rule = combine(LogicalMode::And, clauses);
        let action = Action::Route {
            outbound,
            watched,
            opts: RouteOptions::default(),
        };
        match &mut rule {
            Rule::Default(r) => r.action = action,
            Rule::Logical(r) => r.action = action,
        }
        Ok(rule)
    }

    pub(in crate::route) fn panel_sniff(
        tag: String,
        fake_dns: super::FakeDns,
        route_only: bool,
        sniffer: Vec<String>,
        override_protocols: Vec<String>,
        exclude: Option<Rule>,
    ) -> Self {
        let mut rule = DefaultRule::panel();
        rule.plain.push(PlainItem::Inbound(vec![tag]));
        rule.action = Action::Sniff {
            fake_dns,
            route_only,
            sniffer,
            override_protocols,
            exclude,
            timeout: DEFAULT_SNIFF_TIMEOUT,
        };
        rule.finish()
    }

    pub(in crate::route) fn panel_exclude(
        domains: Vec<String>,
        excluded: Vec<String>,
        at: &str,
    ) -> Result<Option<Self>> {
        let mut clauses = Vec::new();
        if !domains.is_empty() {
            clauses.push(
                DefaultRule::domains(Domains::parse(domains, at, true)?, &RuleSetRegistry::new())?
                    .finish(),
            );
        }
        if !excluded.is_empty() {
            clauses.push(ips(excluded, false, None, at)?);
        }
        Ok((!clauses.is_empty()).then(|| combine(LogicalMode::Or, clauses)))
    }

    pub(in crate::route) fn panel_resolve() -> Self {
        let mut rule = DefaultRule::panel();
        rule.dest_address
            .push(DomainItem::Regex(vec![Regex::new(".+").unwrap()]));
        rule.action = Action::Resolve(ResolveAction {
            route_only: true,
            server: None,
            strategy: None,
            timeout: None,
        });
        rule.finish()
    }
}
