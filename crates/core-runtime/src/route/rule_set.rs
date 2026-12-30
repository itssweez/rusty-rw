//! F3 rule sets: the loaded sets and the headless-rule matcher.
//!
//! A rule set is a named list of headless rules (the same shape the SRS
//! container and the source JSON carry). A route rule that references one or
//! more tags matches when any referenced set matches the connection, exactly
//! like `route/rule.RuleSetItem`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::RwLock;

use serde_json::Value;

use super::rule_set_index::{Fallbacks, RuleSetIndex};
use crate::inbound::Target;
use crate::route::ConnContext;

/// A loaded rule set: its tags and the compiled form of the rules it holds.
/// The body sits behind a lock so a remote update is visible to the rules that
/// already hold an `Arc` to this set (reference `RemoteRuleSet.access` +
/// callbacks).
#[derive(Debug)]
pub struct RuleSet {
    tags: Vec<String>,
    body: RwLock<RuleSetBody>,
}

/// What a set holds once compiled. `count` is the number of rules as loaded,
/// not the number of pools, so `rule_count` still answers what it always did.
#[derive(Debug, Default)]
struct RuleSetBody {
    index: RuleSetIndex,
    fallbacks: Fallbacks,
    count: usize,
    mmap: Option<Arc<super::mmap_set::MmapRuleSet>>,
}

/// Shared by the pooled, logical and mmap matchers. A route-only resolve
/// keeps the hostname as destination and stores all answers on the context.
pub(super) fn any_ip(
    ctx: &ConnContext,
    source: bool,
    matches: impl Fn(std::net::IpAddr) -> bool,
) -> bool {
    if source {
        return matches(ctx.source.ip());
    }
    match &ctx.destination {
        Target::Ip(addr) => matches(addr.ip()),
        Target::Domain(..) => ctx.destination_addresses.iter().copied().any(matches),
    }
}

impl RuleSet {
    pub fn new(tags: Vec<String>, rules: Vec<Value>) -> Self {
        let count = rules.len();
        let (index, fallbacks) = RuleSetIndex::compile(&rules);
        Self {
            tags,
            body: RwLock::new(RuleSetBody {
                index,
                fallbacks,
                count,
                mmap: None,
            }),
        }
    }

    /// Construct a rule set backed directly by memory-mapped TSRS binary.
    pub fn new_with_mmap(tags: Vec<String>, mmap: Arc<super::mmap_set::MmapRuleSet>) -> Self {
        let count = mmap.rule_count();
        Self {
            tags,
            body: RwLock::new(RuleSetBody {
                index: RuleSetIndex::default(),
                fallbacks: Fallbacks::default(),
                count,
                mmap: Some(mmap),
            }),
        }
    }

    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    /// The reference resolves `{tag}` per tag, so a multi-tag set matches under
    /// any of its names.
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|known| known == tag)
    }

    /// `adapter.RuleSet.Match`: any headless rule of the set matches. The
    /// simple rules answer from the compiled pools or direct mmap tables;
    /// `logical` and `invert` rules from the compiled fallback tree.
    pub fn matches(&self, ctx: &ConnContext) -> bool {
        self.matches_with_source(ctx, false)
    }

    pub(super) fn matches_with_source(&self, ctx: &ConnContext, source: bool) -> bool {
        self.with(|body| {
            let matched = match &body.mmap {
                Some(mmap) => mmap.view().matches_with_source(ctx, source),
                None => body.index.matches_with_source(ctx, source),
            };
            matched || body.fallbacks.matches_with_source(ctx, source)
        })
    }

    pub fn rule_count(&self) -> usize {
        self.with(|body| body.count)
    }

    pub(super) fn has_geoip(&self) -> bool {
        self.with(|body| body.index.has_geoip())
    }

    pub(crate) fn match_geoip(&self, ip: std::net::IpAddr) -> Option<bool> {
        self.with(|body| body.index.match_geoip(ip))
    }

    pub fn mmap(&self) -> Option<Arc<super::mmap_set::MmapRuleSet>> {
        self.with(|body| body.mmap.clone())
    }

    /// `RemoteRuleSet.loadBytes`: swap the rule list in one step.
    ///
    /// The new rules are compiled *before* the lock is taken. Compiling a geo
    /// list is not free, and a write lock held across it would stall every
    /// matching connection behind an HTTP update.
    pub fn replace_rules(&self, rules: Vec<Value>) {
        let count = rules.len();
        let (index, fallbacks) = RuleSetIndex::compile(&rules);
        let body = RuleSetBody {
            index,
            fallbacks,
            count,
            mmap: None,
        };
        match self.body.write() {
            Ok(mut current) => *current = body,
            Err(poisoned) => *poisoned.into_inner() = body,
        }
    }

    /// Atomically swap the rule-set pointer to a newly mmap'ed TSRS image.
    /// Zero heap allocation and instantaneous lock transition.
    pub fn replace_mmap(&self, mmap: Arc<super::mmap_set::MmapRuleSet>) {
        let count = mmap.rule_count();
        let body = RuleSetBody {
            index: RuleSetIndex::default(),
            fallbacks: Fallbacks::default(),
            count,
            mmap: Some(mmap),
        };
        match self.body.write() {
            Ok(mut current) => *current = body,
            Err(poisoned) => *poisoned.into_inner() = body,
        }
    }

    fn with<T>(&self, read: impl FnOnce(&RuleSetBody) -> T) -> T {
        match self.body.read() {
            Ok(body) => read(&body),
            Err(poisoned) => read(&poisoned.into_inner()),
        }
    }

    /// The compiled pools, for the CLI's `rule-set match` and for tests.
    pub fn index(&self) -> RuleSetIndexClone {
        self.with(|body| RuleSetIndexClone {
            index: body.index.clone(),
        })
    }

    /// How many rules had to keep the old interpreter (`logical` or `invert`).
    pub fn fallback_count(&self) -> usize {
        self.with(|body| body.fallbacks.len())
    }
}

/// A cheap handle for callers outside the lock: the index is immutable once
/// built, and cloning it costs one atomic bump per pool rather than a lock.
#[derive(Clone, Debug)]
pub struct RuleSetIndexClone {
    index: RuleSetIndex,
}

impl RuleSetIndexClone {
    pub fn domain_count(&self) -> usize {
        self.index.domain_count()
    }

    pub fn has_domain(&self, domain: &str) -> bool {
        self.index.has_domain(domain)
    }

    pub fn has_suffix(&self, suffix: &str) -> bool {
        self.index.has_suffix(suffix)
    }

    pub fn has_keyword(&self, host: &str) -> bool {
        self.index.has_keyword(host)
    }

    pub fn has_prefix(&self, address: std::net::IpAddr, bits: u32) -> bool {
        self.index.has_prefix(address, bits)
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
}

/// Only scheduled archives from this router generation may use its outbound.
#[derive(Debug)]
pub(crate) struct Archives {
    pub outbound: String,
    pub urls: HashMap<String, String>,
}

/// The tag → set registry built from `route.rule_set`.
#[derive(Debug, Default)]
pub struct RuleSetRegistry {
    sets: HashMap<String, Arc<RuleSet>>,
    pub(crate) remotes: super::rule_set_remote::RemoteRegistry,
    pub(crate) archives: Option<Archives>,
}

impl RuleSetRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, set: Arc<RuleSet>) {
        for tag in set.tags() {
            self.sets.insert(tag.clone(), set.clone());
        }
    }

    pub fn get(&self, tag: &str) -> Option<&Arc<RuleSet>> {
        self.sets.get(tag)
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// Remote sets fetch during start; the registry keeps their state.
    pub fn attach_remotes(&mut self, remotes: super::rule_set_remote::RemoteRegistry) {
        self.remotes = remotes;
    }

    /// `RemoteRuleSet.StartContext` for every remote set, then the updaters.
    pub async fn start_remote(&self, router: &Arc<crate::route::Router>) -> anyhow::Result<()> {
        self.remotes.start_all(router).await?;
        self.remotes.spawn_updaters(Arc::clone(router));
        Ok(())
    }

    /// `RuleSetItem.Start`: every referenced tag must exist.
    pub fn resolve(&self, tags: &[String]) -> anyhow::Result<Vec<Arc<RuleSet>>> {
        let mut out = Vec::with_capacity(tags.len());
        for tag in tags {
            match self.get(tag) {
                Some(set) => out.push(set.clone()),
                None => anyhow::bail!("rule-set not found: {tag}"),
            }
        }
        Ok(out)
    }
}

/// One headless rule against a connection.
pub fn match_rule(rule: &Value, ctx: &ConnContext) -> bool {
    let Some(rule) = rule.as_object() else {
        return false;
    };
    let matched = if rule.get("type").and_then(Value::as_str) == Some("logical") {
        let rules: Vec<Value> = rule
            .get("rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        match rule.get("mode").and_then(Value::as_str).unwrap_or("and") {
            "or" => rules.iter().any(|sub| match_rule(sub, ctx)),
            _ => !rules.is_empty() && rules.iter().all(|sub| match_rule(sub, ctx)),
        }
    } else {
        match_default(rule, ctx)
    };
    matched != (rule.get("invert") == Some(&Value::Bool(true)))
}

fn match_default(rule: &serde_json::Map<String, Value>, ctx: &ConnContext) -> bool {
    // 1. Destination criteria: domain, domain_suffix, domain_keyword, ip_cidr
    let has_domain = rule.contains_key("domain")
        || rule.contains_key("domain_suffix")
        || rule.contains_key("domain_keyword");
    let has_ip = rule.contains_key("ip_cidr");
    if has_domain || has_ip {
        let mut dest_matched = false;
        if let Some(domain) = super::rule::domain_host(ctx)
            && has_domain
        {
            dest_matched = list(rule.get("domain"))
                .iter()
                .any(|entry| entry == domain.as_ref())
                || list(rule.get("domain_suffix"))
                    .iter()
                    .any(|entry| super::rule::domain_suffix_match(&domain, entry))
                || list(rule.get("domain_keyword"))
                    .iter()
                    .any(|entry| domain.contains(entry.as_str()));
        }
        if !dest_matched
            && has_ip
            && let Target::Ip(addr) = &ctx.destination
        {
            dest_matched = list(rule.get("ip_cidr"))
                .iter()
                .any(|entry| prefix_contains(entry, addr.ip()));
        }
        if !dest_matched {
            return false;
        }
    }

    // 2. Source IP criteria
    if rule.contains_key("source_ip_cidr")
        && !list(rule.get("source_ip_cidr"))
            .iter()
            .any(|entry| prefix_contains(entry, ctx.source.ip()))
    {
        return false;
    }

    // 3. Destination Port criteria
    let has_port = rule.contains_key("port");
    let has_port_range = rule.contains_key("port_range");
    if has_port || has_port_range {
        let destination_port = ctx.destination.port();
        let port_matched = (has_port && ports(rule.get("port")).contains(&destination_port))
            || (has_port_range
                && list(rule.get("port_range"))
                    .iter()
                    .any(|entry| port_range_contains(entry, destination_port)));
        if !port_matched {
            return false;
        }
    }

    // 4. Source Port criteria
    let has_source_port = rule.contains_key("source_port");
    let has_source_port_range = rule.contains_key("source_port_range");
    if has_source_port || has_source_port_range {
        let source_port = ctx.source.port();
        let port_matched = (has_source_port
            && ports(rule.get("source_port")).contains(&source_port))
            || (has_source_port_range
                && list(rule.get("source_port_range"))
                    .iter()
                    .any(|entry| port_range_contains(entry, source_port)));
        if !port_matched {
            return false;
        }
    }

    // 5. Network criteria
    match rule.get("network") {
        None => true,
        Some(Value::Array(entries)) => entries.iter().any(|entry| entry == ctx.network),
        Some(entry) => entry == ctx.network,
    }
}

/// `badoption.Listable[uint16]`: the SRS container stores numbers.
/// Shared with the compiled index, which folds these lists once at load.
pub(crate) fn ports(value: Option<&Value>) -> Vec<u16> {
    match value {
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .into_iter()
            .collect(),
        Some(Value::String(text)) => text.parse().into_iter().collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_u64().and_then(|value| u16::try_from(value).ok()))
            .collect(),
        _ => Vec::new(),
    }
}

/// `badoption.Listable[string]`. Shared with the compiled index, which folds
/// these lists once at load instead of rebuilding them per lookup.
pub(crate) fn list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

fn prefix_contains(prefix: &str, address: std::net::IpAddr) -> bool {
    let Some((base, bits)) = prefix.split_once('/') else {
        return false;
    };
    let (Ok(base), Ok(bits)) = (base.parse::<std::net::IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (base, address) {
        (std::net::IpAddr::V4(base), std::net::IpAddr::V4(address)) => {
            let mask = match bits {
                0 => 0,
                n if n >= 32 => u32::MAX,
                n => u32::MAX << (32 - n),
            };
            u32::from(base) & mask == u32::from(address) & mask
        }
        (std::net::IpAddr::V6(base), std::net::IpAddr::V6(address)) => {
            let mask = match bits {
                0 => 0,
                n if n >= 128 => u128::MAX,
                n => u128::MAX << (128 - n),
            };
            u128::from(base) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

fn port_range_contains(range: &str, port: u16) -> bool {
    let Some((from, to)) = range.split_once('-') else {
        return false;
    };
    match (from.trim().parse::<u16>(), to.trim().parse::<u16>()) {
        (Ok(from), Ok(to)) => port >= from && port <= to,
        _ => false,
    }
}
