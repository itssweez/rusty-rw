use super::{ConnMeta, Live, Registry, registry};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) struct Disabled {
    pub(super) user_up: bool,
    pub(super) user_down: bool,
    pub(super) external_inbound: bool,
    pub(super) external_outbound: bool,
    pub(super) online: bool,
}

impl Disabled {
    fn new(user: &Value) -> Self {
        Self {
            user_up: user["statsUserUplink"] == false,
            user_down: user["statsUserDownlink"] == false,
            external_inbound: false,
            external_outbound: false,
            online: user["statsUserOnline"] == false,
        }
    }
}

// Xray's SessionDefault. A missing level uses these defaults, not level 0.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct Limits {
    pub handshake: u32,
    pub idle: u32,
    pub uplink: u32,
    pub downlink: u32,
    buffer: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake: 60,
            idle: 300,
            uplink: 1,
            downlink: 1,
            buffer: if cfg!(target_arch = "aarch64") {
                4 * 1024
            } else {
                512 * 1024
            },
        }
    }
}

impl Limits {
    pub(crate) fn new(level: &Value) -> Self {
        let defaults = Self::default();
        let seconds = |key: &str, fallback| level[key].as_u64().map_or(fallback, |n| n as u32);
        Self {
            handshake: seconds("handshake", defaults.handshake),
            idle: seconds("connIdle", defaults.idle),
            uplink: seconds("uplinkOnly", defaults.uplink),
            downlink: seconds("downlinkOnly", defaults.downlink),
            // No intermediate queue: keep one read in flight even at zero.
            buffer: match level["bufferSize"].as_i64() {
                None => defaults.buffer,
                Some(0) => 8192,
                Some(n) if n < 0 => usize::MAX,
                Some(n) => (n as usize).saturating_mul(1024),
            },
        }
    }

    pub(crate) fn chunk(self, size: usize) -> usize {
        size.min(self.buffer)
    }

    fn earlier(mut self, other: Self) -> Self {
        self.idle = self.idle.min(other.idle);
        self.uplink = self.uplink.min(other.uplink);
        self.downlink = self.downlink.min(other.downlink);
        self
    }
}

#[derive(Default, Clone, Copy, PartialEq)]
pub(super) struct Level {
    pub(super) disabled: Disabled,
    pub(super) limits: Limits,
}

static HANDSHAKE: AtomicU32 = AtomicU32::new(60);

pub(crate) fn handshake() -> Duration {
    Duration::from_secs(HANDSHAKE.load(Ordering::Relaxed).into())
}

pub(crate) fn limits_for(tag: Option<&str>, user: Option<&str>) -> Limits {
    let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    guard.policy.session(tag, user, None).limits
}

pub(crate) fn route_idle(meta: &ConnMeta, outbound_only: bool) -> u32 {
    let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    let policy = &guard.policy;
    if outbound_only {
        policy
            .outbound_limits(meta)
            .unwrap_or(policy.base.limits)
            .idle
    } else {
        policy.level(meta).limits.idle
    }
}

pub(crate) fn initial_stream_idle(tag: &str, user: &str) -> u32 {
    let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    let policy = &guard.policy;
    policy
        .session(Some(tag), Some(user), Some(&policy.pending))
        .limits
        .idle
}

#[derive(Default, PartialEq)]
struct Inbound {
    level: u64,
    users: HashMap<String, u64>,
    dispatch_link: bool,
    wireguard: bool,
}

#[derive(Default, PartialEq)]
pub(super) struct Policy {
    base: Level,
    levels: HashMap<u64, Level>,
    inbounds: HashMap<String, Inbound>,
    outbounds: HashMap<String, Limits>,
    pending: Limits,
    wireguard_outbounds: HashSet<String>,
}

impl Policy {
    fn build(root: &Value) -> Self {
        let mut next = Self::default();
        for (id, level) in root["policy"]["levels"].as_object().into_iter().flatten() {
            let limits = Limits::new(level);
            if id == "0" {
                // Remnanode always enables the system and level 0 counters.
                next.base.limits = limits;
            } else if let Ok(id) = id.parse() {
                let disabled = Disabled::new(level);
                if disabled != Disabled::default() || limits != Limits::default() {
                    next.levels.insert(id, Level { disabled, limits });
                }
            }
        }
        let custom = !next.levels.is_empty() || next.base != Level::default();
        let active = root["inbounds"].as_array().into_iter().flatten();
        let inactive = root["_node"]["inactive"]
            .as_object()
            .into_iter()
            .flat_map(|v| v.values());
        for entry in active.chain(inactive) {
            let wireguard = entry["type"] == "wireguard";
            if !custom && !wireguard {
                continue;
            }
            let Some(tag) = entry["tag"].as_str() else {
                continue;
            };
            let mut inbound = Inbound {
                level: entry["user_level"].as_u64().unwrap_or_default(),
                users: HashMap::new(),
                dispatch_link: !matches!(
                    entry["type"].as_str(),
                    Some("vmess" | "trojan" | "shadowsocks")
                ),
                wireguard,
            };
            for user in entry["users"].as_array().into_iter().flatten() {
                if let Some(level) = user["level"].as_u64().filter(|&id| id != 0)
                    && let Some(name) = user.get("email").unwrap_or(&user["username"]).as_str()
                {
                    inbound.users.insert(name.to_owned(), level);
                }
            }
            next.inbounds.insert(tag.to_owned(), inbound);
        }
        for (i, entry) in root["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let tag = entry["tag"].as_str().unwrap_or_default();
            if !tag.is_empty() && entry["protocol"] == "wireguard" {
                next.wireguard_outbounds.insert(tag.to_owned());
            }
            if custom && (i == 0 || !tag.is_empty()) {
                let id = crate::panel::outbound::user_level(entry);
                let limits = next.by_id(id).limits;
                next.outbounds.insert(tag.to_owned(), limits);
            }
        }
        // Before the first datagram only a timeout common to all exits is known.
        let mut exits = next.outbounds.values();
        if let Some(first) = exits.next()
            && exits.all(|exit| exit.idle == first.idle)
        {
            next.pending.idle = first.idle;
        }
        next
    }

    fn by_id(&self, id: u64) -> Level {
        if id == 0 {
            self.base
        } else {
            self.levels.get(&id).copied().unwrap_or_default()
        }
    }

    fn session(&self, tag: Option<&str>, user: Option<&str>, outbound: Option<&Limits>) -> Level {
        let Some(inbound) = tag.and_then(|tag| self.inbounds.get(tag)) else {
            return self.base;
        };
        let id = user
            .and_then(|name| inbound.users.get(name))
            .copied()
            .unwrap_or(inbound.level);
        let mut level = self.by_id(id);
        level.disabled.external_inbound = inbound.wireguard;
        if let Some(out) = outbound {
            let limits = &mut level.limits;
            if inbound.dispatch_link {
                // Xray's DispatchLink has no inbound timer or intermediate pipe.
                limits.idle = out.idle;
                limits.uplink = out.uplink;
                limits.downlink = out.downlink;
                limits.buffer = usize::MAX;
            } else {
                // Dispatch runs both timers. Whichever expires first closes the link.
                *limits = limits.earlier(*out);
            }
        }
        level
    }

    fn outbound_limits(&self, meta: &ConnMeta) -> Option<Limits> {
        if self.outbounds.is_empty() {
            None
        } else {
            meta.chains
                .iter()
                .filter_map(|tag| self.outbounds.get(tag).copied())
                .reduce(Limits::earlier)
        }
    }

    pub(super) fn level(&self, meta: &ConnMeta) -> Level {
        if self.inbounds.is_empty() && self.wireguard_outbounds.is_empty() {
            return self.base;
        }
        let tag = meta.context.as_ref().and_then(|ctx| ctx.inbound.as_deref());
        let outbound = self.outbound_limits(meta);
        let mut level = self.session(tag, meta.user(), outbound.as_ref());
        level.disabled.external_outbound = !self.wireguard_outbounds.is_empty()
            && meta
                .exit()
                .is_some_and(|tag| self.wireguard_outbounds.contains(tag));
        level
    }

    pub(super) fn active(
        &self,
        ids: &std::collections::HashSet<u64>,
        live: &HashMap<u64, Live>,
    ) -> usize {
        if self.levels.is_empty() {
            return ids.len();
        }
        ids.iter().filter(|id| !live[id].disabled.online).count()
    }
}

impl Live {
    fn apply_policy(&mut self, next: Disabled) {
        if self.disabled != next {
            self.shared.journal.configure(next);
            self.disabled = next;
        }
    }
}

pub(crate) fn configure(root: &Value) {
    let next = Policy::build(root);
    let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    let Registry { policy, live, .. } = &mut *guard;
    if *policy != next {
        HANDSHAKE.store(next.base.limits.handshake, Ordering::Relaxed);
        for session in live.values_mut() {
            session.apply_policy(next.level(&session.shared.meta).disabled);
        }
        *policy = next;
    }
}

pub(crate) fn patch(tag: &str, remove: Option<&[String]>, clients: &[Value]) {
    let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    let Registry {
        policy,
        live,
        by_user,
        ..
    } = &mut *guard;
    let Some(inbound) = policy.inbounds.get_mut(tag) else {
        return;
    };
    if let Some(remove) = remove {
        for name in remove {
            inbound.users.remove(name);
        }
    } else {
        inbound.users = HashMap::new();
    }
    for client in clients {
        let name = client["email"].as_str().unwrap();
        let level = client["level"].as_u64().filter(|&id| id != 0);
        if inbound.users.get(name).copied() == level {
            continue;
        }
        if let Some(id) = level {
            inbound.users.insert(name.to_owned(), id);
        } else {
            inbound.users.remove(name);
        }
        let disabled = level
            .and_then(|id| policy.levels.get(&id))
            .map(|l| l.disabled)
            .unwrap_or_default();
        for id in by_user.get(name).into_iter().flatten() {
            let session = live.get_mut(id).unwrap();
            let meta = &session.shared.meta;
            if meta.context.as_ref().and_then(|ctx| ctx.inbound.as_deref()) == Some(tag) {
                session.apply_policy(Disabled {
                    external_outbound: session.disabled.external_outbound,
                    ..disabled
                });
            }
        }
    }
}
