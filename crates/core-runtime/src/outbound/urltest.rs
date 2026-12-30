//! Remnawave balancer selection and shared Observatory probes.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use serde_json::Value;

use crate::inbound::{Conn, Target};
use crate::route::{Router, RouterInner};

mod observatory;
use super::wireguard::noise::fast_prng_u64;
use observatory::Strategy;
pub(crate) use observatory::{Balancer, Observatory};

pub struct Urltest {
    shared: Arc<Shared>,
    observer: Option<Arc<Observatory>>,
}

struct Shared {
    members: Vec<String>,
    resolved: OnceLock<Vec<usize>>,
    current: AtomicUsize,
    strategy: Strategy,
    fallback: Option<String>,
    eligible: Option<RwLock<Vec<usize>>>,
}

impl Urltest {
    fn group(members: Vec<String>, strategy: Strategy, fallback: Option<String>) -> Self {
        let eligible = match &strategy {
            Strategy::LeastLoad(load) if !load.single() => Some(RwLock::new(Vec::new())),
            Strategy::Random | Strategy::RoundRobin if fallback.is_some() => {
                Some(RwLock::new((0..members.len()).collect()))
            }
            _ => None,
        };
        let initial = if fallback.is_some()
            && matches!(strategy, Strategy::LeastPing | Strategy::LeastLoad(_))
        {
            members.len()
        } else {
            0
        };
        Self {
            shared: Arc::new(Shared {
                members,
                resolved: OnceLock::new(),
                current: AtomicUsize::new(initial),
                strategy,
                fallback,
                eligible,
            }),
            observer: None,
        }
    }

    /// Resolve member tags against the built outbound table (at startup).
    pub fn resolve(&self, tags: &std::collections::HashMap<String, usize>) -> anyhow::Result<()> {
        let mut resolved = Vec::with_capacity(
            self.shared.members.len() + usize::from(self.shared.fallback.is_some()),
        );
        for tag in &self.shared.members {
            let index = tags.get(tag).copied().ok_or_else(|| {
                anyhow::anyhow!("urltest member references unknown outbound {tag:?}")
            })?;
            resolved.push(index);
        }
        if let Some(tag) = &self.shared.fallback {
            resolved.push(
                *tags
                    .get(tag)
                    .ok_or_else(|| anyhow::anyhow!("unknown fallback outbound"))?,
            );
        }
        let _ = self.shared.resolved.set(resolved);
        Ok(())
    }

    pub async fn connect(&self, router: &Router, target: &Target) -> io::Result<Conn> {
        let member = self
            .next_index()
            .ok_or_else(|| io::Error::other("urltest members not resolved"))?;
        router.connect_index(member, target).await
    }

    pub async fn connect_udp(
        &self,
        router: &Router,
        target: &Target,
    ) -> io::Result<tokio::net::UdpSocket> {
        let member = self
            .next_index()
            .ok_or_else(|| io::Error::other("urltest members not resolved"))?;
        router.connect_udp_index(member, target).await
    }

    /// Member tags in configured order.
    pub fn all(&self) -> &[String] {
        &self.shared.members
    }

    // Resolved indices include the configured fallback as well as regular members.
    pub(crate) fn contains_index(&self, index: usize) -> bool {
        self.shared
            .resolved
            .get()
            .is_some_and(|members| members.contains(&index))
    }

    fn position(&self, advance: bool) -> usize {
        let group = &self.shared;
        if group.eligible.is_none()
            && matches!(group.strategy, Strategy::LeastPing | Strategy::LeastLoad(_))
        {
            return group.current.load(Ordering::Relaxed);
        }
        let eligible = group
            .eligible
            .as_ref()
            .map(|list| list.read().expect("eligible members"));
        let count = eligible
            .as_ref()
            .map_or(group.members.len(), |list| list.len());
        if count == 0 {
            return group.fallback.as_ref().map_or(0, |_| group.members.len());
        }
        let position = if matches!(group.strategy, Strategy::RoundRobin) {
            (if advance {
                group.current.fetch_add(1, Ordering::Relaxed)
            } else {
                group.current.load(Ordering::Relaxed)
            }) % count
        } else if advance && count > 1 {
            fast_prng_u64() as usize % count
        } else {
            0
        };
        eligible.map_or(position, |list| list[position])
    }

    pub fn now(&self) -> &str {
        let index = self.position(false);
        self.shared
            .members
            .get(index)
            .or(self.shared.fallback.as_ref())
            .expect("resolved member")
    }

    /// Rotation happens only when dialing, never during a status lookup.
    pub(crate) fn next_index(&self) -> Option<usize> {
        self.shared
            .resolved
            .get()?
            .get(self.position(true))
            .copied()
    }

    pub(crate) fn needs_probe(&self) -> bool {
        self.observer.is_some()
    }

    pub(crate) fn observed(&self) -> bool {
        self.shared.fallback.is_some()
            || matches!(
                self.shared.strategy,
                Strategy::LeastPing | Strategy::LeastLoad(_)
            )
    }

    pub(crate) fn observe(&mut self, observer: Observatory) {
        self.observer = Some(Arc::new(observer));
    }

    /// Restore the previously selected member by tag after a reload.
    pub fn select(&self, member: &str) -> bool {
        if let Some(pos) = self.shared.members.iter().position(|m| m == member) {
            self.shared.current.store(pos, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    pub(crate) fn spawn(&self, router: Arc<RouterInner>) -> tokio::task::JoinHandle<()> {
        self.observer.as_ref().expect("observer").spawn(router)
    }
}

/// badoption.Duration: Go `time.ParseDuration` strings (`1m30s`, `1.5h`,
/// `250us`, plus the `d` badoption adds), integers in nanoseconds (Go
/// time.Duration JSON semantics). A bare number string still reads as
/// seconds; `check` refuses it before `run` gets here anyway.
pub(crate) fn parse_duration(
    value: Option<&Value>,
    default: Duration,
    at: &str,
) -> anyhow::Result<Duration> {
    let Some(value) = value else {
        return Ok(default);
    };
    match value {
        Value::Number(n) => {
            let nanos = n
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("{at}: invalid duration"))?;
            Ok(Duration::from_nanos(nanos))
        }
        Value::String(raw) => {
            let raw = raw.trim();
            if raw.is_empty() {
                return Ok(default);
            }
            if let Ok(seconds) = raw.parse::<f64>() {
                return Duration::try_from_secs_f64(seconds)
                    .map_err(|_| anyhow::anyhow!("{at}: invalid duration {raw:?}"));
            }
            go_duration(raw).map_err(|err| anyhow::anyhow!("{at}: {err}"))
        }
        other => anyhow::bail!("{at}: invalid duration value {other}"),
    }
}

/// `time.ParseDuration`: one or more `<number><unit>` segments. A negative
/// duration is a timeout that never waits, so it comes out as zero.
fn go_duration(raw: &str) -> Result<Duration, String> {
    let (negative, mut rest) = match raw.as_bytes().first() {
        Some(b'-') => (true, &raw[1..]),
        Some(b'+') => (false, &raw[1..]),
        _ => (false, raw),
    };
    if rest.is_empty() {
        return Err(format!("invalid duration {raw:?}"));
    }
    let mut nanos = 0f64;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        let number: f64 = rest[..digits]
            .parse()
            .map_err(|_| format!("invalid duration {raw:?}"))?;
        rest = &rest[digits..];
        let unit_len = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let scale = match &rest[..unit_len] {
            "ns" => 1.0,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            "h" => 3600e9,
            "d" => 86400e9,
            "" => return Err(format!("missing unit in duration {raw:?}")),
            other => return Err(format!("unknown duration unit {other:?} in {raw:?}")),
        };
        rest = &rest[unit_len..];
        nanos += (number * scale).round();
    }
    if negative {
        return Ok(Duration::ZERO);
    }
    if nanos >= u64::MAX as f64 {
        return Err(format!("invalid duration {raw:?}"));
    }
    Ok(Duration::from_nanos(nanos as u64))
}
