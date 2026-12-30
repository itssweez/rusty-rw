//! XHTTP connection reuse ("XMUX").
//!
//! Ported from `transport/v2rayxhttp/xmux.go`, which mirrors Xray's
//! `XmuxConfig`. Nothing here changes what goes on the wire — the server
//! identifies a session by its session id, not by the connection carrying it —
//! so pooling is purely a client-side policy. What it buys is behaving like an
//! Xray client (subscription configs routinely carry an xmux section) and not
//! paying a fresh TCP+TLS handshake for every stream.
//!
//! Each pooled connection carries the counters that decide when it retires: live
//! streams, handouts left, HTTP requests left and an expiry. Retiring is
//! deferred: a connection with live streams stays up until the last one leaves.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::inbound::AnyStream;

/// `max_concurrency` bounds the streams one connection may carry,
/// `max_connections` the pool size; both zero mean unlimited. A zero
/// `c_max_reuse_times` / `h_max_request_times` / `h_max_reusable_secs` is
/// unlimited too, which is what an xmux section with only one field set leaves
/// for the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IntRange(pub u64, pub u64);

impl IntRange {
    const fn zero() -> Self {
        Self(0, 0)
    }

    /// `"4"`, `"1-3"`, a number or a two-element array, like the reference.
    pub(crate) fn parse(value: &serde_json::Value, at: &str) -> anyhow::Result<Self> {
        let pair = match value {
            serde_json::Value::Null => return Ok(Self::zero()),
            serde_json::Value::String(text) => {
                let parts: Vec<&str> = text.split('-').collect();
                match parts.as_slice() {
                    [a] => (a.trim().to_string(), a.trim().to_string()),
                    [a, b] => (a.trim().to_string(), b.trim().to_string()),
                    _ => anyhow::bail!("{at}: invalid range {text:?}"),
                }
            }
            serde_json::Value::Number(number) => (number.to_string(), number.to_string()),
            serde_json::Value::Array(list) if list.len() == 2 => {
                (number_text(&list[0]), number_text(&list[1]))
            }
            _ => anyhow::bail!("{at}: must be a number, a range or a two-element array"),
        };
        let lo: u64 = pair
            .0
            .parse()
            .map_err(|_| anyhow::anyhow!("{at}: invalid range {:?}", pair.0))?;
        let hi: u64 = pair
            .1
            .parse()
            .map_err(|_| anyhow::anyhow!("{at}: invalid range {:?}", pair.1))?;
        Ok(Self(lo.min(hi), lo.max(hi)))
    }

    pub(crate) fn limit(&self) -> u64 {
        match self.roll() {
            0 => u64::MAX,
            n => n,
        }
    }

    pub(crate) fn roll(&self) -> u64 {
        if self.0 == self.1 || self.1 == 0 {
            return self.0;
        }
        let value = crate::outbound::wireguard::noise::fast_prng_u64();
        self.0
            + (self.1 - self.0)
                .checked_add(1)
                .map_or(value, |n| value % n)
    }
}

fn number_text(value: &serde_json::Value) -> String {
    value.as_u64().map(|v| v.to_string()).unwrap_or_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct XmuxConfig {
    pub max_concurrency: IntRange,
    pub max_connections: IntRange,
    pub c_max_reuse_times: IntRange,
    pub h_max_request_times: IntRange,
    pub h_max_reusable_secs: IntRange,
    /// HTTP/2 and QUIC pings. Zero selects the protocol default, negative disables pings.
    pub keep_alive_period: i64,
}

impl Default for XmuxConfig {
    fn default() -> Self {
        Self {
            max_concurrency: IntRange::zero(),
            max_connections: IntRange(3, 3),
            c_max_reuse_times: IntRange::zero(),
            h_max_request_times: IntRange(600, 900),
            h_max_reusable_secs: IntRange(1800, 3000),
            keep_alive_period: 0,
        }
    }
}

impl XmuxConfig {
    pub(super) fn expires(&self) -> Option<Instant> {
        match self.h_max_reusable_secs.roll() {
            0 => None,
            secs => Instant::now().checked_add(Duration::from_secs(secs)),
        }
    }

    /// Xray's all-or-nothing rule: an absent *or entirely empty* section takes
    /// the defaults, and a section with any field set is taken as written, so
    /// unset ranges stay zero (unlimited). lx.6 moved the default from
    /// `max_concurrency 1` to `max_connections 3`.
    pub(crate) fn parse(value: Option<&serde_json::Value>, at: &str) -> anyhow::Result<Self> {
        let Some(map) = value.and_then(serde_json::Value::as_object) else {
            return Ok(Self::default());
        };
        if map.is_empty() {
            return Ok(Self::default());
        }
        let max_concurrency = IntRange::parse(
            map.get("max_concurrency")
                .unwrap_or(&serde_json::Value::Null),
            &format!("{at}.max_concurrency"),
        )?;
        let max_connections = IntRange::parse(
            map.get("max_connections")
                .unwrap_or(&serde_json::Value::Null),
            &format!("{at}.max_connections"),
        )?;
        if max_concurrency.1 > 0 && max_connections.1 > 0 {
            anyhow::bail!(
                "{at}: xmux.max_connections cannot be specified together with xmux.max_concurrency"
            );
        }
        Ok(Self {
            max_concurrency,
            max_connections,
            c_max_reuse_times: IntRange::parse(
                map.get("c_max_reuse_times")
                    .unwrap_or(&serde_json::Value::Null),
                &format!("{at}.c_max_reuse_times"),
            )?,
            h_max_request_times: IntRange::parse(
                map.get("h_max_request_times")
                    .unwrap_or(&serde_json::Value::Null),
                &format!("{at}.h_max_request_times"),
            )?,
            h_max_reusable_secs: IntRange::parse(
                map.get("h_max_reusable_secs")
                    .unwrap_or(&serde_json::Value::Null),
                &format!("{at}.h_max_reusable_secs"),
            )?,
            keep_alive_period: map
                .get("h_keep_alive_period")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0),
        })
    }
}

// A packet-up POST has exclusive ownership of an HTTP/1.1 socket. Only
// idle sockets live in the pool, so aborting a POST cannot leak a slot.
pub(super) struct Client {
    pub io: AnyStream,
    remaining: u64,
    expires: Option<Instant>,
}

impl Client {
    fn reusable(&self) -> bool {
        self.remaining > 0 && self.expires.is_none_or(|t| Instant::now() < t)
    }
}

pub(super) struct Pool {
    config: XmuxConfig,
    connections: usize,
    idle: Mutex<Vec<Client>>,
}

impl Pool {
    pub(super) fn new(config: XmuxConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            connections: usize::try_from(config.max_connections.limit()).unwrap_or(usize::MAX),
            idle: Mutex::default(),
        })
    }

    pub(super) fn fresh(&self, io: AnyStream) -> Client {
        // One HTTP/1.1 handout is exactly one request.
        Client {
            io,
            remaining: self
                .config
                .c_max_reuse_times
                .limit()
                .min(self.config.h_max_request_times.limit()),
            expires: self.config.expires(),
        }
    }

    pub(super) fn acquire(&self) -> Option<Client> {
        let mut idle = self.idle.lock().unwrap();
        while let Some(client) = idle.pop() {
            if client.reusable() {
                return Some(client);
            }
        }
        None
    }

    pub(super) fn release(&self, mut client: Client) {
        client.remaining -= 1;
        if client.reusable() {
            let mut idle = self.idle.lock().unwrap();
            if idle.len() < self.connections {
                idle.push(client);
            }
        }
    }
}
