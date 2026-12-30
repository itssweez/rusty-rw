//! Remnawave probes are shared by all balancers. Only the probe task ranks
//! exits. A dial picks one position from an already filtered group.
mod least_load;

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use http::{Method, Request};
use serde::Deserialize;
use serde_json::Value;
use tokio::task::JoinSet;

use super::{Shared, Urltest, fast_prng_u64, go_duration};
use crate::inbound::{AnyStream, Target};
use crate::outbound::transport::h1io;
use crate::route::{Outbound, RouterInner};
use crate::tls_client;
use least_load::LeastLoad;

#[derive(Default, Deserialize)]
#[serde(try_from = "String")]
struct Span(Duration);

impl TryFrom<String> for Span {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, String> {
        if raw == "0" {
            return Ok(Self::default());
        }
        go_duration(&raw).map(Self)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Balancer {
    pub tag: String,
    pub selector: Vec<String>,
    #[serde(default)]
    strategy: StrategyOptions,
    fallback_tag: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StrategyOptions {
    #[serde(rename = "type")]
    kind: String,
    settings: Option<Value>,
}

pub(super) enum Strategy {
    Random,
    RoundRobin,
    LeastPing,
    LeastLoad(LeastLoad),
}

impl Balancer {
    pub(crate) fn build(
        &self,
        exits: &[&str],
        observer: Option<&Observatory>,
        at: &str,
    ) -> Result<Urltest> {
        let kind = self.strategy.kind.to_ascii_lowercase();
        let measured = matches!(kind.as_str(), "leastping" | "leastload");
        let mut fallback = self.fallback_tag.as_deref().filter(|s| !s.is_empty());
        ensure!(
            fallback.is_none_or(|tag| exits.contains(&tag)),
            "{at}.fallbackTag: unknown outbound"
        );
        ensure!(
            observer.is_some() || (!measured && fallback.is_none()),
            "{at}.strategy: missing observatory"
        );
        if measured && fallback.is_none() {
            fallback = exits.first().copied().filter(|s| !s.is_empty());
        }
        let members: Vec<_> = exits
            .iter()
            .enumerate()
            .filter(|(index, tag)| {
                self.selector.iter().any(|prefix| tag.starts_with(prefix))
                    && (!measured || observer.is_some_and(|obs| obs.subjects[*index]))
            })
            .map(|(_, tag)| (*tag).to_owned())
            .collect();
        ensure!(!members.is_empty(), "{at}.selector: no matching exits");
        let settings = self.strategy.settings.as_ref();
        ensure!(
            kind == "leastload"
                || settings.is_none_or(|v| v.as_object().is_some_and(|o| o.is_empty())),
            "{at}.strategy.settings: unsupported"
        );
        let strategy = match kind.as_str() {
            "" | "random" => Strategy::Random,
            "roundrobin" => Strategy::RoundRobin,
            "leastping" => Strategy::LeastPing,
            "leastload" => {
                Strategy::LeastLoad(LeastLoad::build(settings, &members).map_err(|_| {
                    anyhow::anyhow!("{at}.strategy.settings: invalid leastLoad options")
                })?)
            }
            _ => bail!("{at}.strategy.type: unsupported strategy"),
        };
        Ok(Urltest::group(
            members,
            strategy,
            fallback.map(str::to_owned),
        ))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Probe {
    subject_selector: Vec<String>,
    #[serde(alias = "probeURL")]
    probe_url: Option<String>,
    probe_interval: Option<Span>,
    #[serde(default)]
    enable_concurrency: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Burst {
    subject_selector: Vec<String>,
    ping_config: Ping,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Ping {
    destination: String,
    connectivity: String,
    interval: Span,
    timeout: Span,
    sampling: i32,
    http_method: String,
}

struct Endpoint {
    target: Target,
    request: Request<()>,
}

impl Endpoint {
    fn build(url: &str, method: &Method, at: &str) -> Result<Self> {
        let request = Request::builder()
            .method(method)
            .uri(url)
            .body(())
            .map_err(|_| anyhow::anyhow!("{at}: invalid URL"))?;
        let uri = request.uri();
        let tls = uri.scheme_str() == Some("https");
        ensure!(
            (tls || uri.scheme_str() == Some("http")) && !url.contains(['@', '#']),
            "{at}: invalid URL"
        );
        let host = uri
            .host()
            .filter(|s| !s.is_empty())
            .with_context(|| format!("{at}: missing host"))?
            .trim_matches(['[', ']']);
        ensure!(
            uri.authority().map(|a| a.as_str()) == uri.host()
                || uri.port_u16().is_some_and(|port| port != 0),
            "{at}: invalid port"
        );
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let target = match host.parse() {
            Ok(ip) => Target::Ip(std::net::SocketAddr::new(ip, port)),
            Err(_) => Target::Domain(host.to_owned(), port),
        };
        Ok(Self { target, request })
    }

    async fn ping(
        &self,
        router: &Arc<RouterInner>,
        index: Option<usize>,
        timeout: Duration,
        drain: bool,
    ) -> Option<Duration> {
        let uri = self.request.uri();
        let host = uri.host()?.trim_matches(['[', ']']);
        let start = Instant::now();
        tokio::time::timeout(timeout, async {
            let mut stream: AnyStream = match index {
                Some(index) => Arc::clone(router)
                    .connect_index(index, &self.target)
                    .await
                    .ok()?
                    .into_plain()
                    .ok()?,
                None => Box::new(
                    tokio::net::TcpStream::connect((host, self.target.port()))
                        .await
                        .ok()?,
                ),
            };
            if uri.scheme_str() == Some("https") {
                stream = tls_client::wrap_probe(stream, host, &router.probe_tls)
                    .await
                    .ok()?;
            }
            let (head, pending) = h1io::send(
                &mut stream,
                &self.request,
                uri.authority()?.as_str(),
                &[],
                true,
            )
            .await
            .ok()?;
            if drain && self.request.method() == Method::GET {
                h1io::Body::new(stream, &head, pending).drain().await.ok()?;
            }
            Some(start.elapsed())
        })
        .await
        .ok()?
    }
}

pub(crate) struct Observatory {
    subjects: Vec<bool>,
    targets: Vec<usize>,
    destination: Endpoint,
    connectivity: Option<Endpoint>,
    interval: Duration,
    timeout: Duration,
    concurrent: bool,
    pool: tokio::sync::Semaphore,
    sampling: usize,
    burst: bool,
}

impl Observatory {
    pub(crate) fn build(root: &Value, exits: &[&str]) -> Result<Option<Self>> {
        let burst = root.get("burstObservatory").is_some();
        let (selectors, ping, concurrent, at) = if burst {
            ensure!(
                root.get("observatory").is_none(),
                "burstObservatory: conflicting observers"
            );
            let config = Burst::deserialize(&root["burstObservatory"])
                .map_err(|_| anyhow::anyhow!("burstObservatory.pingConfig: invalid settings"))?;
            (
                config.subject_selector,
                config.ping_config,
                true,
                "burstObservatory",
            )
        } else if let Some(raw) = root.get("observatory") {
            let config = Probe::deserialize(raw)
                .map_err(|_| anyhow::anyhow!("observatory: invalid settings"))?;
            let ping = Ping {
                destination: config.probe_url.unwrap_or_default(),
                interval: config.probe_interval.unwrap_or_default(),
                http_method: "GET".to_owned(),
                sampling: 1,
                ..Default::default()
            };
            (
                config.subject_selector,
                ping,
                config.enable_concurrency,
                "observatory",
            )
        } else {
            return Ok(None);
        };
        let subjects: Vec<_> = exits
            .iter()
            .map(|tag| selectors.iter().any(|s| tag.starts_with(s)))
            .collect();
        ensure!(
            !selectors.iter().any(String::is_empty) && subjects.contains(&true),
            "{at}.subjectSelector: missing subjects"
        );
        let method = match ping.http_method.trim() {
            "" => Method::HEAD,
            raw => Method::from_bytes(raw.as_bytes()).map_err(|_| {
                anyhow::anyhow!("burstObservatory.pingConfig.httpMethod: invalid method")
            })?,
        };
        let url = match ping.destination.trim() {
            "" if burst => "https://connectivitycheck.gstatic.com/generate_204",
            "" => "https://www.google.com/generate_204",
            url => url,
        };
        let destination = Endpoint::build(
            url,
            &method,
            if burst {
                "burstObservatory.pingConfig.destination"
            } else {
                "observatory.probeURL"
            },
        )?;
        let connectivity = match ping.connectivity.trim() {
            "" => None,
            url => Some(Endpoint::build(
                url,
                &method,
                "burstObservatory.pingConfig.connectivity",
            )?),
        };
        let interval = if ping.interval.0.is_zero() {
            Duration::from_secs(if burst { 60 } else { 10 })
        } else if burst {
            ping.interval.0.max(Duration::from_secs(10))
        } else {
            ping.interval.0
        };
        let timeout = if ping.timeout.0.is_zero() {
            Duration::from_secs(5)
        } else {
            ping.timeout.0
        };
        let sampling = if ping.sampling <= 0 {
            10
        } else {
            ping.sampling as usize
        };
        let mut targets: Vec<_> = (0..exits.len()).filter(|&i| subjects[i]).collect();
        if !concurrent {
            targets.sort_unstable_by_key(|&i| exits[i]);
        }
        let interval = interval
            .checked_mul(sampling as u32)
            .filter(|value| value.as_nanos() <= i64::MAX as u128)
            .with_context(|| format!("{at}: sampling period too large"))?;
        Ok(Some(Self {
            subjects,
            targets,
            destination,
            connectivity,
            interval,
            timeout,
            concurrent,
            pool: tokio::sync::Semaphore::new(8),
            sampling,
            burst,
        }))
    }

    pub(super) fn spawn(self: &Arc<Self>, router: Arc<RouterInner>) -> tokio::task::JoinHandle<()> {
        let observer = Arc::clone(self);
        let groups: Vec<_> = router
            .outbounds
            .iter()
            .filter_map(|out| match out {
                Outbound::Urltest(group) if group.observed() => Some(Arc::clone(&group.shared)),
                _ => None,
            })
            .collect();
        tokio::spawn(async move {
            let mut health = vec![None; observer.subjects.len()];
            if !observer.burst {
                let mut tasks = JoinSet::new();
                let width = if observer.concurrent {
                    observer.targets.len()
                } else {
                    1
                };
                // Sequential mode waits between subjects, concurrent mode between rounds.
                for batch in observer.targets.chunks(width).cycle() {
                    for &index in batch {
                        let router = Arc::clone(&router);
                        let observer = Arc::clone(&observer);
                        tasks.spawn(async move {
                            let delay = observer.measure(&router, index).await;
                            (index, delay)
                        });
                    }
                    while let Some(joined) = tasks.join_next().await {
                        if let Ok((index, delay)) = joined {
                            health[index] = Some(Health::single(delay));
                        }
                    }
                    for group in &groups {
                        group.update(&health);
                    }
                    tokio::time::sleep(observer.interval).await;
                }
                return;
            }

            // One worker per observed tag. Generate ordered random instants lazily
            // instead of scheduling sampling × subjects timers up front.
            let (send, mut recv) = tokio::sync::mpsc::channel(observer.targets.len());
            let mut workers = JoinSet::new();
            for &index in &observer.targets {
                let observer = Arc::clone(&observer);
                let router = Arc::clone(&router);
                let send = send.clone();
                workers.spawn(async move {
                    let mut window: VecDeque<(Instant, Option<Duration>)> = VecDeque::new();
                    let mut next = Instant::now();
                    let mut end = next + observer.interval;
                    let mut remaining = observer.sampling;
                    let validity = observer.interval.saturating_mul(2);
                    loop {
                        tokio::time::sleep_until(next.into()).await;
                        let delay = observer.measure(&router, index).await;
                        let online = match (&observer.connectivity, delay) {
                            (Some(endpoint), None) => {
                                let _permit = observer.pool.acquire().await.expect("observer pool");
                                endpoint
                                    .ping(&router, None, observer.timeout, true)
                                    .await
                                    .is_some()
                            }
                            _ => true,
                        };
                        if online {
                            if window.len() == observer.sampling {
                                window.pop_front();
                            }
                            window.push_back((Instant::now(), delay));
                        }
                        while window
                            .front()
                            .is_some_and(|(at, _)| at.elapsed() > validity)
                        {
                            window.pop_front();
                        }
                        let result = (!window.is_empty()).then(|| Health::summarize(&window));
                        if send.send((index, result)).await.is_err() {
                            break;
                        }
                        if remaining == 0 || Instant::now() >= end {
                            next = end.max(Instant::now());
                            end = next + observer.interval;
                            remaining = observer.sampling;
                        }
                        // The minimum of n uniform draws has CDF 1 - (1 - x)^n.
                        let u = (fast_prng_u64() as f64) / (u64::MAX as f64);
                        let fraction = 1.0 - u.powf(1.0 / remaining as f64);
                        next += end.duration_since(next).mul_f64(fraction);
                        remaining -= 1;
                    }
                });
            }
            drop(send);
            while let Some((index, result)) = recv.recv().await {
                health[index] = result;
                while let Ok((index, result)) = recv.try_recv() {
                    health[index] = result;
                }
                for group in &groups {
                    group.update(&health);
                }
            }
        })
    }

    pub(super) async fn measure(
        &self,
        router: &Arc<RouterInner>,
        index: usize,
    ) -> Option<Duration> {
        let _permit = self.pool.acquire().await.expect("observer pool");
        self.destination
            .ping(router, Some(index), self.timeout, self.burst)
            .await
    }
}

#[derive(Clone, Copy, Default)]
struct Health {
    average: Duration,
    deviation: Duration,
    failed: usize,
    total: usize,
}

impl Health {
    fn single(delay: Option<Duration>) -> Self {
        let average = delay.unwrap_or_default();
        Self {
            average,
            deviation: average,
            total: 1,
            failed: usize::from(delay.is_none()),
        }
    }

    fn summarize(window: &VecDeque<(Instant, Option<Duration>)>) -> Self {
        let mut result = Self {
            total: window.len(),
            ..Default::default()
        };
        let mut mean = 0.0;
        let mut variance = 0.0;
        let mut count = 0;
        for (_, sample) in window {
            let Some(delay) = sample else {
                result.failed += 1;
                continue;
            };
            count += 1;
            let value = delay.as_nanos() as f64;
            let delta = value - mean;
            mean += delta / count as f64;
            variance += delta * (value - mean);
        }
        result.average = Duration::from_nanos(mean as u64);
        result.deviation = if count < 2 {
            result.average / 2
        } else {
            Duration::from_nanos((variance / count as f64).sqrt() as u64)
        };
        result
    }

    fn alive(&self) -> bool {
        self.total > self.failed
    }
}

impl Shared {
    fn update(&self, health: &[Option<Health>]) {
        let indices = &self.resolved.get().expect("group members")[..self.members.len()];
        let fallback = if self.fallback.is_some() {
            indices.len()
        } else {
            0
        };
        let candidates = indices
            .iter()
            .enumerate()
            .map(|(position, &index)| (position, health[index]));
        let eligible = match &self.strategy {
            Strategy::LeastPing => {
                let best = candidates
                    .filter_map(|(pos, result)| Some((pos, result.filter(Health::alive)?.average)))
                    .min_by_key(|(_, average)| *average)
                    .map_or(fallback, |(pos, _)| pos);
                self.current.store(best, Ordering::Relaxed);
                return;
            }
            Strategy::LeastLoad(settings) => settings.select(&self.members, candidates),
            Strategy::RoundRobin | Strategy::Random => candidates
                .filter_map(|(pos, result)| {
                    result.as_ref().is_none_or(Health::alive).then_some(pos)
                })
                .collect(),
        };
        if let Some(list) = &self.eligible {
            *list.write().expect("eligible members") = eligible;
        } else {
            self.current.store(
                eligible.first().copied().unwrap_or(fallback),
                Ordering::Relaxed,
            );
        }
    }
}
