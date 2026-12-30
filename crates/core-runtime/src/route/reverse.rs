//! Reverse bridges use an outbound TCP stream as the server side of Mux.Cool.
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::{ConnContext, Decision, Outbound, Router, Target};
use crate::outbound::secure::Portal;

const MAX_VLESS_CARRIERS: usize = 4;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Reverse {
    bridges: Vec<Legacy>,
    portals: Vec<Legacy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    tag: String,
    domain: String,
}

#[derive(Clone, Hash, Eq, PartialEq)]
pub(super) enum Link {
    Routed(String),
    Vless { index: usize, user: Option<String> },
}

#[derive(Clone, Hash, Eq, PartialEq)]
pub(super) struct Endpoint {
    pub tag: String,
    pub link: Link,
    peers: u64,
}

pub(super) fn build(
    root: &Value,
    tags: &mut HashMap<String, usize>,
    outbounds: &mut Vec<Outbound>,
) -> Result<Vec<Endpoint>> {
    let config = root
        .get("reverse")
        .map(Reverse::deserialize)
        .transpose()
        .map_err(|_| anyhow::anyhow!("reverse: invalid settings"))?
        .unwrap_or_default();
    for (kind, items) in [("portals", &config.portals), ("bridges", &config.bridges)] {
        for (i, item) in items.iter().enumerate() {
            let at = format!("reverse.{kind}[{i}]");
            super::panel::check_tag(&item.tag, &at)?;
            ensure!(
                !item.domain.is_empty()
                    && item.domain.len() <= 255
                    && !item.domain.contains(char::is_whitespace),
                "{at}.domain: invalid domain"
            );
        }
    }
    for (i, portal) in config.portals.into_iter().enumerate() {
        ensure!(
            tags.insert(portal.tag, outbounds.len()).is_none(),
            "reverse.portals[{i}].tag: duplicate outbound"
        );
        outbounds.push(Outbound::Portal(Portal::new(portal.domain)));
    }
    let mut bridges: Vec<_> = config
        .bridges
        .into_iter()
        .map(|item| Endpoint {
            tag: item.tag,
            link: Link::Routed(item.domain),
            peers: 0,
        })
        .collect();
    for (index, entry) in root["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        if !matches!(outbounds[index], Outbound::Vless(_)) {
            continue;
        }
        let settings = &entry["settings"];
        let Some(reverse) = settings.get("reverse") else {
            continue;
        };
        let tag = reverse["tag"].as_str().unwrap_or_default();
        super::panel::check_tag(tag, &format!("outbounds[{index}].settings.reverse"))?;
        let user = settings["email"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        bridges.push(Endpoint {
            tag: tag.to_owned(),
            link: Link::Vless { index, user },
            peers: 0,
        });
    }
    // A changed upstream address or credential requires a fresh carrier.
    if !bridges.is_empty() {
        let mut hash = DefaultHasher::new();
        root["outbounds"].hash(&mut hash);
        for bridge in &mut bridges {
            bridge.peers = hash.finish();
        }
    }
    Ok(bridges)
}

impl Endpoint {
    pub(super) fn spawn(&self, router: Arc<Router>) -> tokio::task::JoinHandle<()> {
        let bridge = self.clone();
        tokio::spawn(async move {
            let mut workers = tokio::task::JoinSet::new();
            loop {
                while workers.try_join_next().is_some() {}
                // A portal can retire its control stream while keeping data
                // streams alive. Bound draining carriers without dropping them.
                if matches!(bridge.link, Link::Vless { .. }) && workers.len() >= MAX_VLESS_CARRIERS
                {
                    let _ = workers.join_next().await;
                }
                let (drain, done) = tokio::sync::oneshot::channel();
                let (bridge, router) = (bridge.clone(), router.clone());
                workers.spawn(async move {
                    if let Err(err) = bridge.serve(&router, drain).await {
                        crate::logging::debug(format_args!("reverse bridge {}: {err}", bridge.tag));
                    }
                });
                // Xray closes its control stream to retire a carrier. Let its
                // existing streams drain while the next carrier connects.
                let _ = done.await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        })
    }

    async fn serve(
        &self,
        router: &Arc<Router>,
        drain: tokio::sync::oneshot::Sender<()>,
    ) -> io::Result<()> {
        use crate::inbound::proxy::mux_cool::{self, Carrier};
        let addr = std::net::SocketAddr::from(([0; 4], 0));
        let inner = router.inner();
        let domain = match &self.link {
            Link::Routed(domain) => domain,
            Link::Vless { index, user } => {
                if !inner.bridges.contains(self) {
                    return Ok(());
                }
                let Outbound::Vless(peer) = &inner.outbounds[*index] else {
                    return Err(io::Error::other("reverse: expected VLESS outbound"));
                };
                let stream = peer.connect_reverse().await?;
                router.check_route(&inner)?;
                drop(inner);
                return mux_cool::serve(
                    stream,
                    addr,
                    addr,
                    &self.tag,
                    router,
                    Carrier::Reverse(drain, user.as_deref()),
                )
                .await;
            }
        };
        let mut ctx = ConnContext::new(&self.tag, addr, Target::Domain(domain.clone(), 0), "tcp");
        let Decision::Outbound(index) = inner
            .route_walk::<tokio::net::TcpStream>(None, &mut ctx)
            .await?
        else {
            return Err(io::Error::other("reverse: expected a TCP outbound"));
        };
        let (conn, tracker) = crate::inbound::dial_tracked(router, inner, &ctx, index).await?;
        let close = tracker.close_signal();
        tokio::select! {
            _ = close.wait() => Ok(()),
            result = mux_cool::serve(conn.into_plain()?, addr, addr, &self.tag, router, Carrier::Bridge(drain)) => result,
        }
    }
}
