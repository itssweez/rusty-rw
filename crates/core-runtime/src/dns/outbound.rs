//! Remnawave DNS outbound. Only the direct action reaches the original
//! (or rewritten) resolver. Hijacked queries use the configured DNS service.
use super::{DnsService, Kind, QueryMeta, Rule, codec, panel, transport};
use crate::inbound::Target;
use crate::route::{
    panel::{Domains, ranges, string_list},
    rule_set::RuleSetRegistry,
};
use anyhow::{Result, bail, ensure};
use hickory_proto::rr::RecordType;
use serde::Deserialize;
use serde_json::Value;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    #[serde(alias = "network")]
    rewrite_network: Option<String>,
    #[serde(alias = "address")]
    rewrite_address: Option<String>,
    #[serde(alias = "port")]
    rewrite_port: Option<u16>,
    // The session policy reads this level from the original outbound.
    #[serde(rename = "userLevel")]
    _user_level: u32,
    rules: Option<Vec<Filter>>,
    #[serde(rename = "nonIPQuery")]
    non_ip_query: Option<String>,
    block_types: Option<Vec<u16>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Filter {
    action: String,
    q_type: Option<Value>,
    #[serde(default, deserialize_with = "string_list")]
    domain: Option<Vec<String>>,
    #[serde(default)]
    r_code: u16,
}

#[derive(Clone, Copy)]
enum Action {
    Direct,
    Drop,
    Return(u16),
    Hijack(u16),
}

struct Match {
    qtypes: Vec<(u16, u16)>,
    domain: Option<Box<Rule>>,
    action: Action,
}

#[derive(Default)]
pub(super) struct Policy {
    network: Option<Kind>,
    address: Option<String>,
    port: Option<u16>,
    rules: Vec<Match>,
}

impl Policy {
    pub(super) fn build(
        settings: Option<&Value>,
        registry: &RuleSetRegistry,
        at: &str,
    ) -> Result<Self> {
        let cfg = settings
            .map(Settings::deserialize)
            .transpose()
            .map_err(|_| anyhow::anyhow!("{at}: invalid DNS outbound settings"))?
            .unwrap_or_default();
        let network = match cfg.rewrite_network.as_deref() {
            None => None,
            Some("tcp") => Some(Kind::Tcp),
            Some("udp") => Some(Kind::Udp),
            _ => bail!("{at}.rewriteNetwork: expected tcp or udp"),
        };
        ensure!(
            cfg.rewrite_port != Some(0),
            "{at}.rewritePort: invalid port"
        );
        ensure!(
            cfg.rewrite_address.as_ref().is_none_or(|s| !s.is_empty()
                && !s.contains(char::is_whitespace)
                && (s.parse::<std::net::IpAddr>().is_ok()
                    || !s.contains([':', '/', '@', '#', '?']))),
            "{at}.rewriteAddress: invalid address"
        );
        let mut rules = Vec::new();
        if cfg.non_ip_query.is_some() || cfg.block_types.is_some() {
            ensure!(
                cfg.rules.is_none(),
                "{at}.rules: cannot combine with legacy DNS filters"
            );
            let mode = match cfg.non_ip_query.as_deref() {
                None | Some("" | "reject") => Action::Return(5),
                Some("drop") => Action::Drop,
                Some("skip") => Action::Direct,
                _ => bail!("{at}.nonIPQuery: unknown action"),
            };
            if let Some(types) = cfg.block_types.filter(|v| !v.is_empty()) {
                rules.push(Match {
                    qtypes: types.into_iter().map(|t| (t, t)).collect(),
                    domain: None,
                    action: if matches!(mode, Action::Direct) {
                        Action::Drop
                    } else {
                        mode
                    },
                });
            }
            rules.push(Match {
                qtypes: vec![(1, 1), (28, 28)],
                domain: None,
                action: Action::Hijack(0),
            });
            rules.push(Match {
                qtypes: vec![],
                domain: None,
                action: mode,
            });
        }
        for (i, filter) in cfg.rules.unwrap_or_default().into_iter().enumerate() {
            let at = format!("{at}.rules[{i}]");
            let action = match filter.action.to_ascii_lowercase().as_str() {
                "direct" => Action::Direct,
                "drop" => Action::Drop,
                "return" => Action::Return(filter.r_code),
                "hijack" => Action::Hijack(filter.r_code),
                _ => bail!("{at}.action: invalid DNS action"),
            };
            let qtypes = filter
                .q_type
                .map(|v| ranges(&v, &format!("{at}.qType")))
                .transpose()?
                .unwrap_or_default();
            let domain = if let Some(domains) = filter.domain.filter(|v| !v.is_empty()) {
                let domains = Domains::parse(domains, &format!("{at}.domain"), false)?;
                Some(Box::new(panel::domain_rule(domains, registry)?))
            } else {
                None
            };
            rules.push(Match {
                qtypes,
                domain,
                action,
            });
        }
        Ok(Self {
            network,
            address: cfg.rewrite_address,
            port: cfg.rewrite_port,
            rules,
        })
    }

    async fn forward(&self, dest: &Target, tcp: bool, query: &[u8]) -> io::Result<Vec<u8>> {
        let port = self.port.unwrap_or_else(|| dest.port());
        let addr = match (self.address.as_deref(), dest) {
            (None, Target::Ip(ip)) => SocketAddr::new(ip.ip(), port),
            (override_host, target) => {
                let host = match (override_host, target) {
                    (Some(host), _) => host,
                    (_, Target::Domain(host, _)) => host,
                    _ => unreachable!(),
                };
                tokio::net::lookup_host((host, port))
                    .await?
                    .next()
                    .ok_or_else(|| io::Error::other("dns: no resolver address"))?
            }
        };
        let kind = self
            .network
            .unwrap_or(if tcp { Kind::Tcp } else { Kind::Udp });
        let cfg = panel::server(String::new(), kind);
        transport::exchange(&cfg, addr, query, &transport::Dialer::default()).await
    }
}

impl DnsService {
    pub(crate) async fn exchange_outbound(
        self: &Arc<Self>,
        tag: Option<&str>,
        dest: &Target,
        meta: &QueryMeta,
        query: &[u8],
    ) -> io::Result<Option<Vec<u8>>> {
        let Some(tag) = tag else {
            return self.exchange(meta, query, true).await.map(Some);
        };
        let policy = self
            .outbounds
            .get(tag)
            .ok_or_else(|| io::Error::other("dns: outbound no longer configured"))?;
        // A bad question is dropped without ending the client's DNS stream.
        let Ok(msg) = codec::decode_query(query) else {
            return Ok(None);
        };
        let kind = msg.queries[0].query_type();
        let qtype = u16::from(kind);
        let mut info = None;
        let action = policy
            .rules
            .iter()
            .find(|r| {
                (r.qtypes.is_empty() || r.qtypes.iter().any(|&(a, b)| (a..=b).contains(&qtype)))
                    && r.domain.as_ref().is_none_or(|rule| {
                        rule.matches(meta, info.get_or_insert_with(|| codec::query_info(&msg)))
                    })
            })
            .map_or(Action::Hijack(0), |r| r.action);
        let mut response = match action {
            Action::Direct => {
                return policy
                    .forward(dest, meta.network.as_deref() == Some("tcp"), query)
                    .await
                    .map(Some);
            }
            Action::Drop => return Ok(None),
            Action::Hijack(_) if self.strategy.query_types().contains(&kind) => {
                let info = info.unwrap_or_else(|| codec::query_info(&msg));
                self.exchange_parsed(meta, query, true, false, (msg, info))
                    .await?
            }
            Action::Hijack(_) if matches!(kind, RecordType::A | RecordType::AAAA) => {
                codec::response_code(msg, 0)?
            }
            Action::Return(code) | Action::Hijack(code) => codec::response_code(msg, code)?,
        };
        // Xray sets AA, RD and RA on local replies. Direct replies retain the resolver's flags.
        if let [_, _, high, low, ..] = response.as_mut_slice() {
            *high |= 0x05;
            *low |= 0x80;
        }
        Ok(Some(response))
    }
}
