//! Xray Freedom checks every resolved address before opening a socket.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::LazyLock;

use serde::Deserialize;

use super::*;
use crate::dns::transport::IpPrefix;
use crate::logging::{self, Level};
use crate::outbound::dial;
use crate::route::{ConnContext, Outbound, Rule, panel, rule_set::RuleSetRegistry};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Settings {
    action: String,
    #[serde(default, deserialize_with = "panel::string_list")]
    network: Option<Vec<String>>,
    port: Option<Value>,
    #[serde(default, deserialize_with = "panel::string_list")]
    ip: Option<Vec<String>>,
    delay: Option<Value>,
    block_delay: Option<Value>,
    log_level: Option<String>,
}

struct FinalRule {
    tcp: bool,
    udp: bool,
    ports: Vec<(u16, u16)>,
    ip: Option<Rule>,
    block: Option<Block>,
}

#[derive(Clone, Copy)]
struct Block {
    delay: IntRange,
    level: Option<Level>,
}

impl FinalRule {
    fn parse(value: &Value, registry: &RuleSetRegistry, at: &str) -> Result<Self> {
        let v = Settings::deserialize(value).map_err(|_| anyhow::anyhow!("{at}: invalid rule"))?;
        let delay = v.block_delay.or(v.delay);
        let level = v.log_level.unwrap_or_default().to_ascii_lowercase();
        let block = match v.action.to_ascii_lowercase().as_str() {
            "allow" => {
                ensure!(
                    delay.is_none() && level.is_empty(),
                    "{at}: delay and logLevel require block"
                );
                None
            }
            "block" => Some(Block {
                delay: match delay {
                    Some(d) => range(&d, &format!("{at}.delay"), true)?,
                    None => IntRange(30, 90),
                },
                level: match level.as_str() {
                    "none" => None,
                    "" | "info" => Some(Level::Info),
                    "debug" | "warning" | "error" => Level::parse(&level),
                    _ => bail!("{at}.logLevel: invalid log level"),
                },
            }),
            _ => bail!("{at}.action: expected allow or block"),
        };
        let networks = v.network.unwrap_or_default();
        let mut tcp = networks.is_empty();
        let mut udp = networks.is_empty();
        for network in networks {
            match network.to_ascii_lowercase().as_str() {
                "tcp" => tcp = true,
                "udp" => udp = true,
                "unix" => {}
                _ => bail!("{at}.network: invalid network"),
            }
        }
        let ports = match v.port {
            Some(p) if p != 0 && p != "" => panel::ranges(&p, &format!("{at}.port"))?,
            _ => Vec::new(),
        };
        let ip =
            v.ip.filter(|ips| !ips.is_empty())
                .map(|ips| Rule::panel_ips(ips, registry, &format!("{at}.ip")))
                .transpose()?;
        Ok(Self {
            tcp,
            udp,
            ports,
            ip,
            block,
        })
    }
}

pub(super) struct FinalRules {
    ordered: Vec<FinalRule>,
    defaults: Arc<HashMap<String, DefaultBlock>>,
}

#[derive(Clone, Copy)]
enum DefaultBlock {
    Private,
    All,
}

fn install(outbound: &mut Outbound, rules: Arc<FinalRules>) {
    match outbound {
        Outbound::Freedom(freedom) => freedom.rules = Some(rules),
        Outbound::Direct(direct) => {
            *outbound = Outbound::Freedom(Freedom {
                direct: std::mem::take(direct),
                redirect: None,
                fragment: None,
                noises: Vec::new(),
                rules: Some(rules),
            });
        }
        _ => unreachable!(),
    }
}

// Build after GeoIP registration.
pub(crate) fn prepare_rules(
    root: &Value,
    outbounds: &mut [Outbound],
    registry: &RuleSetRegistry,
    reverse_tags: impl Iterator<Item = String>,
) -> Result<()> {
    let defaults: Arc<HashMap<String, DefaultBlock>> = Arc::new(
        root["_node"]["listeners"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|listener| listener["blockPrivate"] == true)
            .filter_map(|listener| listener["tag"].as_str())
            .map(|tag| (tag.to_owned(), DefaultBlock::Private))
            .chain(reverse_tags.map(|tag| (tag, DefaultBlock::All)))
            .collect(),
    );
    for (i, entry) in root["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let outbound = &mut outbounds[i];
        // Xray applies finalRules only at the Freedom that opens the socket.
        if !matches!(outbound, Outbound::Direct(_) | Outbound::Freedom(_))
            || outbound.detour().is_some()
        {
            continue;
        }
        let value = &entry["settings"]["finalRules"];
        let at = format!("outbounds[{i}].settings.finalRules");
        let list = match value {
            Value::Null => &[][..],
            Value::Array(items) => items.as_slice(),
            _ => bail!("{at}: expected array"),
        };
        if list.is_empty() && defaults.is_empty() {
            continue;
        }
        let ordered = list
            .iter()
            .enumerate()
            .map(|(index, rule)| FinalRule::parse(rule, registry, &format!("{at}[{index}]")))
            .collect::<Result<_>>()?;
        let rules = Arc::new(FinalRules {
            ordered,
            defaults: Arc::clone(&defaults),
        });
        install(outbound, rules);
    }
    Ok(())
}

// Xray v26.11.9 common/geodata/consts.go includes special-use space beyond
// private LANs. Keep its default separate from explicit geoip:private rules.
static PRIVATE: LazyLock<Vec<IpPrefix>> = LazyLock::new(|| {
    "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
     192.0.0.0/29 192.0.0.8/31 192.0.0.10/32 192.0.0.170/31 192.0.2.0/24
     192.52.193.0/24 192.88.99.2/32 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24
     203.0.113.0/24 224.0.0.0/3 ::/127 64:ff9b::/96 64:ff9b:1::/48 100::/63
     2001::/32 2001:1::1/128 2001:1::2/127 2001:2::/48 2001:3::/32 2001:20::/27
     2001:db8::/32 2002::/16 3fff::/20 5f00::/16 fc00::/7 fe80::/10 ff00::/8"
        .split_ascii_whitespace()
        .map(|cidr| IpPrefix::parse(cidr).unwrap())
        .collect()
});

impl FinalRules {
    fn blocked(
        &self,
        addr: SocketAddr,
        network: &'static str,
        default: Option<DefaultBlock>,
    ) -> Option<Block> {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        if !self.ordered.is_empty() {
            let ctx = ConnContext {
                destination: Target::Ip(addr),
                network,
                ..Default::default()
            };
            for rule in &self.ordered {
                let applies = if network == "tcp" { rule.tcp } else { rule.udp };
                if applies
                    && (rule.ports.is_empty()
                        || rule
                            .ports
                            .iter()
                            .any(|&(a, b)| (a..=b).contains(&addr.port())))
                    && rule.ip.as_ref().is_none_or(|ip| ip.matches(&ctx))
                {
                    return rule.block;
                }
            }
        }
        let blocked = match default? {
            DefaultBlock::Private => PRIVATE.iter().any(|net| net.contains(addr.ip())),
            DefaultBlock::All => true,
        };
        blocked.then_some(Block {
            delay: IntRange(30, 90),
            level: Some(Level::Warn),
        })
    }
}

pub(super) enum Decision {
    Direct,
    Resolved(Vec<SocketAddr>),
    Block(Duration),
}

impl Freedom {
    pub(crate) fn permits(&self, ctx: &ConnContext, peer: Option<SocketAddr>) -> bool {
        let Some(rules) = &self.rules else {
            return true;
        };
        let default = ctx
            .inbound
            .as_ref()
            .and_then(|tag| rules.defaults.get(tag))
            .copied();
        let addr = match ctx.freedom_redirect.as_deref().unwrap_or(&ctx.destination) {
            Target::Ip(addr) => *addr,
            Target::Domain(..) => match peer {
                Some(addr) => addr,
                None => return default.is_none() && rules.ordered.is_empty(),
            },
        };
        rules.blocked(addr, ctx.network, default).is_none()
    }

    pub(super) async fn check(
        &self,
        target: &Target,
        inbound: Option<&str>,
        network: &'static str,
    ) -> io::Result<Decision> {
        let Some(rules) = &self.rules else {
            return Ok(Decision::Direct);
        };
        let default = inbound.and_then(|tag| rules.defaults.get(tag)).copied();
        if default.is_none() && rules.ordered.is_empty() {
            return Ok(Decision::Direct);
        }
        let blocked = |addr| rules.blocked(addr, network, default);
        let block = match target {
            Target::Ip(addr) => match blocked(*addr) {
                Some(block) => block,
                None => return Ok(Decision::Direct),
            },
            Target::Domain(host, port) => {
                let addrs =
                    dial::resolve_with(host, *port, self.direct.dial.domain_strategy).await?;
                if addrs.is_empty() {
                    return Err(io::Error::other("no address for freedom target"));
                }
                // Dial exactly the checked answers, even with DNS changes and TCP fallback.
                match addrs.iter().copied().find_map(blocked) {
                    Some(block) => block,
                    None => return Ok(Decision::Resolved(addrs)),
                }
            }
        };
        if let Some(level) = block.level {
            logging::emit(
                level,
                format_args!("freedom: blocked {network} target {target}"),
            );
        }
        Ok(Decision::Block(Duration::from_secs(block.delay.roll())))
    }
}
