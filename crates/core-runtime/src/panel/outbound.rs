//! Construct one runtime outbound from a borrowed Remnawave peer.
mod tunnel;
pub(super) use tunnel::{WIREGUARD_FIELDS, wireguard_inbound};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use super::{fields, stream};
use crate::dns::transport::IpPrefix;
use crate::outbound::{
    block::Block,
    direct::Direct,
    hysteria2::Hysteria2,
    proxy::{HttpOut, Socks},
    secure::{Trojan, Vless},
    shadowsocks::stream::Shadowsocks,
    vmess::Vmess,
};
use crate::route::Outbound;

type Options = serde_json::Map<String, Value>;

pub(crate) fn ss_method(method: &str) -> Result<&'static str> {
    Ok(match method.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => "aes-128-gcm",
        "aes-256-gcm" | "aead_aes_256_gcm" => "aes-256-gcm",
        "chacha20-ietf-poly1305" | "chacha20-poly1305" | "aead_chacha20_poly1305" => {
            "chacha20-ietf-poly1305"
        }
        "xchacha20-ietf-poly1305" | "xchacha20-poly1305" | "aead_xchacha20_poly1305" => {
            "xchacha20-ietf-poly1305"
        }
        "2022-blake3-aes-128-gcm" => "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm" => "2022-blake3-aes-256-gcm",
        _ => bail!("unsupported Shadowsocks method"),
    })
}

pub(super) fn ss_uot_version<'a>(user: &'a Value, at: &str) -> Result<Option<&'a Value>> {
    let version = user.get("uotVersion").or_else(|| user.get("UoTVersion"));
    ensure!(
        user.get("uot").is_none_or(Value::is_boolean)
            && version.is_none_or(|v| matches!(v.as_u64(), Some(0..=2))
                && user.get("UoTVersion").is_none_or(|old| v == old)),
        "{at}: invalid UoT settings"
    );
    Ok(version)
}

fn one<'a>(list: &'a Value, at: &str) -> Result<&'a Value> {
    match list.as_array().map(Vec::as_slice) {
        Some([only]) => Ok(only),
        _ => bail!("{at}: expected exactly one endpoint or user"),
    }
}

fn account(settings: &Value, max_level: u32, at: &str) -> Result<()> {
    ensure!(
        settings
            .get("level")
            .is_none_or(|v| v.as_u64().is_some_and(|n| n <= u64::from(max_level)))
            && settings.get("email").is_none_or(Value::is_string),
        "{at}: invalid account metadata"
    );
    Ok(())
}

fn peer<'a>(settings: &'a Value, protocol: &str, opt: &mut Options, at: &str) -> Result<&'a Value> {
    let (endpoint, user) =
        if matches!(protocol, "vless" | "vmess") && settings.get("vnext").is_some() {
            fields(settings, &["vnext"], at)?;
            let server = one(&settings["vnext"], at)?;
            fields(server, &["address", "port", "users"], at)?;
            let user = one(&server["users"], at)?;
            ensure!(
                user.get("address").is_none() && user.get("port").is_none(),
                "{at}: unexpected address on a nested user"
            );
            (server, user)
        } else if matches!(protocol, "socks" | "http" | "shadowsocks" | "trojan")
            && settings.get("servers").is_some()
        {
            fields(settings, &["servers"], at)?;
            let server = one(&settings["servers"], at)?;
            (server, server)
        } else {
            (settings, settings)
        };
    let address = stream::text(&endpoint["address"], at)?;
    ensure!(
        !address.contains(char::is_whitespace)
            && matches!(endpoint["port"].as_u64(), Some(1..=65535)),
        "{at}: invalid address or port"
    );
    opt.insert("server".into(), address.into());
    opt.insert("server_port".into(), endpoint["port"].clone());
    let max_level = if matches!(protocol, "trojan" | "shadowsocks") {
        u32::from(u8::MAX)
    } else {
        u32::MAX
    };
    account(user, max_level, at)?;
    Ok(user)
}

fn auth(user: &Value, opt: &mut Options, at: &str) -> Result<()> {
    let flat = user.get("user").is_some() || user.get("pass").is_some();
    let login = if let Some(users) = user
        .get("users")
        .filter(|v| !v.as_array().is_some_and(Vec::is_empty))
    {
        ensure!(!flat, "{at}: ambiguous proxy credentials");
        let login = one(users, at)?;
        fields(login, &["user", "pass", "email", "level"], at)?;
        account(login, u32::MAX, at)?;
        login
    } else if flat {
        user
    } else {
        return Ok(());
    };
    ensure!(login["pass"].is_string(), "{at}: expected proxy password");
    opt.insert("username".into(), stream::text(&login["user"], at)?.into());
    opt.insert("password".into(), login["pass"].clone());
    Ok(())
}

fn mux(config: &Value, protocol: &str, opt: &mut Options, at: &str) -> Result<()> {
    fields(
        config,
        &[
            "enabled",
            "concurrency",
            "xudpConcurrency",
            "xudpProxyUDP443",
        ],
        at,
    )?;
    ensure!(
        config["enabled"].is_boolean()
            && (matches!(protocol, "vless" | "vmess") || config["enabled"] == false),
        "{at}.mux.enabled: expected a boolean, only VLESS and VMess support Mux.Cool"
    );
    for name in ["concurrency", "xudpConcurrency"] {
        ensure!(
            config
                .get(name)
                .is_none_or(|v| v.as_i64().is_some_and(|n| i16::try_from(n).is_ok())),
            "{at}.mux.{name}: invalid concurrency"
        );
    }
    ensure!(
        config
            .get("xudpProxyUDP443")
            .is_none_or(|v| matches!(v.as_str(), Some("" | "reject" | "allow" | "skip"))),
        "{at}.mux.xudpProxyUDP443: invalid policy"
    );
    if config["enabled"] == true {
        opt.insert(
            "multiplex".into(),
            json!({
                "enabled": true,
                "protocol": "mux.cool",
                "max_streams": config["concurrency"],
                "xudp_concurrency": config["xudpConcurrency"],
                "xudp_proxy_udp443": config["xudpProxyUDP443"]
            }),
        );
    }
    Ok(())
}

// Freedom picks a source per flow. UDP tunnels keep it across local port changes.
fn source_prefix(entry: &Value, at: &str) -> Result<Option<IpPrefix>> {
    let Some(value) = entry.get("sendThrough").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let at = &format!("{at}.sendThrough");
    let raw = stream::text(value, at)?;
    let invalid = || format!("{at}: invalid IP or subnet");
    let (host, mask) = raw
        .split_once('/')
        .map_or((raw, None), |(h, m)| (h, Some(m)));
    let addr = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .trim()
        .parse::<std::net::IpAddr>()
        .with_context(invalid)?;
    let ip = addr.to_canonical();
    let bits = match mask {
        None if ip.is_unspecified() => return Ok(None),
        None if ip.is_ipv4() => 32,
        None => 128,
        Some(s) => {
            ensure!(!s.starts_with('+'), "{}", invalid());
            let bits = s.parse::<u8>().with_context(invalid)?;
            // Xray applies IPv4 masks to mapped addresses. Keep equivalent IPv6 masks too.
            if addr.is_ipv6() && ip.is_ipv4() && bits >= 96 {
                bits - 96
            } else {
                bits
            }
        }
    };
    IpPrefix::new(ip, bits).with_context(invalid).map(Some)
}

fn proxy_options(entry: &Value, opt: &mut Options, at: &str) -> Result<()> {
    if let Some(proxy) = entry.get("proxySettings") {
        fields(proxy, &["tag", "transportLayer"], at)?;
        let tag = stream::text(&proxy["tag"], at)?;
        ensure!(
            opt.get("detour").is_none_or(|existing| existing == tag),
            "{at}: conflicting proxy tags"
        );
        if let Some(layer) = proxy.get("transportLayer") {
            ensure!(
                layer.is_boolean()
                    && (layer == true
                        || !(opt.contains_key("transport") || opt.contains_key("tls"))),
                "{at}.proxySettings.transportLayer: cannot bypass transport"
            );
        }
        opt.insert("detour".into(), tag.into());
    }
    Ok(())
}

fn blackhole(response: &Value, at: &str) -> Result<Block> {
    use crate::outbound::shadowsocks::crypto::decode_go_base64;

    if response.is_null() {
        return Ok(Block::Silent);
    }
    let at = &format!("{at}.settings.response");
    fields(response, &["type", "customResponseData"], at)?;
    let text = |key: &str| match &response[key] {
        Value::Null => Ok(""),
        Value::String(value) => Ok(value.as_str()),
        _ => bail!("{at}.{key}: expected a string"),
    };
    let kind = text("type")?;
    let data = text("customResponseData")?;
    if kind.is_empty() || kind.eq_ignore_ascii_case("none") {
        return Ok(Block::Silent);
    }
    if kind.eq_ignore_ascii_case("http") {
        return Ok(Block::Http);
    }
    ensure!(
        kind.eq_ignore_ascii_case("custom"),
        "{at}.type: unsupported blackhole response"
    );
    let bytes = decode_go_base64(data)
        .map_err(|_| anyhow::anyhow!("{at}.customResponseData: invalid base64"))?;
    Ok(if bytes.is_empty() {
        Block::Silent
    } else {
        Block::Custom(bytes.into())
    })
}

// Read the single validated peer without constructing a second outbound.
pub(crate) fn user_level(entry: &Value) -> u64 {
    let settings = &entry["settings"];
    let peer = settings["vnext"]
        .get(0)
        .or_else(|| settings["servers"].get(0))
        .unwrap_or(settings);
    let user = peer["users"].get(0).unwrap_or(peer);
    let level = match entry["protocol"].as_str() {
        Some("http" | "socks") if user.get("user").is_none() => return 0,
        Some("shadowsocks")
            if user["method"]
                .as_str()
                .is_some_and(|m| m.starts_with("2022-")) =>
        {
            return 0;
        }
        Some("vless" | "vmess" | "trojan" | "shadowsocks" | "http" | "socks") => &user["level"],
        _ => &settings["userLevel"],
    };
    level.as_u64().unwrap_or_default()
}

pub(crate) fn from_profile(root: &Value, entry: &Value, at: &str) -> Result<Outbound> {
    let mut outbound = build(entry, at)?;
    if let Outbound::Socks(socks) = &mut outbound {
        let level = &root["policy"]["levels"][user_level(entry).to_string()];
        socks.handshake = crate::clash_state::policy::Limits::new(level).handshake;
    }
    Ok(outbound)
}

pub(crate) fn build(entry: &Value, at: &str) -> Result<Outbound> {
    let protocol = stream::text(&entry["protocol"], at)?;
    let tag = match entry.get("tag") {
        Some(tag) if tag != "" => stream::text(tag, at)?,
        _ => "",
    };
    let settings = &entry["settings"];
    let stream = &entry["streamSettings"];
    if protocol == "wireguard" {
        fields(
            entry,
            &[
                "protocol",
                "tag",
                "settings",
                "streamSettings",
                "sendThrough",
            ],
            at,
        )?;
        return tunnel::wireguard(entry, tag, at);
    }
    if protocol == "masque" {
        fields(
            entry,
            &["protocol", "tag", "settings", "streamSettings"],
            at,
        )?;
        return tunnel::masque(settings, stream, at);
    }
    if protocol == "dns" {
        fields(entry, &["protocol", "tag", "settings"], at)?;
        return Ok(Outbound::Dns(tag.into()));
    }
    if protocol == "loopback" {
        fields(entry, &["protocol", "tag", "settings"], at)?;
        let at = &format!("{at}.settings");
        fields(settings, &["inboundTag", "sniffing"], at)?;
        let tag = stream::text(&settings["inboundTag"], &format!("{at}.inboundTag"))?;
        return Ok(Outbound::Loopback(tag.to_owned()));
    }
    if protocol.eq_ignore_ascii_case("blackhole") || protocol.eq_ignore_ascii_case("block") {
        fields(entry, &["protocol", "tag", "settings"], at)?;
        if !settings.is_null() {
            fields(settings, &["response"], at)?;
        }
        return blackhole(&settings["response"], at).map(Outbound::Block);
    }
    let mut opt = Options::new();
    if protocol.eq_ignore_ascii_case("freedom") || protocol.eq_ignore_ascii_case("direct") {
        fields(
            entry,
            &[
                "protocol",
                "tag",
                "streamSettings",
                "sendThrough",
                "proxySettings",
                "settings",
            ],
            at,
        )?;
        if entry.get("streamSettings").is_some() {
            fields(stream, &["network", "security", "sockopt", "finalmask"], at)?;
            ensure!(
                stream
                    .get("network")
                    .is_none_or(|v| matches!(v.as_str(), Some("raw" | "tcp")))
                    && stream.get("security").is_none_or(|v| v == "none"),
                "{at}.streamSettings: unsupported freedom settings"
            );
        }
        stream::apply(stream, &mut opt, false, at)?;
        proxy_options(entry, &mut opt, at)?;
        if entry.get("settings").is_some() {
            fields(
                settings,
                &[
                    "domainStrategy",
                    "redirect",
                    "fragment",
                    "noises",
                    "finalRules",
                    "userLevel",
                ],
                &format!("{at}.settings"),
            )?;
            if let Some(level) = settings.get("userLevel") {
                ensure!(
                    level.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
                    "{at}.settings.userLevel"
                );
            }
            if let Some(strategy) = settings.get("domainStrategy").filter(|v| *v != "AsIs") {
                opt.insert("domain_strategy".into(), stream::strategy(strategy, at)?);
            }
        }
        let mut direct = Direct::build(&opt, at)?;
        direct.dial.source_prefix = source_prefix(entry, at)?;
        if let Some(prefix) = direct.dial.source_prefix
            && direct.dial.domain_strategy == Some(crate::dns::Strategy::AsIs)
        {
            direct.dial.domain_strategy = Some(if prefix.is_v4() {
                crate::dns::Strategy::IPv4Only
            } else {
                crate::dns::Strategy::IPv6Only
            });
        }
        ensure!(
            !stream["finalmask"]["tcp"]
                .as_array()
                .is_some_and(|v| v.iter().any(|m| m["type"] == "fragment"))
                || settings.get("fragment").is_none(),
            "{at}.settings.fragment: duplicate TCP fragmentation"
        );
        if settings.get("fragment").is_some()
            || settings.get("noises").is_some()
            || !settings["redirect"].is_null()
        {
            return crate::outbound::freedom::Freedom::build(direct, settings, at)
                .map(Outbound::Freedom);
        }
        return Ok(Outbound::Direct(direct));
    }
    fields(
        entry,
        &[
            "protocol",
            "tag",
            "settings",
            "streamSettings",
            "sendThrough",
            "targetStrategy",
            "proxySettings",
            "mux",
        ],
        at,
    )?;
    ensure!(
        entry.get("targetStrategy").is_none_or(|v| v == "AsIs"),
        "{at}.targetStrategy: unsupported strategy"
    );
    ensure!(
        entry.get("streamSettings").is_none_or(Value::is_object),
        "{at}.streamSettings: expected an object"
    );
    stream::apply(stream, &mut opt, false, at)?;
    if let Some(value) = entry.get("sendThrough")
        && entry["protocol"] != "hysteria"
    {
        let ip = stream::text(value, at)?
            .parse::<std::net::IpAddr>()
            .with_context(|| format!("{at}.sendThrough: expected an IP address"))?;
        opt.insert(
            if ip.is_ipv4() {
                "inet4_bind_address"
            } else {
                "inet6_bind_address"
            }
            .into(),
            value.clone(),
        );
    }
    proxy_options(entry, &mut opt, at)?;
    if let Some(cfg) = entry.get("mux") {
        mux(cfg, protocol, &mut opt, at)?;
    }
    ensure!(
        (stream::network(stream) == "hysteria") == (protocol == "hysteria"),
        "{at}.streamSettings: mismatched Hysteria transport"
    );
    ensure!(
        !opt.contains_key("transport") || matches!(protocol, "vless" | "vmess" | "trojan"),
        "{at}: protocol does not support requested transport"
    );

    let outbound_at = at;
    let at = &format!("{at}.settings");
    let user = peer(settings, protocol, &mut opt, at)?;
    // Protocol constructors may include their input in diagnostics. Keep
    // credentials out of errors reported to the management plane.
    let invalid = |_: anyhow::Error| anyhow::anyhow!("{at}: invalid peer or stream settings");
    match protocol {
        "vless" => {
            fields(
                user,
                &[
                    "address",
                    "port",
                    "email",
                    "level",
                    "id",
                    "flow",
                    "encryption",
                    "reverse",
                ],
                at,
            )?;
            if let Some(reverse) = user.get("reverse") {
                ensure!(
                    settings.get("vnext").is_none(),
                    "{at}.reverse: expected flat VLESS settings"
                );
                fields(reverse, &["tag", "sniffing"], &format!("{at}.reverse"))?;
                stream::text(&reverse["tag"], &format!("{at}.reverse.tag"))?;
            }
            opt.insert("uuid".into(), stream::text(&user["id"], at)?.into());
            if let Some(flow) = user.get("flow")
                && flow != ""
                && flow != "none"
            {
                ensure!(
                    matches!(
                        flow.as_str(),
                        Some("xtls-rprx-vision" | "xtls-rprx-vision-udp443")
                    ),
                    "{at}.flow: unsupported VLESS flow"
                );
                ensure!(
                    !matches!(stream::network(stream), "kcp" | "mkcp"),
                    "{at}.flow: unsupported transport for Vision"
                );
                ensure!(
                    stream["tlsSettings"]["enableSessionResumption"] != true,
                    "{at}.flow: Vision cannot use TLS session resumption"
                );
                ensure!(
                    entry["mux"]["enabled"] != true
                        || entry["mux"]["concurrency"].as_i64().is_some_and(|n| n < 0),
                    "{at}.flow: Vision cannot use TCP Mux.Cool"
                );
                opt.insert("flow".into(), flow.clone());
            }
            if let Some(encryption) = user.get("encryption") {
                opt.insert("encryption".into(), encryption.clone());
            }
            Ok(Outbound::Vless(Vless::build(&opt, at).map_err(invalid)?))
        }
        "vmess" => {
            fields(
                user,
                &[
                    "address", "port", "email", "level", "id", "alterId", "security",
                ],
                at,
            )?;
            opt.insert("uuid".into(), stream::text(&user["id"], at)?.into());
            if let Some(alter) = user.get("alterId") {
                ensure!(alter.is_u64(), "{at}.alterId: invalid value");
                opt.insert("alter_id".into(), alter.clone());
            }
            if let Some(security) = user.get("security") {
                ensure!(
                    matches!(
                        security.as_str(),
                        Some("none" | "zero" | "auto" | "aes-128-gcm" | "chacha20-poly1305")
                    ),
                    "{at}.security: unsupported method"
                );
                opt.insert("security".into(), security.clone());
            }
            Ok(Outbound::Vmess(Vmess::build(&opt, at).map_err(invalid)?))
        }
        "trojan" => {
            fields(user, &["address", "port", "email", "level", "password"], at)?;
            opt.insert(
                "password".into(),
                stream::text(&user["password"], at)?.into(),
            );
            Ok(Outbound::Trojan(Trojan::build(&opt, at).map_err(invalid)?))
        }
        "shadowsocks" => {
            fields(
                user,
                &[
                    "address",
                    "port",
                    "email",
                    "level",
                    "password",
                    "method",
                    "uot",
                    "uotVersion",
                    "UoTVersion",
                ],
                at,
            )?;
            let method = stream::text(&user["method"], at)?;
            const CHACHA_2022: &str = "2022-blake3-chacha20-poly1305";
            let method = if method.eq_ignore_ascii_case(CHACHA_2022) {
                CHACHA_2022
            } else {
                ss_method(method).with_context(|| format!("{at}.method"))?
            };
            let password = if method.starts_with("2022-") {
                user["password"]
                    .as_str()
                    .with_context(|| format!("{at}.password"))?
            } else {
                stream::text(&user["password"], at)?
            };
            opt.insert("method".into(), method.into());
            opt.insert("password".into(), password.into());
            let version = ss_uot_version(user, at)?;
            if user["uot"] == true {
                opt.insert(
                    "udp_over_tcp".into(),
                    json!({"enabled":true,"version":version.unwrap_or(&Value::Null)}),
                );
            }
            Ok(Outbound::Shadowsocks(
                Shadowsocks::build(&opt, at).map_err(invalid)?,
            ))
        }
        "socks" | "http" => {
            fields(
                user,
                &[
                    "address", "port", "email", "level", "user", "pass", "users", "headers",
                ],
                at,
            )?;
            auth(user, &mut opt, at)?;
            if protocol == "socks" {
                ensure!(
                    !opt.contains_key("tls") && user.get("headers").is_none(),
                    "{at}: SOCKS cannot carry HTTP headers or TLS"
                );
                return Ok(Outbound::Socks(Socks::build(&opt, at).map_err(invalid)?));
            }
            let mut http = HttpOut::build(&opt, at).map_err(invalid)?;
            if let Some(headers) = user.get("headers") {
                http.set_connect_headers(headers, at)?;
            }
            Ok(Outbound::Http(http))
        }
        "hysteria" => {
            fields(user, &["address", "port", "version"], at)?;
            ensure!(
                user["version"] == 2 && stream["security"] == "tls",
                "{at}: Hysteria 2 requires TLS"
            );
            opt.insert(
                "password".into(),
                stream::text(&stream["hysteriaSettings"]["auth"], at)?.into(),
            );
            let mut peer = Hysteria2::build(&opt, at).map_err(invalid)?;
            peer.source = source_prefix(entry, outbound_at)?;
            if let Some(mask) = stream.get("finalmask") {
                peer.set_udp_hop(mask, &format!("{outbound_at}.streamSettings.finalmask"))?;
            }
            Ok(Outbound::Hysteria2(peer))
        }
        _ => bail!("{at}: unsupported outbound protocol"),
    }
}
