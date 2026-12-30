use super::{fields, outbound::ss_method, stream};
use crate::inbound::{hysteria2, proxy, shadowsocks, tls::ServerTls};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::HashSet;

fn text<'a>(v: &'a Value, at: &str) -> Result<&'a str> {
    v.as_str()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("{at}: expected nonempty string"))
}
fn port(v: &Value, at: &str) -> Result<u16> {
    let n = match v {
        Value::String(s) if s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => v.as_u64().and_then(|n| u16::try_from(n).ok()),
    };
    n.filter(|p| *p > 0)
        .with_context(|| format!("{at}.port: invalid port"))
}

fn listen(map: &mut serde_json::Map<String, Value>, ports: Value, at: &str) -> Result<()> {
    let host = map.remove("listen").unwrap_or(Value::Null);
    if let Some(name) = host.as_str().and_then(|s| s.strip_prefix('@')) {
        let padded = name.starts_with('@');
        let mut name = name.strip_prefix('@').unwrap_or(name).to_owned();
        ensure!(
            !name.is_empty() && name.len() <= 107 && !name.contains('\0'),
            "{at}.listen: invalid abstract socket"
        );
        if padded {
            // Xray's @@ spelling fills Linux sun_path for HAProxy.
            name.extend(std::iter::repeat_n('\0', 107 - name.len()));
        }
        map.insert("listen_unix".into(), name.into());
        map.insert("listen".into(), "0.0.0.0".into());
        map.insert("listen_port".into(), 0.into());
        return Ok(());
    }
    let ip = match host.as_str() {
        None if host.is_null() => "0.0.0.0",
        Some("") => "0.0.0.0",
        Some("localhost") => "127.0.0.1",
        Some(s) => s
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(s),
        None => bail!("{at}.listen"),
    };
    ensure!(ip.parse::<std::net::IpAddr>().is_ok(), "{at}.listen");
    map.insert("listen".into(), ip.into());
    let mut ranges = crate::route::panel::ranges(&ports, &format!("{at}.port"))?;
    // The panel publishes the first port in its inbound metadata.
    let first = ranges.first().context("missing port")?.0;
    ranges.sort_unstable();
    ensure!(
        ranges.windows(2).all(|pair| pair[0].1 < pair[1].0),
        "{at}.port: overlapping ranges"
    );
    map.insert("listen_port".into(), first.into());
    let extra: Vec<_> = ranges
        .into_iter()
        .flat_map(|(start, end)| start..=end)
        .filter(|&p| p != first)
        .map(Value::from)
        .collect();
    if !extra.is_empty() {
        map.insert("listen_ports".into(), Value::Array(extra));
    }
    Ok(())
}

fn net(value: Option<&Value>, at: &str) -> Result<Value> {
    match value {
        None => Ok(json!("tcp")),
        Some(v) if matches!(v.as_str(), Some("tcp" | "udp" | "tcp,udp" | "udp,tcp")) => {
            Ok(v.clone())
        }
        _ => bail!("{at}.settings.network: invalid network"),
    }
}

fn flow(v: Option<&Value>) -> Result<&str> {
    match v {
        None => Ok(""),
        Some(v) if v == "none" || v == "" => Ok(""),
        Some(v) if v == "xtls-rprx-vision" => Ok("xtls-rprx-vision"),
        _ => bail!("unsupported VLESS flow"),
    }
}

/// Full loads and patches share the same validation, including per-inbound
/// defaults. The original account records move straight into the listener.
pub(crate) fn clients(entry: &Value, list: &[Value], at: &str) -> Result<()> {
    let kind = entry["type"].as_str().context("missing listener type")?;
    let (keys, secret): (&[&str], &str) = match kind {
        "vless" => (&["email", "id", "level", "flow"], "id"),
        "vmess" => (&["email", "id", "level", "alterId"], "id"),
        "trojan" => (&["email", "id", "level", "password"], "password"),
        "hysteria2" => (&["email", "id", "level", "auth"], "auth"),
        "shadowsocks" => (
            &["email", "id", "level", "password", "method", "ivCheck"],
            "password",
        ),
        _ => bail!("{at}: listener has no managed users"),
    };
    let mut names = HashSet::with_capacity(list.len());
    for (index, client) in list.iter().enumerate() {
        let path = || format!("{at}.settings.clients[{index}]");
        let obj = client.as_object().with_context(path)?;
        ensure!(
            obj.keys().all(|k| keys.contains(&k.as_str())),
            "{}: unknown client option",
            path()
        );
        ensure!(
            obj.get("level")
                .is_none_or(|v| v.as_u64().is_some_and(|n| u32::try_from(n).is_ok())),
            "{}.level: unsupported",
            path()
        );
        ensure!(
            obj.get("id")
                .is_none_or(|v| v.as_str().is_some_and(|s| !s.is_empty())),
            "{}.id: invalid",
            path()
        );
        let value = obj
            .get(secret)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .with_context(|| format!("{}.{secret}", path()))?;
        if kind == "shadowsocks" {
            // Xray 26.11.9 ignores ivCheck on both the listener and its clients.
            ensure!(
                obj.get("ivCheck").is_none_or(Value::is_boolean),
                "{}.ivCheck: expected boolean",
                path()
            );
            if let Some(method) = obj.get("method") {
                ensure!(
                    ss_method(text(method, at)?).with_context(|| format!("{}.method", path()))?
                        == entry["method"],
                    "{}.method: differs from server",
                    path()
                );
            }
            check_key(&entry["method"], value).with_context(|| format!("{}.password", path()))?;
        }
        if kind == "vmess" {
            ensure!(
                obj.get("alterId").is_none_or(|v| v == 0),
                "{}.alterId: VMess requires AEAD",
                path()
            );
        }
        if kind == "vless" {
            let chosen = match obj.get("flow") {
                Some(v) => flow(Some(v)).with_context(|| format!("{}.flow", path()))?,
                None => entry["default_flow"].as_str().unwrap_or_default(),
            };
            ensure!(
                chosen.is_empty() || !proxy::uses_kcp(entry),
                "{}.flow: incompatible mKCP transport",
                path()
            );
            ensure!(
                chosen.is_empty() || entry["tls"]["enable_session_resumption"] != true,
                "{}.flow: incompatible TLS resumption",
                path()
            );
        }
        let name = obj
            .get("email")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .with_context(|| format!("{}.email", path()))?;
        ensure!(names.insert(name), "{}.email: duplicate user", path());
    }
    Ok(())
}

fn check_key(method: &Value, password: &str) -> Result<()> {
    use crate::outbound::shadowsocks::crypto::{Method, decode_base64_std};
    if let Some(method) = method
        .as_str()
        .and_then(Method::parse)
        .filter(|m| m.is_2022())
    {
        ensure!(
            decode_base64_std(password)?.len() == method.key_len(),
            "invalid key length"
        );
    }
    Ok(())
}

fn fallbacks(entry: &mut Value, value: &Value, at: &str) -> Result<()> {
    let mut paths = Vec::new();
    for (i, f) in value
        .as_array()
        .with_context(|| format!("{at}.settings.fallbacks"))?
        .iter()
        .enumerate()
    {
        let at = &format!("{at}.settings.fallbacks[{i}]");
        fields(f, &["dest", "name", "alpn", "type", "path", "xver"], at)?;
        let mut target = stream::destination(&f["dest"], at)?;
        let field = |k: &str| -> Result<&str> {
            f.get(k)
                .map(|v| v.as_str().with_context(|| format!("{at}.{k}")))
                .unwrap_or(Ok(""))
        };
        let ty = field("type")?;
        ensure!(
            ty.is_empty()
                || ty
                    == if target.get("server_port").is_some() {
                        "tcp"
                    } else {
                        "unix"
                    },
            "{at}.type"
        );
        if let Some(version) = f.get("xver") {
            ensure!(version.as_u64().is_some_and(|v| v <= 2), "{at}.xver");
            target["xver"] = version.clone();
        }
        let (name, path, alpn) = (field("name")?, field("path")?, field("alpn")?);
        if !name.is_empty() || !path.is_empty() {
            target["name"] = json!(name);
            target["path"] = json!(path);
            target["alpn"] = json!(alpn);
            paths.push(target);
        } else if alpn.is_empty() {
            ensure!(entry.get("fallback").is_none(), "{at}: duplicate fallback");
            entry["fallback"] = target;
        } else {
            ensure!(
                entry["fallback_for_alpn"].get(alpn).is_none(),
                "{at}: duplicate ALPN"
            );
            entry["fallback_for_alpn"][alpn] = target;
        }
    }
    if !paths.is_empty() {
        entry["fallback_paths"] = Value::Array(paths);
    }
    core_config::validate::inbound_fallbacks(
        entry.as_object().unwrap(),
        &format!("{at}.settings.fallbacks"),
    )
    .map_err(anyhow::Error::msg)?;
    Ok(())
}

pub(super) fn listener(entry: &mut Value, at: &str) -> Result<()> {
    fields(
        entry,
        &[
            "tag",
            "protocol",
            "listen",
            "port",
            "streamSettings",
            "settings",
            "sniffing",
        ],
        at,
    )?;
    ensure!(
        entry.get("streamSettings").is_none_or(Value::is_object),
        "{at}.streamSettings"
    );
    ensure!(
        entry.get("settings").is_none_or(Value::is_object),
        "{at}.settings"
    );
    let map = entry.as_object_mut().unwrap();
    let mut settings = map.remove("settings").unwrap_or(Value::Null);
    let stream = map.remove("streamSettings").unwrap_or(Value::Null);
    let protocol = map
        .remove("protocol")
        .with_context(|| format!("{at}.protocol"))?;
    let proto = text(&protocol, &format!("{at}.protocol"))?;
    if matches!(proto, "http" | "mixed") && settings.is_null() {
        settings = json!({});
    }
    let allowed: &[&str] = match proto {
        "vless" => &["clients", "users", "decryption", "flow", "fallbacks"],
        "vmess" => &["clients"],
        "trojan" => &["clients", "fallbacks"],
        "shadowsocks" => &[
            "clients",
            "network",
            "method",
            "password",
            "ivCheck",
            "uot",
            "uotVersion",
            "UoTVersion",
        ],
        "hysteria" => &["clients", "version"],
        "http" => &["accounts", "users", "userLevel", "allowTransparent"],
        "mixed" => &["accounts", "users", "userLevel", "auth", "udp"],
        "tun" => &["name", "mtu", "gateway", "userLevel"],
        "wireguard" => super::outbound::WIREGUARD_FIELDS,
        "dokodemo-door" | "tunnel" => &[
            "address",
            "rewriteAddress",
            "port",
            "rewritePort",
            "portMap",
            "network",
            "allowedNetwork",
            "followRedirect",
            "userLevel",
        ],
        _ => bail!("{at}.protocol: unsupported inbound"),
    };
    fields(&settings, allowed, &format!("{at}.settings"))?;
    if let Some(level) = settings.get("userLevel") {
        ensure!(
            level == 0
                || (matches!(proto, "http" | "mixed")
                    && level.as_u64().is_some_and(|n| u32::try_from(n).is_ok())),
            "{at}.settings.userLevel"
        );
        if level != 0 {
            map.insert("user_level".into(), level.clone());
        }
    }
    map.remove("sniffing");
    let port_spec = map.remove("port");
    let ty = match proto {
        "hysteria" => "hysteria2",
        "dokodemo-door" | "tunnel" => "direct",
        other => other,
    };
    map.insert("type".into(), json!(ty));
    if ty == "tun" {
        ensure!(
            port_spec.is_none_or(|v| v == 0) && !map.contains_key("listen") && stream.is_null(),
            "{at}: invalid TUN settings"
        );
        text(&settings["name"], at)?;
        entry["interface_name"] = settings["name"].take();
        let mtu = settings
            .get("mtu")
            .map(Value::as_u64)
            .unwrap_or(Some(1500))
            .context("invalid mtu")?;
        ensure!((1..=65535).contains(&mtu), "{at}.settings.mtu");
        entry["mtu"] = mtu.into();
        if let Some(gateways) = settings.get_mut("gateway") {
            for addr in gateways.as_array().context("invalid gateway")? {
                let cidr = text(addr, at)?;
                if cidr.contains(':') {
                    crate::inbound::tun::parse_ipv6_cidr(cidr)?;
                } else {
                    crate::inbound::tun::parse_ipv4_cidr(cidr)?;
                }
            }
            entry["address"] = gateways.take();
        }
        return Ok(());
    }
    listen(map, port_spec.unwrap_or(Value::Null), at)?;
    let network = stream::network(&stream);
    ensure!(
        (network == "hysteria") == (proto == "hysteria"),
        "{at}.streamSettings.network"
    );
    if ty == "wireguard" {
        map.extend(super::outbound::wireguard_inbound(&settings, at)?);
    }
    stream::apply(&stream, map, true, at)?;
    crate::outbound::dial::DialOptions::parse(map)
        .with_context(|| format!("{at}.streamSettings.sockopt"))?;
    let tls = entry.get("tls").is_some_and(|v| v["enabled"] == true);
    let transport = entry.get("transport").is_some_and(|v| !v.is_null());
    let unix = entry.get("listen_unix").is_some();
    ensure!(
        !unix
            || (matches!(ty, "vless" | "trojan" | "vmess" | "http" | "direct")
                && !proxy::uses_kcp(entry)
                && !proxy::uses_h3(entry)),
        "{at}.listen: unsupported Unix transport"
    );
    if entry.get("tcp_mask").is_some() {
        ensure!(
            matches!(ty, "vless" | "vmess" | "trojan"),
            "{at}.streamSettings.finalmask.tcp: expected VLESS, VMess or Trojan"
        );
    }
    ensure!(
        matches!(ty, "vless" | "trojan") || !proxy::uses_kcp(entry),
        "{at}.streamSettings.network: mKCP requires VLESS or Trojan"
    );
    match ty {
        "wireguard" => {
            if !stream.is_null() {
                fields(
                    &stream,
                    &["sockopt", "finalmask", "network", "security"],
                    &format!("{at}.streamSettings"),
                )?;
                ensure!(
                    !tls && !transport && entry.get("proxy_protocol").is_none(),
                    "{at}.streamSettings: expected plain UDP"
                );
            }
            // WireGuard opens its own socket on the first port of Xray's PortList.
            let map = entry.as_object_mut().unwrap();
            map.remove("listen_ports");
        }
        "direct" => {
            ensure!(
                !tls && !transport && settings.get("followRedirect").is_none_or(|v| v == false),
                "{at}: unsupported tunnel"
            );
            let pick = |a: &str, b: &str| -> Result<Option<&Value>> {
                ensure!(
                    !(settings.get(a).is_some() && settings.get(b).is_some()),
                    "{at}.settings.{a}: conflicting options"
                );
                Ok(settings.get(a).or_else(|| settings.get(b)))
            };
            let address = pick("address", "rewriteAddress")?;
            entry["override_address"] = match address {
                Some(address) => text(address, at)?.into(),
                None if !unix && settings.get("portMap").is_some() => {
                    if entry["listen"].as_str().unwrap().contains(':') {
                        "::1".into()
                    } else {
                        "127.0.0.1".into()
                    }
                }
                None => bail!("{at}.settings.address"),
            };
            if let Some(p) = pick("port", "rewritePort")? {
                entry["override_port"] = port(p, at)?.into();
            }
            entry["network"] = net(pick("network", "allowedNetwork")?, at)?;
            if let Some(targets) = settings.get_mut("portMap") {
                let at = &format!("{at}.settings.portMap");
                ensure!(!unix, "{at}: expected IP listener");
                for (key, target) in targets.as_object_mut().with_context(|| at.clone())? {
                    stream::destination_port(key, at)?;
                    ensure!(!key.starts_with('0'), "{at}: invalid listener port");
                    let (host, dest) = text(target, at)?
                        .rsplit_once(':')
                        .with_context(|| format!("{at}: expected host:port"))?;
                    let mut mapped = json!({});
                    if !host.is_empty() {
                        mapped["override_address"] = stream::destination_host(host, at)?.into();
                    }
                    if !dest.is_empty() {
                        mapped["override_port"] = stream::destination_port(dest, at)?.into();
                    }
                    *target = mapped;
                }
                entry["port_map"] = targets.take();
            }
            ensure!(
                !unix || (entry["network"] == "tcp" && entry.get("override_port").is_some()),
                "{at}.listen: Unix tunnel requires TCP and a destination port"
            );
        }
        "mixed" | "http" => {
            ensure!(
                !transport && stream["security"] != "reality" && !(ty == "mixed" && tls),
                "{at}.streamSettings: unsupported local proxy transport"
            );
            ensure!(
                settings.get("allowTransparent").is_none_or(|v| v == false),
                "{at}.settings.allowTransparent"
            );
            ensure!(
                settings.get("accounts").is_none() || settings.get("users").is_none(),
                "{at}.settings: ambiguous accounts"
            );
            let mut list = Vec::new();
            if let Some(accounts) = settings.get("accounts").or_else(|| settings.get("users")) {
                let mut names = HashSet::new();
                for a in accounts.as_array().context("expected accounts")? {
                    fields(a, &["user", "pass"], at)?;
                    let name = text(&a["user"], at)?;
                    ensure!(names.insert(name), "{at}.settings: duplicate user");
                    list.push(json!({"username":name,"password":text(&a["pass"],at)?}));
                }
            }
            if ty == "mixed" {
                ensure!(
                    settings.get("udp").is_none_or(Value::is_boolean),
                    "{at}.settings.udp"
                );
                if settings["udp"] != true {
                    entry["network"] = "tcp".into();
                }
                ensure!(
                    settings
                        .get("auth")
                        .is_none_or(|v| v == "noauth" || v == "password")
                        && (settings["auth"] == "password") == !list.is_empty(),
                    "{at}.settings.auth"
                );
            }
            ensure!(
                !list.is_empty()
                    || unix
                    || matches!(entry["listen"].as_str(), Some("127.0.0.1" | "::1")),
                "{at}.listen: unauthenticated proxy must use loopback"
            );
            entry["users"] = Value::Array(list);
        }
        "hysteria2" => ensure!(
            tls && stream["security"] == "tls" && settings.get("version").is_none_or(|v| v == 2),
            "{at}.settings: Hysteria 2 requires TLS"
        ),
        "shadowsocks" => {
            // The subscription selects a version. The client's magic address identifies it on the wire.
            super::outbound::ss_uot_version(&settings, at)?;
            if settings["uot"] == true {
                entry["uot"] = true.into();
            }
            ensure!(
                settings.get("ivCheck").is_none_or(Value::is_boolean),
                "{at}.settings.ivCheck: expected boolean"
            );
            ensure!(
                !transport || entry["transport"]["type"] == "ws",
                "{at}.streamSettings: unsupported Shadowsocks transport"
            );
            let method = match settings.get("method") {
                Some(v) => {
                    ss_method(text(v, at)?).with_context(|| format!("{at}.settings.method"))?
                }
                None => "chacha20-ietf-poly1305",
            };
            entry["method"] = method.into();
            let password = settings
                .get("password")
                .map(|v| v.as_str().context("invalid password"))
                .transpose()?
                .unwrap_or_default();
            ensure!(
                method.starts_with("2022-") == !password.is_empty(),
                "{at}.settings.password: invalid server key"
            );
            if !password.is_empty() {
                check_key(&entry["method"], password)
                    .with_context(|| format!("{at}.settings.password"))?;
                entry["password"] = settings["password"].take();
            }
            entry["network"] = net(settings.get("network"), at)?;
        }
        "vless" | "vmess" | "trojan" => {
            if let Some(v) = settings.get("decryption").filter(|v| *v != "none") {
                ensure!(
                    settings.get("fallbacks").is_none(),
                    "{at}.settings.fallbacks: incompatible decryption"
                );
                core_config::vless_enc::parse_server_decryption(text(v, at)?)
                    .map_err(|_| anyhow::anyhow!("{at}.settings.decryption"))?;
                entry["decryption"] = v.clone();
            }
            if let Some(values) = settings.get("fallbacks") {
                fallbacks(entry, values, at)?;
            }
            if ty == "vless" {
                // Xray ignores users when the panel supplies clients, even an empty list.
                ensure!(
                    settings["users"].is_null() || settings["users"].is_array(),
                    "{at}.settings.users"
                );
                let vision = matches!(network, "tcp" | "raw") && tls;
                let default = if vision && settings.get("flow").is_none() {
                    "xtls-rprx-vision"
                } else {
                    flow(settings.get("flow")).with_context(|| format!("{at}.settings.flow"))?
                };
                ensure!(
                    default.is_empty() || !proxy::uses_kcp(entry),
                    "{at}.settings.flow: incompatible mKCP transport"
                );
                entry["default_flow"] = default.into();
            }
        }
        _ => unreachable!(),
    }
    if crate::managed::supports_user_patches(entry) {
        let users = settings["clients"].take();
        clients(
            entry,
            users
                .as_array()
                .with_context(|| format!("{at}.settings.clients"))?,
            at,
        )?;
        entry["users"] = users;
    }
    Ok(())
}

pub(super) fn check(entry: &Value, at: &str) -> Result<()> {
    let active = !entry["users"].as_array().is_some_and(Vec::is_empty);
    match entry["type"].as_str() {
        Some("vless" | "vmess" | "trojan") => {
            if active {
                proxy::check_users(entry, at)?;
            }
            proxy::Settings::build(entry, at, None)?;
            if proxy::uses_h3(entry) {
                ServerTls::build_quic_server_config(&entry["tls"], &[b"h3"], at)?;
            }
        }
        Some("hysteria2") => {
            if active {
                hysteria2::hy2_users(entry, at)?;
            }
            ServerTls::build_quic_server_config(&entry["tls"], &[b"h3"], at)?;
        }
        Some("shadowsocks") => {
            if active {
                shadowsocks::check_users(entry, at)?;
            }
            ServerTls::from_inbound(entry, at)?;
            crate::inbound::transport::Transport::from_inbound(entry, at)?;
        }
        Some("wireguard") => {
            crate::inbound::wireguard::check(entry, at)?;
        }
        Some("http") => {
            ServerTls::from_inbound(entry, at)?;
        }
        _ => {}
    }
    Ok(())
}
