//! Read a single listener or peer's streamSettings at construction time.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};

use super::fields;

mod finalmask;
mod tls;
mod xhttp;

type Options = Map<String, Value>;

pub(crate) fn network(stream: &Value) -> &str {
    stream
        .get("method")
        .or_else(|| stream.get("network"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

pub(crate) fn destination(target: &Value, at: &str) -> Result<Value> {
    let owned;
    let raw = if let Some(port) = target.as_u64() {
        owned = port.to_string();
        &owned[..]
    } else {
        target
            .as_str()
            .with_context(|| format!("{at}: expected a destination"))?
    };
    if raw.starts_with(['/', '@']) {
        let name = raw
            .strip_prefix("@@")
            .or_else(|| raw.strip_prefix('@'))
            .unwrap_or(raw);
        ensure!(
            raw != "/" && (1..=107).contains(&name.len()) && !raw.contains('\0'),
            "{at}: invalid Unix socket path"
        );
        return Ok(json!({"server":raw}));
    }
    let (host, port) = raw.rsplit_once(':').unwrap_or(("127.0.0.1", raw));
    let host = destination_host(host, at)?;
    let port = destination_port(port, at)?;
    Ok(json!({"server":host,"server_port":port}))
}

pub(super) fn destination_port(port: &str, at: &str) -> Result<u16> {
    port.parse::<u16>()
        .ok()
        .filter(|n| *n > 0 && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()))
        .with_context(|| format!("{at}: invalid destination port"))
}

pub(super) fn destination_host<'a>(host: &'a str, at: &str) -> Result<&'a str> {
    if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ensure!(
            v6.parse::<std::net::Ipv6Addr>().is_ok(),
            "{at}: invalid IPv6 destination"
        );
        Ok(v6)
    } else {
        ensure!(
            !host.is_empty()
                && !host.contains([':', '/', '@', '[', ']', '\0'])
                && !host.contains(char::is_whitespace),
            "{at}: invalid host"
        );
        Ok(host)
    }
}

pub(super) fn text<'a>(value: &'a Value, at: &str) -> Result<&'a str> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && !s.contains(['\n', '\r', '\0']))
        .with_context(|| format!("{at}: expected a nonempty string"))
}

fn bool_field(value: &Value, at: &str) -> Result<bool> {
    value
        .as_bool()
        .with_context(|| format!("{at}: expected a boolean"))
}

pub(super) fn strategy(value: &Value, at: &str) -> Result<Value> {
    Ok(match value.as_str() {
        Some("AsIs" | "UseIP") => "as_is",
        Some("UseIPv4" | "UseIPv4v6") => "prefer_ipv4",
        Some("UseIPv6" | "UseIPv6v4") => "prefer_ipv6",
        Some("ForceIPv4") => "ipv4_only",
        Some("ForceIPv6") => "ipv6_only",
        _ => bail!("{at}.domainStrategy: unsupported strategy"),
    }
    .into())
}

fn socket(
    sock: &Value,
    opt: &mut Options,
    inbound: bool,
    download: bool,
    at: &str,
) -> Result<bool> {
    let mut proxy = false;
    for (field, v) in sock
        .as_object()
        .with_context(|| format!("{at}.sockopt: expected an object"))?
    {
        let name = match field.as_str() {
            "interface" => {
                text(v, at)?;
                "bind_interface"
            }
            "mark" if v.as_u64().is_some_and(|n| n <= u32::MAX as u64) => "routing_mark",
            "tcpFastOpen" => {
                let queue = match v {
                    Value::Bool(true) => 256,
                    Value::Bool(false) => -1,
                    _ => v
                        .as_i64()
                        .with_context(|| {
                            format!("{at}.sockopt.tcpFastOpen: expected boolean or integer")
                        })?
                        .clamp(-1, i32::MAX as i64),
                };
                if queue != 0 {
                    opt.insert("tcp_fast_open".into(), queue.into());
                }
                continue;
            }
            "happyEyeballs" if !inbound && !download && v.is_object() => "happy_eyeballs",
            "tcpMptcp" if v.is_boolean() => "tcp_multi_path",
            "tcpKeepAliveIdle" | "tcpKeepAliveInterval" => {
                let key = if field == "tcpKeepAliveIdle" {
                    "tcp_keep_alive"
                } else {
                    "tcp_keep_alive_interval"
                };
                let n = v
                    .as_i64()
                    .filter(|&n| {
                        i32::try_from(n).is_ok() && (!cfg!(target_os = "linux") || n <= 32767)
                    })
                    .with_context(|| format!("{at}.sockopt.{field}: expected seconds"))?;
                if n > 0 {
                    opt.remove("disable_tcp_keep_alive");
                    opt.insert(key.into(), format!("{n}s").into());
                } else if n < 0
                    && !opt.contains_key("tcp_keep_alive")
                    && !opt.contains_key("tcp_keep_alive_interval")
                {
                    opt.insert("disable_tcp_keep_alive".into(), true.into());
                }
                continue;
            }
            "v6only" if inbound && v.is_boolean() => "ipv6_only",
            "trustedXForwardedFor" if inbound => {
                ensure!(
                    v.as_array().is_some_and(|headers| headers.iter().all(|h| h
                        .as_str()
                        .is_some_and(|name| http::HeaderName::try_from(name).is_ok()))),
                    "{at}.sockopt.trustedXForwardedFor: expected HTTP header names"
                );
                "trusted_x_forwarded_for"
            }
            "acceptProxyProtocol" if inbound => {
                proxy = bool_field(v, at)?;
                continue;
            }
            "dialerProxy" if !inbound && !download => {
                text(v, at)?;
                "detour"
            }
            "domainStrategy" if !inbound && !download => {
                let strategy = match v.as_str() {
                    Some("ForceIP" | "UseIP") => "resolve_ip".into(),
                    _ => strategy(v, at)?,
                };
                opt.insert("domain_strategy".into(), strategy);
                continue;
            }
            "tcpMaxSeg" => {
                if v == 0 {
                    continue;
                }
                let max = if cfg!(target_os = "linux") {
                    32767
                } else {
                    65535
                };
                ensure!(
                    cfg!(unix) && v.as_u64().is_some_and(|n| (536..=max).contains(&n)),
                    "{at}.sockopt.tcpMaxSeg: unsupported MSS"
                );
                "tcp_mss"
            }
            #[cfg(target_os = "linux")]
            "tcpCongestion" => {
                if v == "" {
                    continue;
                }
                let name = text(v, at)?;
                ensure!(
                    name.len() < 16
                        && name
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
                    "{at}.sockopt.tcpCongestion: invalid algorithm"
                );
                crate::outbound::dial::check_tcp_congestion(name).with_context(|| {
                    format!("{at}.sockopt.tcpCongestion: unavailable algorithm")
                })?;
                "tcp_congestion"
            }
            #[cfg(target_os = "linux")]
            "tcpWindowClamp" | "tcpUserTimeout" => {
                ensure!(
                    v.as_u64().is_some_and(|n| i32::try_from(n).is_ok()),
                    "{at}.sockopt.{field}: expected a nonnegative integer"
                );
                if field == "tcpWindowClamp" {
                    "tcp_window_clamp"
                } else {
                    "tcp_user_timeout"
                }
            }
            _ => bail!("{at}.sockopt: invalid or unsupported option"),
        };
        opt.insert(name.into(), v.clone());
    }
    Ok(proxy)
}

// The transport owns request framing and the upgrade handshake.
fn transport_header(name: &str, at: &str) -> Result<()> {
    let name = http::HeaderName::try_from(name)
        .map_err(|_| anyhow::anyhow!("{at}.headers: invalid name"))?;
    ensure!(
        !matches!(
            name.as_str(),
            "content-length"
                | "transfer-encoding"
                | "connection"
                | "upgrade"
                | "trailer"
                | "sec-websocket-key"
                | "sec-websocket-version"
        ),
        "{at}.headers: reserved transport header"
    );
    Ok(())
}

fn websocket(value: &Value, ws: bool, at: &str) -> Result<Value> {
    let mut t = json!({"type": if ws {"ws"} else {"httpupgrade"}});
    fields(
        value,
        &[
            "host",
            "path",
            "headers",
            "heartbeatPeriod",
            "acceptProxyProtocol",
        ],
        at,
    )?;
    if let Some(period) = value.get("heartbeatPeriod") {
        ensure!(
            ws && period.as_u64().is_some_and(|p| u32::try_from(p).is_ok()),
            "{at}.heartbeatPeriod: expected unsigned seconds for WebSocket"
        );
        t["heartbeat_period"] = period.clone();
    }
    if let Some(host) = value.get("host") {
        ensure!(host.is_string(), "{at}.host: expected a string");
        if host != "" {
            t["host"] = text(host, at)?.into();
        }
    }
    if let Some(headers) = value.get("headers") {
        let mut list = Vec::new();
        for (name, value) in headers
            .as_object()
            .with_context(|| format!("{at}.headers: expected an object"))?
        {
            transport_header(name, at)?;
            let values = value
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_else(|| std::slice::from_ref(value));
            for value in values {
                ensure!(
                    value
                        .as_str()
                        .is_some_and(|s| http::HeaderValue::try_from(s).is_ok()),
                    "{at}.headers: invalid value"
                );
                list.push(json!({"name":name,"value":value}));
            }
        }
        t["headers"] = Value::Array(list);
    }
    if let Some(path) = value.get("path") {
        let path = path
            .as_str()
            .filter(|s| !s.contains(char::is_whitespace) && !s.contains('\0'))
            .with_context(|| format!("{at}.path: invalid path"))?;
        t["path"] = if path.is_empty() { "/" } else { path }.into();
        if ws && let Some((base, query)) = path.split_once('?') {
            let mut retain = Vec::new();
            for pair in query.split('&') {
                if let Some(n) = pair.strip_prefix("ed=")
                    && !n.is_empty()
                {
                    let size = n
                        .parse::<u32>()
                        .ok()
                        .filter(|_| n.bytes().all(|b| b.is_ascii_digit()))
                        .with_context(|| format!("{at}.path: invalid early data length"))?;
                    ensure!(t.get("max_early_data").is_none(), "{at}.path: duplicate ed");
                    t["max_early_data"] = size.into();
                    t["early_data_header_name"] = "Sec-WebSocket-Protocol".into();
                } else {
                    retain.push(pair);
                }
            }
            if t.get("max_early_data").is_some() {
                t["path"] = if retain.is_empty() {
                    if base.is_empty() { "/" } else { base }.into()
                } else {
                    format!("{base}?{}", retain.join("&")).into()
                };
            }
        }
    }
    Ok(t)
}

pub(crate) fn apply(stream: &Value, opt: &mut Options, inbound: bool, at: &str) -> Result<()> {
    if stream.is_null() {
        return Ok(());
    }
    let at = &format!("{at}.streamSettings");
    fields(
        stream,
        &[
            "network",
            "method",
            "security",
            "tcpSettings",
            "rawSettings",
            "wsSettings",
            "httpupgradeSettings",
            "hysteriaSettings",
            "kcpSettings",
            "finalmask",
            "xhttpSettings",
            "splithttpSettings",
            "sockopt",
            "tlsSettings",
            "realitySettings",
        ],
        at,
    )?;
    let network = network(stream);
    ensure!(
        stream
            .get("method")
            .is_none_or(|v| v == network && !network.is_empty())
            && stream
                .get("network")
                .is_none_or(|v| v == network && !network.is_empty()),
        "{at}.network: conflicting network and method"
    );
    let mut proxy = match stream.get("sockopt") {
        Some(s) => socket(s, opt, inbound, false, at)?,
        None => false,
    };
    ensure!(
        !opt.contains_key("trusted_x_forwarded_for")
            || matches!(
                network,
                "ws" | "websocket" | "httpupgrade" | "xhttp" | "splithttp"
            ),
        "{at}.sockopt.trustedXForwardedFor: expected WS, HTTPUpgrade or XHTTP"
    );
    for (name, valid) in [
        ("rawSettings", matches!(network, "" | "tcp" | "raw")),
        ("tcpSettings", matches!(network, "" | "tcp" | "raw")),
        ("wsSettings", matches!(network, "ws" | "websocket")),
        ("httpupgradeSettings", network == "httpupgrade"),
        ("hysteriaSettings", network == "hysteria"),
        ("kcpSettings", matches!(network, "kcp" | "mkcp")),
        ("xhttpSettings", matches!(network, "xhttp" | "splithttp")),
        (
            "splithttpSettings",
            matches!(network, "xhttp" | "splithttp"),
        ),
    ] {
        let Some(settings) = stream.get(name) else {
            continue;
        };
        ensure!(
            valid && settings.is_object(),
            "{at}.{name}: network mismatch or invalid object"
        );
        if matches!(name, "rawSettings" | "tcpSettings") {
            fields(settings, &["acceptProxyProtocol", "header"], at)?;
            // Xray's rawSettings overrides tcpSettings when both are supplied.
            if name == "tcpSettings" && stream.get("rawSettings").is_some() {
                continue;
            }
            if let Some(header) = settings.get("header") {
                if inbound && header["type"] == "http" {
                    opt.insert(
                        "transport".into(),
                        json!({"type":"tcp_http","header":header}),
                    );
                } else {
                    ensure!(
                        header == &json!({"type":"none"}),
                        "{at}.{name}.header: unsupported header"
                    );
                }
            }
        }
        if let Some(flag) = settings.get("acceptProxyProtocol") {
            proxy |= bool_field(flag, at)?;
        }
    }
    ensure!(!proxy || inbound, "{at}: PROXY protocol is inbound only");
    if proxy {
        ensure!(
            network != "hysteria",
            "{at}.sockopt.acceptProxyProtocol: unsupported on Hysteria 2"
        );
        opt.insert("proxy_protocol".into(), true.into());
    }
    tls::apply(stream, opt, inbound, at)?;
    if stream.get("finalmask").is_some() {
        finalmask::apply(stream, opt, network, inbound, &format!("{at}.finalmask"))?;
    }
    let empty = json!({});
    let mut transport = match network {
        "" | "raw" | "tcp" => return Ok(()),
        "ws" | "websocket" => websocket(stream.get("wsSettings").unwrap_or(&empty), true, at)?,
        "httpupgrade" => websocket(
            stream.get("httpupgradeSettings").unwrap_or(&empty),
            false,
            at,
        )?,
        "kcp" | "mkcp" => {
            ensure!(
                !proxy && stream["security"] != "reality" && (!inbound || !opt.contains_key("tls")),
                "{at}: unsupported mKCP security or PROXY protocol"
            );
            let cfg = fields(
                stream.get("kcpSettings").unwrap_or(&empty),
                &[
                    "mtu",
                    "tti",
                    "uplinkCapacity",
                    "downlinkCapacity",
                    "cwndMultiplier",
                    "maxSendingWindow",
                    "clientMtu",
                    "clientTti",
                    "congestion",
                ],
                &format!("{at}.kcpSettings"),
            )?;
            crate::kcp::Config::parse(cfg).with_context(|| format!("{at}.kcpSettings"))?;
            // Remnawave subscription metadata does not change the local mKCP transport.
            let mut transport = json!({"type":"kcp"});
            for (key, value) in cfg {
                match key.as_str() {
                    "clientMtu" | "clientTti" => ensure!(
                        value.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
                        "{at}.kcpSettings.{key}: expected unsigned integer"
                    ),
                    "congestion" => ensure!(
                        value.is_boolean(),
                        "{at}.kcpSettings.congestion: expected a boolean"
                    ),
                    _ => transport[key] = value.clone(),
                }
            }
            if let Some(mask) = opt.remove("obfs") {
                transport["obfs"] = mask;
            }
            transport
        }
        "xhttp" | "splithttp" => xhttp::read(stream, inbound, false, at)?,
        "hysteria" => {
            if let Some(hy) = stream.get("hysteriaSettings") {
                fields(
                    hy,
                    if inbound {
                        &["version", "udpIdleTimeout"]
                    } else {
                        &["version", "auth", "udpIdleTimeout"]
                    },
                    &format!("{at}.hysteriaSettings"),
                )?;
                ensure!(
                    hy.get("version").is_none_or(|v| v == 2),
                    "{at}.hysteriaSettings.version: expected 2"
                );
                let timeout = &hy["udpIdleTimeout"];
                if !timeout.is_null() && timeout != 0 {
                    ensure!(
                        matches!(timeout.as_u64(), Some(2..=600)),
                        "{at}.hysteriaSettings.udpIdleTimeout: expected 0 or 2..600 seconds"
                    );
                    // Xray validates both directions but only the server expires session IDs.
                    if inbound {
                        opt.insert("udp_idle_timeout_secs".into(), timeout.clone());
                    }
                }
            }
            return Ok(());
        }
        _ => bail!("{at}.network: unsupported transport"),
    };
    if let Some(trusted) = opt.remove("trusted_x_forwarded_for") {
        transport["trusted_x_forwarded_for"] = trusted;
    }
    opt.insert("transport".into(), transport);
    Ok(())
}
