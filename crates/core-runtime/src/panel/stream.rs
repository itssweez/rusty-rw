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
