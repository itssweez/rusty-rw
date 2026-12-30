//! Semantic checks for the runtime configuration.

use base64::Engine as _;
use serde_json::{Map, Value};
use std::collections::HashMap;

fn reject_unknown_fields(
    obj: &Map<String, Value>,
    allowed: &[&str],
    at: &str,
) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{at}.{key}: json: unknown field \"{key}\""));
        }
    }
    Ok(())
}

fn go_duration_ns(raw: &str) -> Option<i128> {
    let mut s = raw;
    let mut sign: i128 = 1;
    if let Some(rest) = s.strip_prefix('-') {
        sign = -1;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    }
    if s.is_empty() {
        return None;
    }
    let mut total: i128 = 0;
    let mut consumed_any = false;
    while !s.is_empty() {
        let mut num_len = 0usize;
        let mut dots = 0;
        for c in s.chars() {
            if c.is_ascii_digit() {
                num_len += 1;
            } else if c == '.' {
                dots += 1;
                if dots > 1 {
                    break;
                }
                num_len += 1;
            } else {
                break;
            }
        }
        if num_len == 0 {
            return None;
        }
        let value: f64 = s[..num_len].parse().ok()?;
        let rest = &s[num_len..];
        let unit_len = rest
            .chars()
            .take_while(|c| c.is_alphabetic())
            .map(char::len_utf8)
            .sum::<usize>();
        if unit_len == 0 {
            return None;
        }
        let mult: i128 = match &rest[..unit_len] {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            "d" => 86_400_000_000_000,
            _ => return None,
        };
        total = total.checked_add((value * mult as f64) as i128)?;
        s = &rest[unit_len..];
        consumed_any = true;
    }
    if !consumed_any {
        return None;
    }
    Some(sign * total)
}

pub fn validate_tls_resumption(tls: &Value, at: &str, inbound: bool) -> Result<(), String> {
    let Some(enabled) = tls.get("enable_session_resumption") else {
        return Ok(());
    };
    if !enabled.is_boolean() {
        return Err(format!("{at}.enable_session_resumption must be a boolean"));
    }
    if enabled == true
        && (tls["reality"]["enabled"] == true
            || (inbound && matches!(tls["max_version"].as_str(), Some("1.0" | "1.1" | "1.2")))
            || tls["utls"]["enabled"] == true
            || tls["disable_sni"] == true
            || tls["fragment"] == true
            || tls["record_fragment"] == true
            || matches!(tls["stack"].as_str(), Some("core" | "own")))
    {
        return Err(format!(
            "{at}: session resumption requires standard rustls TLS"
        ));
    }
    Ok(())
}

pub struct FallbackTarget {
    pub server: String,
    /// Absent for a Unix-domain socket.
    pub port: Option<u16>,
    pub xver: u8,
}

fn fallback_target(value: &Value, at: &str) -> Result<FallbackTarget, String> {
    let invalid = |field: &str| format!("{at}: invalid fallback {field}");
    let server = value["server"]
        .as_str()
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .ok_or_else(|| invalid("server"))?;
    let port = if server.starts_with(['/', '@']) {
        if !cfg!(unix) || value.get("server_port").is_some() || server == "/" {
            return Err(invalid("unix socket"));
        }
        if let Some(name) = server.strip_prefix('@') {
            let name = name.strip_prefix('@').unwrap_or(name);
            if !cfg!(any(target_os = "linux", target_os = "android"))
                || name.is_empty()
                || name.len() > 107
            {
                return Err(invalid("abstract unix socket"));
            }
        }
        None
    } else {
        if server.contains(char::is_whitespace) {
            return Err(invalid("server"));
        }
        Some(
            value["server_port"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .filter(|v| *v != 0)
                .ok_or_else(|| invalid("server_port"))?,
        )
    };
    let xver = match value.get("xver") {
        Some(v) => v
            .as_u64()
            .filter(|n| *n <= 2)
            .ok_or_else(|| invalid("xver"))? as u8,
        None => 0,
    };
    Ok(FallbackTarget {
        server: server.to_owned(),
        port,
        xver,
    })
}

/// Server name, ALPN and HTTP path. An empty key at each level is the default.
pub type Fallbacks = HashMap<String, HashMap<String, HashMap<String, FallbackTarget>>>;

pub fn inbound_fallbacks(obj: &Map<String, Value>, at: &str) -> Result<Fallbacks, String> {
    let mut targets = Fallbacks::new();
    let mut add = |name: &str, alpn: &str, path: &str, value: &Value| {
        if !alpn.is_empty() {
            let offered = obj.get("tls").and_then(|tls| tls.get("alpn"));
            let enabled = offered.is_some_and(|v| {
                v == alpn || v.as_array().is_some_and(|a| a.iter().any(|v| v == alpn))
            });
            if !tls_enabled(obj.get("tls")) || !enabled {
                return Err(format!(
                    "{at}: fallback requires a protocol enabled in tls.alpn"
                ));
            }
        }
        let target = fallback_target(value, at)?;
        let paths = targets
            .entry(name.to_ascii_lowercase())
            .or_default()
            .entry(alpn.to_owned())
            .or_default();
        if paths.insert(path.to_owned(), target).is_some() {
            return Err(format!(
                "{at}: duplicate fallback for the same name, ALPN and path"
            ));
        }
        Ok(())
    };
    if let Some(value) = obj.get("fallback").filter(|v| !v.is_null()) {
        add("", "", "", value)?;
    }
    if let Some(value) = obj.get("fallback_for_alpn").filter(|v| !v.is_null()) {
        let map = value
            .as_object()
            .ok_or_else(|| format!("{at}: invalid fallback_for_alpn"))?;
        for (name, value) in map {
            if name.is_empty() {
                return Err(format!("{at}: empty fallback ALPN"));
            }
            add("", name, "", value)?;
        }
    }
    if let Some(value) = obj.get("fallback_paths").filter(|v| !v.is_null()) {
        let entries = value
            .as_array()
            .ok_or_else(|| format!("{at}: invalid fallback_paths"))?;
        for entry in entries {
            let field = |key: &str| match entry.get(key) {
                None => Ok(""),
                Some(value) => value
                    .as_str()
                    .ok_or_else(|| format!("{at}: invalid fallback {key}")),
            };
            let name = field("name")?;
            if !name.is_empty()
                && (!tls_enabled(obj.get("tls")) || name.contains(char::is_whitespace))
            {
                return Err(format!(
                    "{at}: named fallback requires TLS and a server name"
                ));
            }
            let path = field("path")?;
            if (path.is_empty() && name.is_empty())
                || (!path.is_empty() && !path.starts_with('/'))
                || path.contains(['?', '#'])
                || path.contains(char::is_whitespace)
            {
                return Err(format!("{at}: invalid fallback path"));
            }
            let alpn = field("alpn")?;
            if !path.is_empty() && !matches!(alpn, "" | "http/1.0" | "http/1.1") {
                return Err(format!("{at}: fallback paths require HTTP/1.x"));
            }
            add(name, alpn, path, entry)?;
        }
    }
    if !targets.is_empty() && obj.get("transport").is_some_and(|t| !t.is_null()) {
        return Err(format!("{at}: fallback requires a raw TCP or TLS listener"));
    }
    Ok(targets)
}

/// Ordered certificate sources shared by check, TCP and QUIC.
pub fn server_certificates<'a>(
    tls: &'a Map<String, Value>,
    at: &str,
) -> Result<Option<&'a [Value]>, String> {
    const FIELDS: &[&str] = &[
        "certificate",
        "certificate_path",
        "key",
        "key_path",
        "one_time_loading",
    ];
    if tls
        .get("reject_unknown_sni")
        .is_some_and(|v| !v.is_boolean())
    {
        return Err(format!("{at}: tls.reject_unknown_sni must be a boolean"));
    }
    if tls.get("reality").is_some_and(|r| r["enabled"] == true)
        && (tls.contains_key("certificates") || tls.contains_key("reject_unknown_sni"))
    {
        return Err(format!(
            "{at}: REALITY uses server_names instead of TLS certificate selection"
        ));
    }
    let Some(list) = tls.get("certificates") else {
        return Ok(None);
    };
    if FIELDS.iter().any(|name| tls.contains_key(*name))
        || tls.contains_key("certificate_provider")
        || tls.contains_key("acme")
    {
        return Err(format!(
            "{at}: tls.certificates conflicts with other certificate sources"
        ));
    }
    let entries = list
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| format!("{at}: tls.certificates must be a non-empty array"))?;
    for (i, entry) in entries.iter().enumerate() {
        let path = format!("{at}: tls.certificates[{i}]");
        let pair = entry
            .as_object()
            .ok_or_else(|| format!("{path}: expected an object"))?;
        reject_unknown_fields(pair, FIELDS, &path)?;
        if pair
            .get("one_time_loading")
            .is_some_and(|v| !v.is_boolean())
        {
            return Err(format!("{path}: one_time_loading must be a boolean"));
        }
        for (field, file) in [("certificate", "certificate_path"), ("key", "key_path")] {
            let valid = match (pair.get(field), pair.get(file)) {
                (Some(Value::String(s)), None) | (None, Some(Value::String(s))) => !s.is_empty(),
                (Some(Value::Array(lines)), None) => {
                    !lines.is_empty() && lines.iter().all(Value::is_string)
                }
                _ => false,
            };
            if !valid {
                return Err(format!("{path}: expected exactly one of {field} or {file}"));
            }
        }
    }
    Ok(Some(entries))
}

fn tls_enabled(tls: Option<&Value>) -> bool {
    tls.and_then(|t| t.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

#[derive(Clone, Debug, Default)]
pub struct SpiderX {
    pub path: String,
    pub padding: (u16, u16),
    pub concurrency: (u16, u16),
    pub times: (u16, u16),
    pub interval: (u16, u16),
    pub delay: (u16, u16),
}

/// Only the application query goes to the fallback site.
pub fn parse_spider_x(reality: &Map<String, Value>, at: &str) -> Result<SpiderX, String> {
    let invalid = || format!("{at}: invalid tls.reality.spider_x");
    let path = match reality.get("spider_x") {
        None => "/",
        Some(value) => value.as_str().ok_or_else(invalid)?,
    };
    let path = if path.is_empty() { "/" } else { path };
    if !path.starts_with('/')
        || path.starts_with("//")
        || path
            .bytes()
            .any(|b| !b.is_ascii_graphic() || matches!(b, b'#' | b'\\'))
    {
        return Err(invalid());
    }
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut spider = SpiderX {
        path: path.into(),
        ..Default::default()
    };
    let mut separator = '?';
    let mut seen = 0u8;
    for param in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        let (flag, range, max) = match key {
            "p" => (1, &mut spider.padding, 4096),
            "c" => (2, &mut spider.concurrency, 8),
            "t" => (4, &mut spider.times, 16),
            "i" => (8, &mut spider.interval, 10000),
            "r" => (16, &mut spider.delay, 10000),
            _ => {
                spider.path.push(separator);
                spider.path.push_str(param);
                separator = '&';
                continue;
            }
        };
        let (low, high) = value.split_once('-').unwrap_or((value, value));
        let low = low.parse::<u16>().map_err(|_| invalid())?;
        let high = high.parse::<u16>().map_err(|_| invalid())?;
        if seen & flag != 0 || low > high || high > max {
            return Err(invalid());
        }
        seen |= flag;
        *range = (low, high);
    }
    if spider.concurrency.1 * spider.times.1 > 64 {
        return Err(invalid());
    }
    Ok(spider)
}

pub fn parse_mldsa65_verify(
    reality: &Map<String, Value>,
    at: &str,
) -> Result<Option<Vec<u8>>, String> {
    let Some(value) = reality.get("mldsa65_verify") else {
        return Ok(None);
    };
    value
        .as_str()
        .and_then(|s| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .ok()
        })
        .filter(|key| key.len() == 1952)
        .map(Some)
        .ok_or_else(|| format!("{at}: invalid mldsa65_verify in tls.reality"))
}

#[derive(Clone, Copy, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FallbackLimit {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes_per_sec: u64,
}

pub struct ServerRealityOptions {
    pub limit_fallback_upload: FallbackLimit,
    pub limit_fallback_download: FallbackLimit,
    pub mldsa65_seed: Option<[u8; 32]>,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub server_names: Vec<String>,
    pub min_client_version: [u8; 3],
    pub max_client_version: [u8; 3],
    pub max_time_difference: std::time::Duration,
    pub handshake: Option<FallbackTarget>,
}

/// Decode once at listener creation with the same checks as the config command.
pub fn parse_server_reality(tls: &Value, at: &str) -> Result<ServerRealityOptions, String> {
    use std::time::Duration;
    let r = &tls["reality"];
    let invalid = |field: &str| format!("{at}: invalid {field} in tls.reality");
    let private_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(r["private_key"].as_str().unwrap_or_default())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| invalid("private_key"))?;
    let mldsa65_seed = r
        .get("mldsa65_seed")
        .map(|value| {
            value
                .as_str()
                .and_then(|s| {
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(s)
                        .ok()
                })
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
                .filter(|seed| *seed != private_key)
                .ok_or_else(|| invalid("mldsa65_seed"))
        })
        .transpose()?;

    let mut short_ids = Vec::new();
    if let Some(ids) = r.get("short_id") {
        let ids = ids
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(std::slice::from_ref(ids));
        if ids.is_empty() {
            return Err(invalid("short_id"));
        }
        for id in ids {
            let id = id.as_str().ok_or_else(|| invalid("short_id"))?;
            check_short_id(id).map_err(|err| format!("{at}: {err}"))?;
            let mut padded = [0; 8];
            for (index, byte) in padded.iter_mut().take(id.len() / 2).enumerate() {
                *byte = u8::from_str_radix(&id[2 * index..2 * index + 2], 16).unwrap();
            }
            short_ids.push(padded);
        }
    } else {
        short_ids.push([0; 8]);
    }

    let mut server_names = Vec::new();
    if let Some(names) = r.get("server_names") {
        let names = names
            .as_array()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid("server_names"))?;
        for name in names {
            server_names.push(
                name.as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| invalid("server_names"))?
                    .to_owned(),
            );
        }
    } else if let Some(name) = tls.get("server_name") {
        server_names.push(
            name.as_str()
                .ok_or_else(|| invalid("server_name"))?
                .to_owned(),
        );
    }

    let version = |field: &str, default| {
        let Some(value) = r.get(field) else {
            return Ok(default);
        };
        let value = value.as_str().ok_or_else(|| invalid(field))?;
        if value.is_empty() {
            return Ok(default);
        }
        let mut bytes = [0u8; 3];
        for (i, part) in value.split('.').enumerate() {
            if i >= 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid(field));
            }
            bytes[i] = part.parse().map_err(|_| invalid(field))?;
        }
        Ok(bytes)
    };
    let min_client_version = version("min_client_version", [0; 3])?;
    let max_client_version = version("max_client_version", [255; 3])?;
    if min_client_version > max_client_version {
        return Err(invalid("min_client_version"));
    }

    let max_time_difference = match r.get("max_time_difference") {
        None => Duration::from_secs(600),
        Some(Value::String(s)) if s == "0" => Duration::ZERO,
        Some(Value::String(s)) => go_duration_ns(s)
            .and_then(|ns| u64::try_from(ns).ok())
            .map(Duration::from_nanos)
            .ok_or_else(|| invalid("max_time_difference"))?,
        Some(value) => Duration::from_secs(
            value
                .as_u64()
                .ok_or_else(|| invalid("max_time_difference"))?,
        ),
    };

    let handshake = r
        .get("handshake")
        .map(|target| fallback_target(target, &format!("{at}.tls.reality.handshake")))
        .transpose()?;
    use serde::Deserialize;
    let limit = |field: &str| match r.get(field) {
        Some(value) => FallbackLimit::deserialize(value).map_err(|_| invalid(field)),
        None => Ok(FallbackLimit::default()),
    };
    Ok(ServerRealityOptions {
        limit_fallback_upload: limit("limit_fallback_upload")?,
        limit_fallback_download: limit("limit_fallback_download")?,
        mldsa65_seed,
        private_key,
        short_ids,
        server_names,
        min_client_version,
        max_client_version,
        max_time_difference,
        handshake,
    })
}

fn check_short_id(short_id: &str) -> Result<(), String> {
    // reference checks the length cap before hex.Decode (SPEC 090).
    if short_id.len() > 16 {
        return Err("invalid short_id".to_string());
    }
    if !short_id.len().is_multiple_of(2) {
        return Err("decode short_id: encoding/hex: odd length hex string".to_string());
    }
    if !short_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("decode short_id: encoding/hex: invalid byte".to_string());
    }
    Ok(())
}
