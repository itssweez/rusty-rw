//! Remnawave is the configuration boundary for the node. Listener options and
//! credentials are consumed in place; no second configuration file is built.
mod inbound;
pub(crate) mod outbound;
pub(crate) mod stream;
#[cfg(target_os = "linux")]
mod transfer;

use anyhow::{Context, Result, ensure};
pub(crate) use inbound::clients;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::io::{BufReader, Read};
use std::path::Path;

pub(crate) fn fields<'a>(
    value: &'a Value,
    allowed: &[&str],
    at: &str,
) -> Result<&'a Map<String, Value>> {
    let map = value
        .as_object()
        .with_context(|| format!("{at}: expected an object"))?;
    if let Some(key) = map.keys().find(|k| !allowed.contains(&k.as_str())) {
        if key.len() <= 48 && key.bytes().all(|c| c.is_ascii_alphabetic() || c == b'_') {
            anyhow::bail!("{at}.{key}: unsupported field");
        }
        anyhow::bail!("{at}: unsupported field");
    }
    Ok(map)
}

// Only field paths cross the management API. Library errors can contain keys,
// proxy credentials or the entire input value.
pub fn message(error: &anyhow::Error) -> String {
    let path = error
        .chain()
        .filter_map(|cause| {
            let detail = cause.to_string();
            let path = detail
                .strip_prefix("Invalid or unsupported setting at ")
                .unwrap_or(&detail)
                .split([':', ' '])
                .next()?;
            let section = path.split(['.', '[']).next()?;
            (matches!(
                section,
                "profile"
                    | "inbounds"
                    | "outbounds"
                    | "routing"
                    | "reverse"
                    | "dns"
                    | "fakeDns"
                    | "fakedns"
                    | "geodata"
                    | "observatory"
                    | "burstObservatory"
                    | "policy"
                    | "stats"
                    | "log"
                    | "node"
                    | "torrent"
            ) && path.len() <= 256
                && path
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.[]".contains(&c)))
            .then(|| path.to_owned())
        })
        .max_by_key(|s| s.len())
        .unwrap_or_else(|| "profile".to_owned())
        .replace(".users[", ".settings.clients[");
    format!("Invalid or unsupported setting at {path}")
}

pub(crate) fn torrent(value: &Value) -> Result<()> {
    fields(
        value,
        &["enabled", "rulePosition", "includeRuleTags"],
        "torrent",
    )?;
    ensure!(
        value["enabled"].is_boolean()
            && value["rulePosition"].is_u64()
            && value["includeRuleTags"]
                .as_array()
                .is_some_and(|tags| tags.iter().all(Value::is_string)),
        "torrent: invalid settings"
    );
    Ok(())
}

fn supervisor(node: &Value) -> Result<()> {
    fields(node, &["api", "torrent", "geodata"], "node")?;
    let api = &node["api"];
    fields(api, &["socket", "secret"], "node.api")?;
    let socket = api["socket"].as_str().context("node.api.socket")?;
    ensure!(
        socket
            .strip_prefix("tachyon-")
            .is_some_and(|id| { id.len() == 10 && id.bytes().all(|b| b.is_ascii_alphanumeric()) })
            && std::env::var("INTERNAL_SOCKET_PATH").ok().as_deref() != Some(socket),
        "node.api.socket: invalid control socket"
    );
    ensure!(
        api["secret"].as_str().is_some_and(|s| !s.is_empty()),
        "node.api.secret: required"
    );
    torrent(&node["torrent"])?;
    ensure!(
        node["geodata"].as_object().is_some_and(|entries| entries
            .values()
            .all(|v| v.as_str().is_some_and(|p| Path::new(p).is_absolute()))),
        "node.geodata: invalid paths"
    );
    Ok(())
}

pub fn read(reader: impl Read) -> Result<Value> {
    serde_json::from_reader(BufReader::new(reader)).context("profile: invalid JSON")
}

pub fn embedded(profile: Value, rules: Value, paths: Value) -> Result<Value> {
    torrent(&rules)?;
    let mut node = Value::Null;
    node["torrent"] = rules;
    node["geodata"] = paths;
    prepare(profile, node)
}

pub(crate) fn for_check(profile: Value) -> Result<Value> {
    prepare(
        profile,
        json!({"torrent":{"enabled":false,"includeRuleTags":[],"rulePosition":0},"geodata":{}}),
    )
}

pub fn load(path: &Path) -> Result<Value> {
    let file = std::fs::File::open(path).context("profile: cannot open file")?;
    for_check(read(file)?)
}

#[cfg(target_os = "linux")]
pub use transfer::receive;

#[cfg(not(target_os = "linux"))]
pub fn receive(_id: &str) -> Result<Value> {
    anyhow::bail!("node: managed transfers require Linux")
}

pub fn receive_profile(id: &str) -> Result<Value> {
    managed(receive(id)?)
}

pub(super) fn managed(mut data: Value) -> Result<Value> {
    fields(&data, &["profile", "node"], "node")?;
    let node = data["node"].take();
    supervisor(&node)?;
    prepare(data["profile"].take(), node)
}

fn policy(policy: &Value) -> Result<()> {
    fields(policy, &["levels", "system"], "policy")?;
    if let Some(levels) = policy.get("levels") {
        for (key, level) in levels.as_object().context("policy.levels")? {
            let id: u32 = key.parse().context("policy.levels")?;
            ensure!(id.to_string() == *key, "policy.levels: invalid level");
            let path = format!("policy.levels.{id}");
            for (name, value) in fields(
                level,
                &[
                    "statsUserUplink",
                    "statsUserDownlink",
                    "statsUserOnline",
                    "handshake",
                    "connIdle",
                    "uplinkOnly",
                    "downlinkOnly",
                    "bufferSize",
                ],
                &path,
            )? {
                match name.as_str() {
                    "bufferSize" => ensure!(
                        value.is_null() || value.as_i64().is_some_and(|n| i32::try_from(n).is_ok()),
                        "{path}.{name}: expected KiB as a signed 32-bit integer"
                    ),
                    "handshake" | "connIdle" | "uplinkOnly" | "downlinkOnly" => ensure!(
                        value.is_null() || value.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
                        "{path}.{name}: expected seconds as an unsigned 32-bit integer"
                    ),
                    _ => ensure!(value.is_boolean(), "{path}.{name}: expected boolean"),
                }
            }
        }
    }
    if let Some(system) = policy.get("system") {
        for (name, value) in fields(
            system,
            &[
                "statsInboundUplink",
                "statsInboundDownlink",
                "statsOutboundUplink",
                "statsOutboundDownlink",
            ],
            "policy.system",
        )? {
            ensure!(value.is_boolean(), "policy.system.{name}: expected boolean");
        }
    }
    Ok(())
}

fn prepare(mut root: Value, mut node: Value) -> Result<Value> {
    core_tls::install_default_provider();
    fields(
        &root,
        &[
            "log",
            "inbounds",
            "outbounds",
            "routing",
            "reverse",
            "dns",
            "fakeDns",
            "fakedns",
            "policy",
            "stats",
            "geodata",
            "observatory",
            "burstObservatory",
        ],
        "profile",
    )?;
    if let Some(value) = root.get("stats") {
        fields(value, &[], "stats")?;
    }
    if let Some(value) = root.get("policy") {
        policy(value)?;
    }
    if let Some(log) = root.get_mut("log") {
        if let Some(level) = log.as_object_mut().and_then(|m| m.remove("logLevel")) {
            ensure!(
                log.get("loglevel").is_none(),
                "log.logLevel: duplicate level"
            );
            log["loglevel"] = level;
        }
        fields(
            log,
            &["loglevel", "access", "error", "dnsLog", "maskAddress"],
            "log",
        )?;
        for key in ["access", "error"] {
            ensure!(
                log.get(key)
                    .is_none_or(|v| matches!(v.as_str(), Some("none" | "" | "/dev/null"))),
                "log.{key}: expected console, none or /dev/null"
            );
        }
        ensure!(
            log.get("dnsLog").is_none_or(Value::is_boolean),
            "log.dnsLog: expected boolean"
        );
        ensure!(
            log.get("maskAddress")
                .is_none_or(|v| v == "" || v == "half"),
            "log.maskAddress: unsupported mask"
        );
        ensure!(
            log.get("loglevel").is_none_or(|v| matches!(
                v.as_str(),
                Some("none" | "debug" | "info" | "warning" | "error")
            )),
            "log.loglevel: unsupported level"
        );
    }
    ensure!(
        root["outbounds"].as_array().is_some_and(|a| !a.is_empty()),
        "outbounds: expected nonempty array"
    );
    let entries = root["inbounds"]
        .as_array_mut()
        .context("inbounds: expected array")?;
    let mut listeners = Vec::with_capacity(entries.len());
    let mut inactive = Map::new();
    let mut tags = HashSet::with_capacity(entries.len());
    for (i, entry) in entries.iter_mut().enumerate() {
        let at = format!("inbounds[{i}]");
        let tag = entry["tag"]
            .as_str()
            .filter(|s| !s.is_empty())
            .with_context(|| format!("{at}.tag"))?
            .to_owned();
        ensure!(tags.insert(tag.clone()), "{at}.tag: duplicate");
        let mut info = json!({"tag":tag});
        if let Some(sniff) = entry.get_mut("sniffing") {
            info["sniffing"] = sniff.take();
        }
        inbound::listener(entry, &at).with_context(|| at.clone())?;
        if matches!(
            entry["type"].as_str(),
            Some("vless" | "vmess" | "trojan" | "hysteria2" | "shadowsocks" | "wireguard")
        ) {
            info["blockPrivate"] = true.into();
        }
        if let Some(name) = entry["listen_unix"].as_str() {
            ensure!(
                node["api"]["socket"].as_str() != Some(name)
                    && std::env::var("INTERNAL_SOCKET_PATH").ok().as_deref() != Some(name),
                "{at}.listen: reserved control socket"
            );
        }
        listeners.push(info);
        if crate::managed::supports_user_patches(entry)
            && entry["users"].as_array().is_some_and(Vec::is_empty)
            && !crate::managed::serves_local_reality(entry)
        {
            // Reserve no socket until the first client is admitted. User patches
            // can only reopen a listener declared by the accepted profile.
            inbound::check(entry, &at).with_context(|| at.clone())?;
            inactive.insert(tag, entry.take());
        }
    }
    entries.retain(|v| !v.is_null());
    node["listeners"] = Value::Array(listeners);
    node["inactive"] = Value::Object(inactive);
    root["_node"] = node;
    Ok(root)
}

/// Validate with the same protocol builders as run, without binding sockets.
pub fn check(root: &Value) -> Result<()> {
    let node = &root["_node"];
    let mut active = root["inbounds"].as_array().context("inbounds")?.iter();
    for (i, info) in node["listeners"]
        .as_array()
        .context("inbounds")?
        .iter()
        .enumerate()
    {
        let tag = info["tag"].as_str().context("inbounds")?;
        if node["inactive"].get(tag).is_some() {
            continue;
        }
        let entry = active.next().context("inbounds")?;
        let at = format!("inbounds[{i}]");
        inbound::check(entry, &at).with_context(|| at)?;
    }
    let inner = crate::route::Router::build_inner(root)?;
    crate::dns::DnsService::build_with_registry(root, inner.rule_sets()).context("dns")?;
    Ok(())
}
