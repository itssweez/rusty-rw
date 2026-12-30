use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::{Engine, engine::general_purpose::STANDARD};
use core_runtime::UserChange;
use serde_json::{Value, json};

pub enum Command {
    Update(Vec<UserChange>),
    DropUsers(HashSet<String>),
    DropIps(HashSet<IpAddr>),
    Whitelist(Option<Vec<IpAddr>>),
}

// Connection Drop compares individual addresses, including mapped IPv4 peers.
pub const IGNORED_IPS: [IpAddr; 5] = [
    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V4(Ipv4Addr::BROADCAST),
];

fn uuid(value: &Value) -> Option<&str> {
    let s = value.as_str()?;
    let b = s.as_bytes();
    // Match the contract's z.uuid(), including nil and max.
    (matches!(
        s,
        "00000000-0000-0000-0000-000000000000" | "ffffffff-ffff-ffff-ffff-ffffffffffff"
    ) || (b.len() == 36
        && matches!(b[14], b'1'..=b'8')
        && matches!(b[19].to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b')
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })))
    .then_some(s)
}

fn strings(value: &Value) -> Option<impl Iterator<Item = &str>> {
    let items = value.as_array()?;
    items
        .iter()
        .all(Value::is_string)
        .then(|| items.iter().filter_map(Value::as_str))
}

fn account(email: &str, id: &str, entries: &[Value], batch: Option<&Value>) -> Option<UserChange> {
    let mut inbounds = Vec::with_capacity(entries.len());
    for entry in entries {
        let tag = entry["tag"].as_str()?;
        let kind = entry["type"].as_str()?;
        if batch.is_none() && entry["username"] != email {
            return None;
        }
        let client_id = if batch.is_none() && matches!(kind, "vless" | "vmess") {
            entry["uuid"].as_str()?
        } else {
            id
        };
        let mut client = json!({"email":email,"id":client_id});
        match kind {
            "vmess" => (),
            "vless" => {
                let flow = entry["flow"].as_str()?;
                if !matches!(flow, "" | "xtls-rprx-vision") {
                    return None;
                }
                client["flow"] = Value::from(flow);
            }
            "trojan" | "hysteria" | "shadowsocks" | "shadowsocks22" => {
                let password = match batch {
                    None => entry["password"].as_str()?.to_owned(),
                    Some(user) => match kind {
                        "trojan" => user["trojanPassword"].as_str()?.to_owned(),
                        "hysteria" => id.to_owned(),
                        "shadowsocks22" => STANDARD.encode(user["ssPassword"].as_str()?),
                        _ => user["ssPassword"].as_str()?.to_owned(),
                    },
                };
                client[if kind == "hysteria" {
                    "auth"
                } else {
                    "password"
                }] = Value::String(password);
                if kind == "shadowsocks" && batch.is_none() {
                    // Xray ignores ivCheck. Cipher 0 inherits the inbound method.
                    entry["ivCheck"].as_bool()?;
                    match entry["cipherType"].as_i64()? {
                        0 => (),
                        5 => client["method"] = "aes-128-gcm".into(),
                        6 => client["method"] = "aes-256-gcm".into(),
                        7 => client["method"] = "chacha20-ietf-poly1305".into(),
                        8 => client["method"] = "xchacha20-ietf-poly1305".into(),
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
        inbounds.push((tag.to_owned(), kind.to_owned(), client));
    }
    Some(UserChange {
        username: email.to_owned(),
        inbounds,
    })
}

// Hash UUIDs are panel bookkeeping. Membership is replaced by username even
// when a password changed without a change to the panel's UUID hash.
pub fn update(path: &str, mut data: Value) -> Result<Command, &'static str> {
    let hash = &data["hashData"];
    let changes = match path {
        "/node/handler/add-user" => {
            let id = uuid(&hash["vlessUuid"]).ok_or("hashData")?;
            if let Some(previous) = hash.get("prevVlessUuid") {
                uuid(previous).ok_or("hashData")?;
            }
            let items = data["data"].as_array().ok_or("data")?;
            let email = items
                .first()
                .and_then(|i| i["username"].as_str())
                .ok_or("data")?;
            vec![account(email, id, items, None).ok_or("data")?]
        }
        "/node/handler/remove-user" => {
            uuid(&hash["vlessUuid"]).ok_or("hashData")?;
            vec![UserChange {
                username: data["username"].as_str().ok_or("username")?.to_owned(),
                inbounds: vec![],
            }]
        }
        "/node/handler/add-users" | "/node/handler/remove-users" => {
            let adding = path == "/node/handler/add-users";
            if adding {
                let _ = strings(&data["affectedInboundTags"]).ok_or("affectedInboundTags")?;
            }
            let Value::Array(users) = data.get_mut("users").ok_or("users")?.take() else {
                return Err("users");
            };
            let mut changes = Vec::with_capacity(users.len());
            for item in users {
                let user = if adding { &item["userData"] } else { &item };
                let email = user["userId"].as_str().ok_or("users")?;
                uuid(&user["hashUuid"]).ok_or("users")?;
                if adding {
                    let id = uuid(&user["vlessUuid"]).ok_or("users")?;
                    user["trojanPassword"].as_str().ok_or("users")?;
                    user["ssPassword"].as_str().ok_or("users")?;
                    let entries = item["inboundData"].as_array().ok_or("users")?;
                    changes.push(account(email, id, entries, Some(user)).ok_or("users")?);
                } else {
                    changes.push(UserChange {
                        username: email.to_owned(),
                        inbounds: vec![],
                    });
                }
            }
            changes
        }
        _ => return Err("path"),
    };
    Ok(Command::Update(changes))
}

fn canonical(ip: &str) -> Option<IpAddr> {
    Some(ip.parse::<IpAddr>().ok()?.to_canonical())
}

pub fn drop_connections(data: &Value, by_ip: bool) -> Option<Command> {
    let field = if by_ip { "ips" } else { "userIds" };
    let items = strings(&data[field])?;
    data[field].as_array()?.first()?;
    Some(if by_ip {
        Command::DropIps(items.filter_map(canonical).collect())
    } else {
        Command::DropUsers(items.map(str::to_owned).collect())
    })
}

pub fn whitelist(plugin: &Value) -> Option<Command> {
    if plugin.is_null() {
        return Some(Command::Whitelist(None));
    }
    uuid(&plugin["uuid"])?;
    plugin["name"].as_str()?;
    let config = plugin["config"].as_object()?;
    // Never acknowledge another enabled plugin before its implementation.
    if config
        .iter()
        .any(|(key, value)| key != "connectionDrop" && value["enabled"] == true)
    {
        return None;
    }
    let mut ips = IGNORED_IPS.to_vec();
    if let Some(drop) = config.get("connectionDrop") {
        let enabled = drop["enabled"].as_bool()?;
        let mut lists = HashMap::new();
        if let Some(shared) = config.get("sharedLists") {
            for list in shared.as_array()? {
                if list["type"] == "ipList" {
                    lists.insert(list["name"].as_str()?, &list["items"]);
                }
            }
        }
        for item in strings(&drop["whitelistIps"])? {
            if item.starts_with("ext:") {
                if let Some(items) = lists.remove(item) {
                    // As in the node, shared CIDRs do not match individual peers.
                    ips.extend(strings(items)?.filter_map(canonical));
                }
            } else {
                ips.push(canonical(item)?);
            }
        }
        if !enabled {
            ips.truncate(IGNORED_IPS.len());
        }
    }
    Some(Command::Whitelist(Some(ips)))
}
