//! FPTN token outbounds: parse `fptn:`/`fptnb:` subscription tokens and
//! expand a token outbound into per-server outbounds plus a urltest group —
//! the same node set a subscription loader would produce.

use std::collections::HashSet;
#[cfg(feature = "brotli")]
use std::io::Read as _;

use base64::Engine as _;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::validate::DIALER_OUT_FIELDS;

/// One `servers[]` entry of a decoded FPTN token.
#[derive(Debug, Serialize)]
pub struct FptnServer {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub md5_fingerprint: String,
}

/// Decoded FPTN token payload. `censored_zone_servers` follows the official
/// client: accepted in the token and ignored.
///
/// Serialized by `tachyon-core fptn decode`, which the ucode backend calls for
/// `fptnb:` tokens — ucode has no brotli.
#[derive(Debug, Serialize)]
pub struct FptnToken {
    pub service_name: String,
    pub username: String,
    pub password: String,
    pub servers: Vec<FptnServer>,
}

fn want_string(value: Option<&Value>, ctx: &str) -> Result<String, String> {
    match value {
        Some(Value::String(s)) => Ok(s.clone()),
        None | Some(Value::Null) => Err(format!("missing {ctx}")),
        Some(_) => Err(format!("{ctx}: must be a string")),
    }
}

fn decode_token(token: &str) -> Result<Vec<u8>, String> {
    let trimmed = token.trim();
    let (body, compressed) = if let Some(body) = trimmed.strip_prefix("fptnb:") {
        (body, true)
    } else if let Some(body) = trimmed.strip_prefix("fptnb//") {
        (body, true)
    } else if let Some(body) = trimmed.strip_prefix("fptn://") {
        (body, false)
    } else if let Some(body) = trimmed.strip_prefix("fptn:") {
        (body, false)
    } else {
        return Err("unsupported token prefix (expected fptn: or fptnb:)".to_string());
    };
    let cleaned: String = body
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .collect();
    if cleaned.is_empty() {
        return Err("missing token body".to_string());
    }
    let rem = cleaned.len() % 4;
    if rem == 1 {
        return Err("invalid base64 length".to_string());
    }
    let mut padded = cleaned;
    if rem != 0 {
        padded.push_str(&"=".repeat(4 - rem));
    }
    #[allow(unused_mut)]
    let mut bytes = base64::engine::general_purpose::STANDARD
        .decode(padded)
        .map_err(|e| format!("invalid base64: {e}"))?;
    if compressed {
        #[cfg(feature = "brotli")]
        {
            let mut out = Vec::new();
            brotli::Decompressor::new(std::io::Cursor::new(bytes.as_slice()), 4096)
                .read_to_end(&mut out)
                .map_err(|e| format!("brotli decompress failed: {e}"))?;
            bytes = out;
        }
        #[cfg(not(feature = "brotli"))]
        {
            return Err("fptnb: brotli compressed tokens not supported in lite build".to_string());
        }
    }
    Ok(bytes)
}

/// Decodes an `fptn:` (base64 JSON) or `fptnb:` (brotli + base64 JSON)
/// subscription token. Errors are bare; callers add their own context.
pub fn parse_token(token: &str) -> Result<FptnToken, String> {
    let bytes = decode_token(token)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "token payload must be a JSON object".to_string())?;
    match obj.get("version") {
        None | Some(Value::Null) | Some(Value::Number(_)) => {}
        Some(_) => return Err("version: must be an integer".to_string()),
    }
    let service_name = match obj.get("service_name") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err("service_name: must be a string".to_string()),
    };
    let username = want_string(obj.get("username"), "username")?;
    if username.is_empty() {
        return Err("username: must not be empty".to_string());
    }
    let password = want_string(obj.get("password"), "password")?;
    if password.is_empty() {
        return Err("password: must not be empty".to_string());
    }
    let list = match obj.get("servers") {
        Some(Value::Array(list)) => list,
        Some(Value::Null) | None => return Err("missing servers".to_string()),
        Some(_) => return Err("servers: must be an array".to_string()),
    };
    if list.is_empty() {
        return Err("servers: server list is empty".to_string());
    }
    let mut servers = Vec::with_capacity(list.len());
    let mut names = HashSet::new();
    for (i, entry) in list.iter().enumerate() {
        let ctx = format!("servers[{i}]");
        let item = entry
            .as_object()
            .ok_or_else(|| format!("{ctx}: must be an object"))?;
        let name = want_string(item.get("name"), &format!("{ctx}.name"))?;
        if name.is_empty() {
            return Err(format!("{ctx}.name: must not be empty"));
        }
        let host = want_string(item.get("host"), &format!("{ctx}.host"))?;
        if host.is_empty() {
            return Err(format!("{ctx}.host: must not be empty"));
        }
        let port = match item.get("port") {
            Some(Value::Number(n)) => match n.as_u64() {
                Some(p) if p >= 1 && p <= u64::from(u16::MAX) => p as u16,
                Some(_) => return Err(format!("{ctx}.port: out of range (1-65535)")),
                None => return Err(format!("{ctx}.port: must be an integer")),
            },
            Some(Value::Null) | None => return Err(format!("missing {ctx}.port")),
            Some(_) => return Err(format!("{ctx}.port: must be an integer")),
        };
        let md5_fingerprint = match item.get("md5_fingerprint") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(fp)) => {
                if !fp.is_empty() && !(fp.len() == 32 && fp.chars().all(|c| c.is_ascii_hexdigit()))
                {
                    return Err(format!("{ctx}.md5_fingerprint: expected 32 hex characters"));
                }
                fp.clone()
            }
            Some(_) => return Err(format!("{ctx}.md5_fingerprint: must be a string")),
        };
        if !names.insert(name.clone()) {
            return Err(format!("duplicate server name: {name}"));
        }
        servers.push(FptnServer {
            name,
            host,
            port,
            md5_fingerprint,
        });
    }
    Ok(FptnToken {
        service_name,
        username,
        password,
        servers,
    })
}

fn is_token_outbound(entry: &Value) -> bool {
    entry.get("type").and_then(Value::as_str) == Some("fptn") && entry.get("token").is_some()
}

/// Replaces every `{"type":"fptn","token":…}` outbound with one outbound per
/// token server (tag `<tag>/<name>`, dial fields carried over), a `urltest`
/// group over them tagged `<tag>-urltest`, and a `selector` that keeps the
/// original tag with `default` pointing at that group.
///
/// The section tag has to end up a selector: the Clash API rejects a group
/// switch against a urltest group ("Must be a Selector"), which is what the
/// LuCI dashboard sends for a section tag. Returns `Ok(None)` when the config
/// has no token outbounds.
pub fn expand(root: &Value) -> Result<Option<Value>, String> {
    let Some(root_obj) = root.as_object() else {
        return Ok(None);
    };
    let Some(outbounds) = root_obj.get("outbounds").and_then(Value::as_array) else {
        return Ok(None);
    };
    if !outbounds.iter().any(is_token_outbound) {
        return Ok(None);
    }
    let mut expanded: Vec<Value> = Vec::with_capacity(outbounds.len());
    for (i, entry) in outbounds.iter().enumerate() {
        if !is_token_outbound(entry) {
            expanded.push(entry.clone());
            continue;
        }
        let at = format!("outbounds[{i}]");
        let obj = entry.as_object().expect("token outbound is an object");
        let tag = match obj.get("tag") {
            None | Some(Value::Null) => "",
            Some(Value::String(s)) => s.as_str(),
            Some(_) => {
                return Err(format!(
                    "{at}.tag: json: cannot unmarshal into Go field of type string"
                ));
            }
        };
        let token = match obj.get("token") {
            Some(Value::String(s)) if !s.is_empty() => s.as_str(),
            Some(Value::String(_)) | None | Some(Value::Null) => {
                return Err(format!("{at}: missing token"));
            }
            Some(_) => return Err(format!("{at}.token: must be a string")),
        };
        let parsed = parse_token(token).map_err(|e| format!("{at}: fptn token: {e}"))?;
        let prefix = if tag.is_empty() { "fptn" } else { tag };
        let mut members = Vec::with_capacity(parsed.servers.len());
        for server in &parsed.servers {
            let member_tag = format!("{prefix}/{}", server.name);
            let mut outbound = Map::new();
            outbound.insert("type".into(), json!("fptn"));
            outbound.insert("tag".into(), json!(member_tag));
            outbound.insert("server".into(), json!(server.host));
            outbound.insert("server_port".into(), json!(server.port));
            outbound.insert("username".into(), json!(parsed.username));
            outbound.insert("password".into(), json!(parsed.password));
            if !server.md5_fingerprint.is_empty() {
                outbound.insert("md5_fingerprint".into(), json!(server.md5_fingerprint));
            }
            for key in DIALER_OUT_FIELDS {
                if let Some(value) = obj.get(*key) {
                    outbound.insert((*key).to_string(), value.clone());
                }
            }
            // Per-server knobs set once on the token outbound apply to every
            // expanded member.
            for key in ["obfuscation", "sni", "mtu", "network_list"] {
                if let Some(value) = obj.get(key) {
                    outbound.insert(key.to_string(), value.clone());
                }
            }
            members.push(Value::String(member_tag));
            expanded.push(Value::Object(outbound));
        }
        let urltest_tag = format!("{prefix}-urltest");
        let mut urltest = Map::new();
        urltest.insert("type".into(), json!("urltest"));
        urltest.insert("tag".into(), json!(urltest_tag));
        urltest.insert("outbounds".into(), Value::Array(members.clone()));
        expanded.push(Value::Object(urltest));

        let mut selector_outbounds = vec![Value::String(urltest_tag.clone())];
        selector_outbounds.extend(members);
        let mut selector = Map::new();
        selector.insert("type".into(), json!("selector"));
        selector.insert("tag".into(), json!(tag));
        selector.insert("default".into(), json!(urltest_tag));
        selector.insert("outbounds".into(), Value::Array(selector_outbounds));
        expanded.push(Value::Object(selector));
    }
    let mut result = root_obj.clone();
    result.insert("outbounds".into(), Value::Array(expanded));
    Ok(Some(Value::Object(result)))
}
