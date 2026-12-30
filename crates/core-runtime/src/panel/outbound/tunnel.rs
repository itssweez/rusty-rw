//! User-space tunnel outbounds. Reject dialer settings the tunnel would bypass.
use super::{Options, fields, peer, stream};
use crate::outbound::{masque, wireguard::WireGuard};
use crate::route::Outbound;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose};
use serde_json::{Value, json};

fn from_hex(key: &str, bytes: &mut [u8]) -> Option<()> {
    if key.len() != bytes.len() * 2 {
        return None;
    }
    for (pair, byte) in key.as_bytes().as_chunks::<2>().0.iter().zip(bytes) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        *byte = ((hi << 4) | lo) as u8;
    }
    Some(())
}

fn wg_key(v: &Value, at: &str) -> Result<Value> {
    let key = stream::text(v, at)?;
    let mut bytes = [0; 32];
    let valid = if key.len() == 64 {
        from_hex(key, &mut bytes).is_some()
    } else {
        let encoding = if key.contains(['-', '_']) {
            general_purpose::URL_SAFE_NO_PAD
        } else {
            general_purpose::STANDARD_NO_PAD
        };
        encoding.decode_slice(key.strip_suffix('=').unwrap_or(key), &mut bytes) == Ok(32)
    };
    ensure!(valid, "{at}: expected a 32-byte key");
    Ok(general_purpose::STANDARD.encode(bytes).into())
}

pub(crate) const WIREGUARD_FIELDS: &[&str] = &[
    "secretKey",
    "address",
    "peers",
    "mtu",
    "reserved",
    "noKernelTun",
    "remoteDNS",
];

pub(super) fn wireguard(entry: &Value, tag: &str, at: &str) -> Result<Outbound> {
    let settings = &entry["settings"];
    let stream = entry.get("streamSettings");
    let source = super::source_prefix(entry, at)?;
    fields(settings, WIREGUARD_FIELDS, &format!("{at}.settings"))?;
    let remote_dns = match &settings["remoteDNS"] {
        Value::Null => Vec::new(),
        Value::Array(values) => values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                v.as_str().and_then(|s| s.parse().ok()).with_context(|| {
                    format!("{at}.settings.remoteDNS[{i}]: expected an IP address")
                })
            })
            .collect::<Result<Vec<_>>>()?,
        _ => anyhow::bail!("{at}.settings.remoteDNS"),
    };
    let (mut options, reserved) = wireguard_options(settings, at, false)?;
    if let Some(stream) = stream {
        fields(
            stream,
            &["network", "security", "finalmask"],
            &format!("{at}.streamSettings"),
        )?;
        ensure!(
            matches!(stream::network(stream), "" | "raw" | "tcp")
                && stream.get("security").is_none_or(|mode| mode == "none"),
            "{at}.streamSettings: expected plain UDP"
        );
        options.insert("type".into(), "wireguard".into());
        stream::apply(stream, &mut options, false, at)?;
    }
    let mut wg = WireGuard::build(&options, at)
        .map_err(|_| anyhow::anyhow!("{at}.settings: invalid WireGuard address or peer"))?;
    if let Some((i, layer)) = stream.and_then(|s| crate::finalmask::udp_hop_layer(&s["finalmask"]))
    {
        let path = format!("{at}.streamSettings.finalmask.udp[{i}].settings");
        wg.set_udp_hop(crate::finalmask::UdpHop::parse(
            &layer["settings"],
            source,
            &path,
        )?);
    }
    wg.set_outbound(tag, reserved, source, remote_dns);
    Ok(Outbound::WireGuard(wg))
}

pub(crate) fn wireguard_inbound(settings: &Value, at: &str) -> Result<Options> {
    // Xray creates the server netstack without remote DNS and only configures
    // reserved bytes on the client bind.
    if let Some(dns) = settings.get("remoteDNS") {
        ensure!(
            dns.is_null()
                || dns
                    .as_array()
                    .is_some_and(|v| v.iter().all(Value::is_string)),
            "{at}.settings.remoteDNS"
        );
    }
    let (options, _) = wireguard_options(settings, at, true)?;
    Ok(options)
}

fn wireguard_options(settings: &Value, at: &str, inbound: bool) -> Result<(Options, [u8; 3])> {
    let at = &format!("{at}.settings");
    ensure!(
        settings.get("noKernelTun").is_none_or(Value::is_boolean),
        "{at}.noKernelTun"
    );
    let mut options = Options::new();
    options.insert(
        "private_key".into(),
        wg_key(&settings["secretKey"], &format!("{at}.secretKey"))?,
    );
    let address = match settings.get("address") {
        None => json!(["10.0.0.1", "fd59:7153:2388:b5fd::1"]),
        Some(items) => {
            ensure!(
                items.as_array().is_some_and(|a| (1..=2).contains(&a.len())),
                "{at}.address"
            );
            items.clone()
        }
    };
    options.insert("address".into(), address);
    let mtu = match settings.get("mtu") {
        None => 1420,
        Some(value) if value == 0 => 1420,
        Some(value) => value
            .as_u64()
            .filter(|n| (576..=65535).contains(n))
            .with_context(|| format!("{at}.mtu"))?,
    };
    options.insert("mtu".into(), mtu.into());
    let reserved = match settings.get("reserved") {
        Some(Value::Null) => [0; 3],
        Some(Value::String(s)) if s.is_empty() => [0; 3],
        Some(Value::String(s)) => {
            let mut bytes = [0; 3];
            ensure!(
                general_purpose::STANDARD.decode_slice(s, &mut bytes) == Ok(3),
                "{at}.reserved: expected three bytes"
            );
            bytes
        }
        Some(value) if !value.as_array().is_some_and(Vec::is_empty) => {
            serde_json::from_value::<[u8; 3]>(value.clone())
                .map_err(|_| anyhow::anyhow!("{at}.reserved: expected three bytes"))?
        }
        _ => [0; 3],
    };

    let peers = match &settings["peers"] {
        Value::Null if inbound => &[][..],
        Value::Array(peers) if inbound || !peers.is_empty() => peers.as_slice(),
        _ => anyhow::bail!("{at}.peers"),
    };
    let mut endpoints = Vec::with_capacity(peers.len());
    for (i, p) in peers.iter().enumerate() {
        let path = &format!("{at}.peers[{i}]");
        let mut item = Options::new();
        fields(
            p,
            &[
                "publicKey",
                "preSharedKey",
                "allowedIPs",
                "keepAlive",
                "email",
                "level",
                "endpoint",
            ],
            path,
        )?;
        // Xray only creates user accounts for inbound peers.
        if let Some(email) = p.get("email") {
            ensure!(email.is_string(), "{path}.email");
            if inbound {
                item.insert("email".into(), email.clone());
            }
        }
        if let Some(level) = p.get("level") {
            ensure!(
                level.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
                "{path}.level"
            );
            if inbound {
                item.insert("level".into(), level.clone());
            }
        }
        // Xray defaults a nil slice to both routes. An explicit [] owns no addresses.
        let allowed = p.get("allowedIPs").filter(|ips| !ips.is_null());
        if inbound {
            // The server learns the endpoint from authenticated datagrams.
            ensure!(
                p.get("endpoint").is_none_or(Value::is_string),
                "{path}.endpoint"
            );
            if let Some(ips) = allowed {
                ensure!(
                    ips.as_array().is_some_and(|ips| ips.iter().all(|ip| {
                        ip.as_str().is_some_and(|s| {
                            s.contains('/') && s.parse::<smoltcp::wire::IpCidr>().is_ok()
                        })
                    })),
                    "{path}.allowedIPs"
                );
            }
        } else {
            let dest = &format!("{path}.endpoint");
            let raw = stream::text(&p["endpoint"], dest)?;
            ensure!(raw.contains(':') && !raw.starts_with(['/', '@']), "{dest}");
            let mut endpoint = stream::destination(&p["endpoint"], dest)?;
            item.insert("address".into(), endpoint["server"].take());
            item.insert("port".into(), endpoint["server_port"].take());
        }
        item.insert(
            "public_key".into(),
            wg_key(&p["publicKey"], &format!("{path}.publicKey"))?,
        );
        if let Some(key) = p.get("preSharedKey").filter(|v| *v != "") {
            item.insert(
                "pre_shared_key".into(),
                wg_key(key, &format!("{path}.preSharedKey"))?,
            );
        }
        if let Some(keep) = p.get("keepAlive") {
            ensure!(
                keep.as_u64()
                    .is_some_and(|n| n <= u32::MAX as u64 && (!inbound || n <= u16::MAX as u64)),
                "{path}.keepAlive"
            );
            item.insert("persistent_keepalive_interval".into(), keep.clone());
        }
        item.insert(
            "allowed_ips".into(),
            allowed
                .cloned()
                .unwrap_or_else(|| json!(["0.0.0.0/0", "::/0"])),
        );
        endpoints.push(Value::Object(item));
    }
    let key = if inbound { "users" } else { "peers" };
    options.insert(key.into(), Value::Array(endpoints));
    Ok((options, reserved))
}

fn masque_host<'a>(value: &'a Value, at: &str) -> Result<&'a str> {
    let host = stream::text(value, at)?;
    let Some(ip) = host.strip_prefix('[') else {
        return Ok(host);
    };
    ip.strip_suffix(']')
        .filter(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
        .with_context(|| format!("{at}: invalid IPv6 address"))
}

pub(super) fn masque(settings: &Value, stream: &Value, at: &str) -> Result<Outbound> {
    let mut options = Options::new();
    let target = &format!("{at}.settings");
    fields(settings, &["address", "port"], target)?;
    peer(settings, "masque", &mut options, target)?;
    let endpoint = masque_host(&settings["address"], &format!("{target}.address"))?;
    if settings["address"] != endpoint {
        options.insert("server".into(), endpoint.into());
    }
    let at = &format!("{at}.streamSettings");
    fields(
        stream,
        &[
            "method",
            "network",
            "security",
            "tlsSettings",
            "masqueSettings",
        ],
        at,
    )?;
    ensure!(
        stream::network(stream) == "masque"
            && stream.get("network").is_none_or(|v| v == "masque")
            && stream["security"] == "tls",
        "{at}: MASQUE requires TLS"
    );
    let tls = &stream["tlsSettings"];
    let tls_at = &format!("{at}.tlsSettings");
    if stream.get("tlsSettings").is_some() {
        fields(tls, &["serverName", "alpn"], tls_at)?;
    }
    // Xray defaults to the endpoint address. IP literals carry no SNI.
    let name = tls
        .get("serverName")
        .filter(|v| *v != "")
        .map(|v| masque_host(v, &format!("{tls_at}.serverName")))
        .transpose()?
        .unwrap_or(endpoint);
    ensure!(
        core_tls::rustls::pki_types::ServerName::try_from(name).is_ok(),
        "{tls_at}.serverName"
    );
    // Xray's StringList accepts a list or comma-separated protocol names.
    let protocols: Vec<&str> = match &tls["alpn"] {
        Value::Null => Vec::new(),
        Value::String(s) => s.split(',').collect(),
        Value::Array(values) => values
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()
            .with_context(|| format!("{tls_at}.alpn"))?,
        _ => anyhow::bail!("{tls_at}.alpn"),
    };
    ensure!(
        protocols.iter().all(|p| (1..=255).contains(&p.len())
            && (protocols.len() == 1 || !p.eq_ignore_ascii_case("fromMitm"))),
        "{tls_at}.alpn"
    );
    let transport = if protocols.contains(&"h2") && !protocols.contains(&"h3") {
        "h2"
    } else {
        "h3"
    };
    options.insert("tls".into(), json!({"server_name": name}));
    options.insert("vhttp".into(), transport.into());
    let at = &format!("{at}.masqueSettings");
    let config = &stream["masqueSettings"];
    fields(config, &["warp", "host", "path"], at)?;
    let host = config
        .get("host")
        .filter(|v| *v != "")
        .map(|v| stream::text(v, at))
        .transpose()?
        .unwrap_or("cloudflareaccess.com");
    let mut path = config
        .get("path")
        .filter(|v| *v != "")
        .map(|v| stream::text(v, at))
        .transpose()?
        .unwrap_or("/");
    ensure!(
        !host.contains('@') && host.parse::<http::uri::Authority>().is_ok(),
        "{at}.host"
    );
    // Both transports validate Xray's CONNECT-IP template. Only HTTP/3 sends :path.
    let mut uri = format!("https://{host}");
    let start = uri.len();
    while let Some((literal, rest)) = path.split_once('{') {
        let (var, tail) = rest.split_once('}').with_context(|| format!("{at}.path"))?;
        uri.push_str(literal);
        uri.push_str(match var {
            "target" | "ipproto" => "*",
            "?target,ipproto" => "?target=*&ipproto=*",
            "?ipproto,target" => "?ipproto=*&target=*",
            "&target,ipproto" => "&target=*&ipproto=*",
            "&ipproto,target" => "&ipproto=*&target=*",
            _ => anyhow::bail!("{at}.path"),
        });
        path = tail;
    }
    uri.push_str(path);
    let path = &uri[start..];
    ensure!(
        path.starts_with('/')
            && !path.contains('}')
            && path.parse::<http::uri::PathAndQuery>().is_ok(),
        "{at}.path"
    );
    options.insert("uri".into(), uri.into());

    let warp = &config["warp"];
    let at = &format!("{at}.warp");
    fields(warp, &["privateKey", "publicKey", "address"], at)?;
    options.insert("private_key".into(), warp["privateKey"].clone());
    options.insert("public_key".into(), warp["publicKey"].clone());
    let addresses = warp["address"]
        .as_array()
        .filter(|items| !items.is_empty())
        .with_context(|| format!("{at}.address"))?;
    for (i, item) in addresses.iter().enumerate() {
        let addr = &format!("{at}.address[{i}]");
        let cidr = masque::parse_prefix(stream::text(item, addr)?, addr)?;
        let key = match cidr.address() {
            smoltcp::wire::IpAddress::Ipv4(_) => "ip",
            smoltcp::wire::IpAddress::Ipv6(_) => "ipv6",
        };
        ensure!(
            options.insert(key.into(), item.clone()).is_none(),
            "{addr}: duplicate family"
        );
    }
    masque::Masque::build(&options, at)
        .map(Outbound::Masque)
        .map_err(|_| anyhow::anyhow!("{at}: invalid MASQUE device"))
}
