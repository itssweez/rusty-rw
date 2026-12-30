use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use super::{Options, fields, network, socket, text, tls};

pub(super) fn read(stream: &Value, inbound: bool, download: bool, at: &str) -> Result<Value> {
    let tls = &stream["tlsSettings"];
    if let Some(alpn) = tls["alpn"].as_array() {
        ensure!(
            alpn.iter()
                .all(|v| matches!(v.as_str(), Some("h3" | "h2" | "http/1.1"))),
            "{at}.tlsSettings.alpn: invalid XHTTP protocol"
        );
        if alpn.len() == 1 && alpn[0] == "h3" {
            ensure!(
                tls.get("maxVersion").is_none_or(|v| v == "" || v == "1.3"),
                "{at}: XHTTP HTTP/3 requires TLS 1.3"
            );
            ensure!(
                stream["sockopt"]["acceptProxyProtocol"] != true,
                "{at}: HTTP/3 cannot accept TCP PROXY protocol"
            );
        }
    }
    let mut transport = json!({"type":"xhttp"});
    let settings = match (stream.get("xhttpSettings"), stream.get("splithttpSettings")) {
        (Some(v), None) | (None, Some(v)) => v,
        (None, None) => return Ok(transport),
        _ => bail!("{at}: conflicting XHTTP transports"),
    };
    let at = &format!("{at}.xhttpSettings");
    let settings = settings
        .as_object()
        .with_context(|| format!("{at}: expected an object"))?;
    let parsed;
    let extra = match settings.get("extra") {
        Some(Value::String(raw)) => {
            parsed = serde_json::from_str::<Value>(raw)
                .map_err(|_| anyhow::anyhow!("{at}.extra: invalid JSON"))?;
            Some(&parsed)
        }
        other => other,
    };
    let extra = extra
        .map(|v| {
            v.as_object()
                .with_context(|| format!("{at}.extra: expected an object"))
        })
        .transpose()?;
    for (name, v) in settings {
        match name.as_str() {
            "extra" => {}
            "host" | "path" if v.as_str().is_some_and(|s| !s.contains(['\n', '\r', '\0'])) => {
                transport[name] = v.clone()
            }
            "mode"
                if matches!(
                    v.as_str(),
                    Some("" | "auto" | "packet-up" | "stream-up" | "stream-one")
                ) =>
            {
                transport["mode"] = v.clone()
            }
            "headers" => headers(v, &mut transport, at)?,
            _ if extra.is_some() => bail!("{at}: cannot mix inline options with extra"),
            _ => option(name, v, &mut transport, inbound || download, at)?,
        }
    }
    if let Some(extra) = extra {
        for (name, v) in extra {
            if name == "headers" {
                ensure!(
                    transport.get("headers").is_none(),
                    "{at}: duplicate headers"
                );
                headers(v, &mut transport, at)?;
            } else {
                option(name, v, &mut transport, inbound || download, at)?;
            }
        }
    }
    ensure!(
        transport["mode"] != "stream-one" || transport.get("download_settings").is_none(),
        "{at}.downloadSettings: requires a split upload"
    );
    ensure!(
        transport["mode"] == "packet-up"
            || (transport["uplink_http_method"] != "GET"
                && !matches!(
                    transport["uplink_data_placement"].as_str(),
                    Some("cookie" | "header")
                )),
        "{at}: this upload requires packet-up"
    );
    Ok(transport)
}

fn headers(v: &Value, t: &mut Value, at: &str) -> Result<()> {
    for (key, value) in v
        .as_object()
        .with_context(|| format!("{at}.headers: expected an object"))?
    {
        super::transport_header(key, at)?;
        ensure!(
            !key.eq_ignore_ascii_case("host")
                && value
                    .as_str()
                    .is_some_and(|s| http::HeaderValue::try_from(s).is_ok()),
            "{at}.headers: invalid XHTTP header"
        );
    }
    t["headers"] = v.clone();
    Ok(())
}

fn is_range(v: &Value) -> bool {
    if let Some(n) = v.as_u64() {
        return n <= i32::MAX as u64;
    }
    let Some(s) = v.as_str() else { return false };
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    let parse = |s: &str| {
        s.parse::<u32>()
            .ok()
            .filter(|n| *n <= i32::MAX as u32 && s.bytes().all(|c| c.is_ascii_digit()))
    };
    matches!((parse(a),parse(b)),(Some(a),Some(b)) if a<=b)
}

fn xmux(v: &Value, at: &str) -> Result<Value> {
    let mut mux = Options::new();
    for (key, v) in v
        .as_object()
        .with_context(|| format!("{at}.xmux: expected an object"))?
    {
        let field = match key.as_str() {
            "maxConcurrency" => "max_concurrency",
            "maxConnections" => "max_connections",
            "cMaxReuseTimes" => "c_max_reuse_times",
            "hMaxRequestTimes" => "h_max_request_times",
            "hMaxReusableSecs" => "h_max_reusable_secs",
            "hKeepAlivePeriod" if v.is_i64() => {
                mux.insert("h_keep_alive_period".into(), v.clone());
                continue;
            }
            _ => bail!("{at}.xmux: unsupported option"),
        };
        ensure!(is_range(v), "{at}.xmux.{key}: invalid range");
        mux.insert(field.into(), v.clone());
    }
    let mux = Value::Object(mux);
    crate::outbound::transport::xmux::XmuxConfig::parse(Some(&mux), at)?;
    Ok(mux)
}

fn downlink(v: &Value, at: &str) -> Result<Value> {
    let at = &format!("{at}.downloadSettings");
    fields(
        v,
        &[
            "address",
            "port",
            "network",
            "xhttpSettings",
            "splithttpSettings",
            "sockopt",
            "security",
            "tlsSettings",
            "realitySettings",
        ],
        at,
    )?;
    ensure!(
        matches!(network(v), "xhttp" | "splithttp"),
        "{at}.network: expected XHTTP"
    );
    let address = text(&v["address"], at)?.trim();
    ensure!(
        !address.is_empty() && matches!(v["port"].as_u64(), Some(1..=65535)),
        "{at}: invalid address or port"
    );
    let mut opt = Options::new();
    opt.insert("server".into(), address.into());
    opt.insert("server_port".into(), v["port"].clone());
    if let Some(sock) = v.get("sockopt") {
        socket(sock, &mut opt, false, true, at)?;
    }
    tls::apply(v, &mut opt, false, at)?;
    opt.insert("transport".into(), read(v, false, true, at)?);
    Ok(Value::Object(opt))
}

fn option(name: &str, v: &Value, t: &mut Value, restricted: bool, at: &str) -> Result<()> {
    let field = match name {
        "xPaddingBytes" if is_range(v) => "x_padding_bytes",
        "xPaddingObfsMode" if v.is_boolean() => "x_padding_obfs_mode",
        "xPaddingKey" => "x_padding_key",
        "xPaddingHeader" => "x_padding_header",
        "xPaddingPlacement"
            if matches!(
                v.as_str(),
                Some("cookie" | "header" | "query" | "queryInHeader")
            ) =>
        {
            "x_padding_placement"
        }
        "xPaddingMethod" if matches!(v.as_str(), Some("repeat-x" | "tokenish")) => {
            "x_padding_method"
        }
        "scMaxEachPostBytes" if is_range(v) => "sc_max_each_post_bytes",
        "scMinPostsIntervalMs" if is_range(v) => "sc_min_posts_interval_ms",
        "scMaxBufferedPosts" if v.is_u64() => "sc_max_buffered_posts",
        "scStreamUpServerSecs" if is_range(v) => "sc_stream_up_server_secs",
        "serverMaxHeaderBytes" if v.as_u64().is_some_and(|n| n <= i32::MAX as u64) => {
            "server_max_header_bytes"
        }
        "noGRPCHeader" if v.is_boolean() => "no_grpc_header",
        "noSSEHeader" if v.is_boolean() => "no_sse_header",
        "sessionIDPlacement" | "sessionPlacement" | "seqPlacement"
            if matches!(v.as_str(), Some("path" | "cookie" | "query" | "header")) =>
        {
            if name == "seqPlacement" {
                "seq_placement"
            } else {
                "session_placement"
            }
        }
        "sessionKey" | "sessionIDKey" => "session_key",
        "sessionIDTable" => "session_id_table",
        "sessionIDLength" if is_range(v) => "session_id_length",
        "seqKey" => "seq_key",
        "uplinkHTTPMethod" => {
            let method = text(v, at)?;
            ensure!(
                method.bytes().all(|b| b.is_ascii_alphabetic()),
                "{at}.uplinkHTTPMethod: invalid method"
            );
            t["uplink_http_method"] = method.to_ascii_uppercase().into();
            return Ok(());
        }
        "uplinkDataPlacement"
            if matches!(v.as_str(), Some("auto" | "body" | "header" | "cookie")) =>
        {
            "uplink_data_placement"
        }
        "uplinkDataKey" => "uplink_data_key",
        "uplinkChunkSize" if is_range(v) => "uplink_chunk_size",
        "xmux" => {
            t["xmux"] = xmux(v, at)?;
            return Ok(());
        }
        "downloadSettings" if !restricted => {
            t["download_settings"] = downlink(v, at)?;
            return Ok(());
        }
        _ => bail!("{at}: unsupported or invalid XHTTP option"),
    };
    if field.ends_with("_key") || field == "x_padding_header" || field == "session_id_table" {
        text(v, at)?;
    }
    ensure!(
        t.get(field).is_none_or(|old| old == v),
        "{at}: conflicting session aliases"
    );
    t[field] = v.clone();
    Ok(())
}
