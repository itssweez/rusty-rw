use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use super::{Options, destination, fields, text};

pub(super) fn apply(stream: &Value, opt: &mut Options, inbound: bool, at: &str) -> Result<()> {
    let mut tls = match (
        stream.get("security"),
        stream.get("tlsSettings"),
        stream.get("realitySettings"),
    ) {
        (None, None, None) => return Ok(()),
        (Some(mode), None, None) if mode == "none" => return Ok(()),
        (Some(mode), settings, None) if mode == "tls" => match settings {
            Some(settings) => ordinary(settings, inbound, &format!("{at}.tlsSettings"))?,
            None if !inbound => json!({"enabled":true}),
            None => bail!("{at}.tlsSettings: missing server certificates"),
        },
        (Some(mode), None, Some(settings)) if mode == "reality" => {
            let at = &format!("{at}.realitySettings");
            ensure!(
                settings.get("show").is_none_or(|v| v == false),
                "{at}.show: unsupported"
            );
            if let Some(key) = settings.get("mldsa65Verify")
                && key != ""
            {
                ensure!(
                    URL_SAFE_NO_PAD
                        .decode(text(key, at)?)
                        .is_ok_and(|bytes| bytes.len() == 1952),
                    "{at}.mldsa65Verify: invalid key"
                );
            }
            if inbound {
                server_reality(settings, at)?
            } else {
                client_reality(settings, at)?
            }
        }
        _ => bail!("{at}.security: incompatible TLS or REALITY settings"),
    };
    let network = super::network(stream);
    ensure!(
        network != "hysteria" || tls.get("max_version").is_none_or(|v| v == "1.3"),
        "{at}.tlsSettings.maxVersion: Hysteria 2 requires TLS 1.3"
    );
    if tls["utls"]["fingerprint"] == "hellogolang"
        && matches!(network, "ws" | "websocket" | "httpupgrade")
        && tls["alpn"].as_array().is_none_or(Vec::is_empty)
    {
        tls["alpn"] = json!(["http/1.1"]);
    }
    core_config::validate::validate_tls_resumption(&tls, at, inbound)
        .map_err(anyhow::Error::msg)?;
    opt.insert("tls".into(), tls);
    Ok(())
}

fn certificates(value: &Value, at: &str) -> Result<Value> {
    let list = value
        .as_array()
        .filter(|v| !v.is_empty())
        .with_context(|| format!("{at}.certificates: expected at least one pair"))?;
    let mut pairs = Vec::with_capacity(list.len());
    for (i, pair) in list.iter().enumerate() {
        let path = &format!("{at}.certificates[{i}]");
        fields(
            pair,
            &[
                "certificate",
                "key",
                "certificateFile",
                "keyFile",
                "usage",
                "oneTimeLoading",
                "ocspStapling",
            ],
            path,
        )?;
        ensure!(
            pair.get("usage").is_none_or(|v| v == "encipherment"),
            "{path}.usage: unsupported usage"
        );
        let mut options = json!({});
        for (pem, file, target) in [
            ("certificate", "certificateFile", "certificate_path"),
            ("key", "keyFile", "key_path"),
        ] {
            match (pair.get(pem), pair.get(file)) {
                (Some(v), None)
                    if v.as_str().is_some_and(|s| !s.is_empty())
                        || v.as_array()
                            .is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_string)) =>
                {
                    options[pem] = v.clone()
                }
                (None, Some(v)) => options[target] = text(v, path)?.into(),
                _ => bail!("{path}: expected one {pem} source"),
            }
        }
        let fixed = pair
            .get("oneTimeLoading")
            .map_or(Some(false), Value::as_bool)
            .with_context(|| format!("{path}.oneTimeLoading: expected a boolean"))?;
        let ocsp = pair
            .get("ocspStapling")
            .map_or(Some(0), Value::as_u64)
            .with_context(|| format!("{path}.ocspStapling: expected unsigned seconds"))?;
        // Xray disables the OCSP ticker for inline and one-time certificates.
        if options.get("certificate_path").is_some() || options.get("key_path").is_some() {
            if fixed {
                options["one_time_loading"] = true.into();
            } else {
                ensure!(
                    ocsp == 0,
                    "{path}.ocspStapling: active OCSP refresh is unsupported"
                );
            }
        }
        pairs.push(options);
    }
    Ok(Value::Array(pairs))
}

// Xray 26.11.9 validates these TLS names on listeners. The panel can use them
// in subscriptions, but the server never constructs a client handshake.
fn server_metadata(name: &str) -> bool {
    matches!(
        name,
        "unsafe"
            | "randomizednoalpn"
            | "hellorandomized"
            | "hellorandomizedalpn"
            | "hellorandomizednoalpn"
            | "hellofirefox_55"
            | "hellofirefox_56"
            | "hellofirefox_63"
            | "hellofirefox_65"
            | "hellofirefox_99"
            | "hellofirefox_102"
            | "hellofirefox_105"
            | "hellofirefox_120"
            | "hellofirefox_148"
            | "hellochrome_58"
            | "hellochrome_62"
            | "hellochrome_70"
            | "hellochrome_72"
            | "hellochrome_83"
            | "hellochrome_87"
            | "hellochrome_96"
            | "hellochrome_100"
            | "hellochrome_102"
            | "hellochrome_106_shuffle"
            | "hellochrome_120"
            | "hellochrome_131"
            | "hellochrome_133"
            | "hellochrome_155"
            | "hellochrome_100_psk"
            | "hellochrome_112_psk_shuf"
            | "hellochrome_114_padding_psk_shuf"
            | "hellochrome_115_pq"
            | "hellochrome_115_pq_psk"
            | "hellochrome_120_pq"
            | "helloios_11_1"
            | "helloios_12_1"
            | "helloios_13"
            | "helloios_14"
            | "helloedge_85"
            | "helloedge_106"
            | "hellosafari_16_0"
            | "hellosafari_26_3"
            | "hello360_7_5"
            | "hello360_11_0"
            | "helloqq_11_1"
    )
}

fn fingerprint(value: &Value, inbound: bool, at: &str) -> Result<Option<&'static str>> {
    let name = value
        .as_str()
        .with_context(|| format!("{at}.fingerprint: expected a string"))?;
    let canonical = match name.to_ascii_lowercase().as_str() {
        "" => return Ok(None),
        "chrome" | "hellochrome_auto" => "chrome",
        "firefox" | "hellofirefox_auto" => "firefox",
        "safari" | "hellosafari_auto" => "safari",
        "ios" | "helloios_auto" => "ios",
        "android" | "helloandroid_11_okhttp" => "android",
        "hellogolang" => "hellogolang",
        "edge" | "helloedge_auto" => "edge",
        "360" | "hello360_auto" => "360",
        "qq" | "helloqq_auto" => "qq",
        "random" => "random",
        "randomized" => "randomized",
        name if inbound && server_metadata(name) => return Ok(None),
        name if !inbound => core_tls::fingerprints::NAMES
            .iter()
            .copied()
            .find(|&n| n == name)
            .with_context(|| format!("{at}.fingerprint: unsupported client fingerprint"))?,
        _ => bail!("{at}.fingerprint: unknown fingerprint"),
    };
    Ok((!inbound).then_some(canonical))
}

fn ordinary(settings: &Value, inbound: bool, at: &str) -> Result<Value> {
    let mut tls = json!({"enabled":true});
    for (name, v) in settings
        .as_object()
        .with_context(|| format!("{at}: expected an object"))?
    {
        let field = match name.as_str() {
            "serverName" if v.is_string() => {
                if v == "" {
                    continue;
                }
                text(v, at)?;
                "server_name"
            }
            "alpn" if v.is_string() => {
                let protocols = text(v, at)?.split(',').collect::<Vec<_>>();
                ensure!(
                    protocols.iter().all(|p| !p.is_empty() && p.len() <= 255),
                    "{at}.alpn: invalid protocol"
                );
                tls["alpn"] = protocols.into();
                continue;
            }
            "alpn" | "curvePreferences"
                if v.as_array().is_some_and(|l| {
                    l.iter()
                        .all(|s| s.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 255))
                }) =>
            {
                if name == "alpn" {
                    "alpn"
                } else {
                    "curve_preferences"
                }
            }
            "minVersion" | "maxVersion" if v == "" => continue,
            "minVersion" | "maxVersion"
                if matches!(v.as_str(), Some("1.0" | "1.1" | "1.2" | "1.3")) =>
            {
                if name == "minVersion" {
                    "min_version"
                } else {
                    "max_version"
                }
            }
            "cipherSuites" => {
                tls["cipher_suites"] = text(v, at)?
                    .split(':')
                    .map(Value::from)
                    .collect::<Vec<_>>()
                    .into();
                continue;
            }
            "enableSessionResumption" if v.is_boolean() => "enable_session_resumption",
            "rejectUnknownSni" if inbound && v.is_boolean() => "reject_unknown_sni",
            // The panel publishes echConfigList to clients. Only the server keys open the hello.
            "echConfigList" if inbound && v.is_string() => continue,
            "echServerKeys" if inbound && v == "" => continue,
            "echServerKeys" if inbound && v.is_string() => "ech_server_keys",
            "certificates" if inbound => {
                tls["certificates"] = certificates(v, at)?;
                continue;
            }
            "allowInsecure" if !inbound && v.is_boolean() => "insecure",
            "verifyPeerCertByName" if !inbound => {
                if v == "" {
                    continue;
                }
                text(v, at)?;
                ensure!(
                    settings["allowInsecure"] != true,
                    "{at}.verifyPeerCertByName: cannot disable certificate verification"
                );
                "verify_peer_cert_by_name"
            }
            "pinnedPeerCertSha256" if !inbound => {
                let mut pins = Vec::new();
                for pin in text(v, at)?.split(',') {
                    let pin = pin.trim().replace(':', "");
                    ensure!(!pin.is_empty(), "{at}.pinnedPeerCertSha256: empty pin");
                    pins.push(Value::String(pin));
                }
                tls["certificate_sha256"] = Value::Array(pins);
                continue;
            }
            "fingerprint" => {
                if let Some(name) = fingerprint(v, inbound, at)? {
                    tls["utls"] = json!({"enabled":true,"fingerprint":name});
                }
                continue;
            }
            _ => bail!("{at}: unsupported or invalid TLS setting"),
        };
        tls[field] = v.clone();
    }
    ensure!(
        !inbound || tls.get("certificates").is_some(),
        "{at}.certificates: missing server certificates"
    );
    if let (Some(min), Some(max)) = (tls["min_version"].as_str(), tls["max_version"].as_str()) {
        ensure!(min <= max, "{at}: invalid version range");
    }
    if !inbound {
        // Intersect the requested range with the client's TLS 1.2 floor.
        ensure!(
            !matches!(tls["max_version"].as_str(), Some("1.0" | "1.1")),
            "{at}.maxVersion: TLS clients require TLS 1.2 or newer"
        );
        if matches!(tls["min_version"].as_str(), Some("1.0" | "1.1")) {
            tls["min_version"] = "1.2".into();
        }
    }
    Ok(tls)
}

fn server_reality(settings: &Value, at: &str) -> Result<Value> {
    fields(
        settings,
        &[
            "show",
            "target",
            "dest",
            "xver",
            "serverNames",
            "privateKey",
            "shortIds",
            "minClientVer",
            "maxClientVer",
            "maxTimeDiff",
            "mldsa65Seed",
            "limitFallbackUpload",
            "limitFallbackDownload",
            "mldsa65Verify",
            "publicKey",
            "fingerprint",
            "spiderX",
        ],
        at,
    )?;
    for key in ["publicKey", "fingerprint", "spiderX"] {
        ensure!(
            settings.get(key).is_none_or(Value::is_string),
            "{at}.{key}: expected a string"
        );
    }
    let raw = settings
        .get("target")
        .or_else(|| settings.get("dest"))
        .with_context(|| format!("{at}.target: missing"))?;
    let mut target = destination(raw, at)?;
    if let Some(dest) = settings.get("dest") {
        ensure!(
            destination(dest, at)? == target,
            "{at}: conflicting REALITY targets"
        );
    }
    if let Some(xver) = settings.get("xver") {
        ensure!(
            matches!(xver.as_u64(), Some(0..=2)),
            "{at}.xver: invalid version"
        );
        if xver != 0 {
            target["xver"] = xver.clone();
        }
    }
    let ms = settings
        .get("maxTimeDiff")
        .map_or(Some(0), Value::as_u64)
        .with_context(|| format!("{at}.maxTimeDiff: expected milliseconds"))?;
    ensure!(
        settings["shortIds"].is_array(),
        "{at}.shortIds: expected an array"
    );
    let mut reality = json!({
        "enabled":true, "handshake":target, "server_names":settings["serverNames"],
        "private_key":settings["privateKey"], "short_id":settings["shortIds"], "max_time_difference":format!("{ms}ms")
    });
    for (name, field) in [
        ("minClientVer", "min_client_version"),
        ("maxClientVer", "max_client_version"),
        ("mldsa65Seed", "mldsa65_seed"),
    ] {
        if let Some(v) = settings.get(name)
            && v != ""
        {
            reality[field] = v.clone();
        }
    }
    for (name, field) in [
        ("limitFallbackUpload", "limit_fallback_upload"),
        ("limitFallbackDownload", "limit_fallback_download"),
    ] {
        if let Some(limit) = settings.get(name) {
            fields(
                limit,
                &["afterBytes", "bytesPerSec", "burstBytesPerSec"],
                at,
            )?;
            for (key, out) in [
                ("afterBytes", "after_bytes"),
                ("bytesPerSec", "bytes_per_sec"),
                ("burstBytesPerSec", "burst_bytes_per_sec"),
            ] {
                let n = limit
                    .get(key)
                    .map_or(Some(0), Value::as_u64)
                    .with_context(|| format!("{at}.{name}.{key}: invalid limit"))?;
                reality[field][out] = n.into();
            }
        }
    }
    let tls = json!({"enabled":true,"server_name":settings["serverNames"][0],"reality":reality});
    core_config::validate::parse_server_reality(&tls, at)
        .map_err(|_| anyhow::anyhow!("{at}: invalid REALITY server settings"))?;
    Ok(tls)
}

fn client_reality(settings: &Value, at: &str) -> Result<Value> {
    fields(
        settings,
        &[
            "show",
            "serverName",
            "fingerprint",
            "password",
            "publicKey",
            "shortId",
            "mldsa65Verify",
            "spiderX",
        ],
        at,
    )?;
    let key = settings.get("publicKey").unwrap_or(&settings["password"]);
    ensure!(
        settings.get("password").is_none_or(|p| p == key),
        "{at}: conflicting REALITY keys"
    );
    let key = text(key, at)?;
    ensure!(
        crate::tls_client::parse_reality_key(key).is_ok(),
        "{at}.publicKey: invalid key"
    );
    let fingerprint = match settings.get("fingerprint") {
        None => "chrome",
        Some(v) => fingerprint(v, false, at)?.unwrap_or("chrome"),
    };
    ensure!(
        fingerprint != "hellogolang",
        "{at}.fingerprint: HelloGolang is unsupported in REALITY"
    );
    let mut reality = json!({"enabled":true,"public_key":key});
    if let Some(id) = settings.get("shortId") {
        ensure!(
            id.as_str().is_some_and(|s| s.len() <= 16
                && s.len() % 2 == 0
                && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "{at}.shortId: invalid short id"
        );
        reality["short_id"] = id.clone();
    }
    if let Some(verify) = settings.get("mldsa65Verify")
        && verify != ""
    {
        reality["mldsa65_verify"] = verify.clone();
    }
    if let Some(path) = settings.get("spiderX") {
        reality["spider_x"] = path.clone();
        core_config::validate::parse_spider_x(reality.as_object().unwrap(), at)
            .map_err(anyhow::Error::msg)?;
    }
    let mut tls =
        json!({"enabled":true,"utls":{"enabled":true,"fingerprint":fingerprint},"reality":reality});
    if let Some(server) = settings.get("serverName")
        && server != ""
    {
        tls["server_name"] = text(server, at)?.into();
    }
    Ok(tls)
}
