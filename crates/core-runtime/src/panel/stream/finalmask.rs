//! Map only framing supported by the selected transport. Never drop a layer.
use super::{Options, fields};
use crate::finalmask::MaskTransport;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

pub(super) fn apply(
    stream: &Value,
    opt: &mut Options,
    network: &str,
    inbound: bool,
    at: &str,
) -> Result<()> {
    let mask = &stream["finalmask"];
    fields(mask, &["tcp", "udp", "quicParams"], at)?;
    let wireguard = opt.get("type").is_some_and(|ty| ty == "wireguard");
    for kind in ["tcp", "udp"] {
        let Some(list) = mask.get(kind) else { continue };
        let at = &format!("{at}.{kind}");
        let list = list
            .as_array()
            .with_context(|| format!("{at}: expected an array"))?;
        if list.is_empty() {
            continue;
        }
        if kind == "udp" {
            let kcp = matches!(network, "kcp" | "mkcp");
            ensure!(
                kcp || network == "hysteria" || wireguard,
                "{at}: expected mKCP, Hysteria 2 or WireGuard"
            );
            let layers = if let Some((i, layer)) = crate::finalmask::udp_hop_layer(mask) {
                ensure!(
                    !inbound && (network == "hysteria" || wireguard),
                    "{at}[{i}]: udphop requires a Hysteria 2 or WireGuard outbound"
                );
                ensure!(
                    mask["quicParams"].get("udpHop").is_none(),
                    "{at}[{i}]: conflicts with quicParams.udpHop"
                );
                fields(layer, &["type", "settings"], &format!("{at}[{i}]"))?;
                if i == 0 {
                    continue;
                }
                Value::Array(list[..i].to_vec())
            } else {
                mask[kind].clone()
            };
            let transport = if wireguard {
                let mtu = opt
                    .get("mtu")
                    .and_then(Value::as_u64)
                    .context("missing WireGuard MTU")?;
                MaskTransport::Wireguard(mtu as usize)
            } else if kcp {
                let mtu = stream["kcpSettings"]["mtu"]
                    .as_u64()
                    .unwrap_or(crate::kcp::DEFAULT_MTU as u64);
                MaskTransport::Kcp(mtu as usize)
            } else {
                MaskTransport::Hysteria
            };
            let parsed = crate::finalmask::DatagramMask::parse(&layers, inbound, transport, at)?;
            if parsed.realm.is_some() {
                ensure!(
                    crate::finalmask::udp_hop_layer(mask).is_none()
                        && mask["quicParams"].get("udpHop").is_none(),
                    "{at}: realm conflicts with UDP hopping"
                );
            }
            opt.insert("obfs".into(), layers);
            continue;
        }
        ensure!(
            !wireguard
                && !matches!(network, "hysteria" | "kcp" | "mkcp")
                && !(matches!(network, "xhttp" | "splithttp")
                    && opt
                        .get("tls")
                        .is_some_and(|tls| tls["alpn"] == json!(["h3"]))),
            "{at}: expected TCP"
        );
        opt.insert("tcp_mask".into(), mask[kind].clone());
    }
    if let Some(params) = mask.get("quicParams") {
        let at = &format!("{at}.quicParams");
        let params = fields(
            params,
            &[
                "congestion",
                "udpHop",
                "maxIdleTimeout",
                "keepAlivePeriod",
                "maxStreamReceiveWindow",
                "maxConnectionReceiveWindow",
                "maxIncomingStreams",
                "disablePathMTUDiscovery",
            ],
            at,
        )?;
        if params.is_empty() {
            return Ok(());
        }
        ensure!(network == "hysteria", "{at}: requires Hysteria 2");
        ensure!(
            !inbound || !params.contains_key("udpHop"),
            "{at}.udpHop: outbound only"
        );
        let mut quic = Options::new();
        if let Some(v) = params.get("congestion") {
            let name = v.as_str().unwrap_or("invalid").to_ascii_lowercase();
            ensure!(
                matches!(name.as_str(), "" | "bbr" | "reno"),
                "{at}.congestion"
            );
            quic.insert("congestion".into(), name.into());
        }
        if let Some(v) = params.get("disablePathMTUDiscovery") {
            ensure!(v.is_boolean(), "{at}.disablePathMTUDiscovery");
            quic.insert("disable_path_mtu_discovery".into(), v.clone());
        }
        for (src, dest, min, max) in [
            ("maxIdleTimeout", "idle_timeout", 4, 120),
            ("keepAlivePeriod", "keep_alive_period", 2, 60),
            (
                "maxStreamReceiveWindow",
                "stream_receive_window",
                16384,
                (1u64 << 62) - 1,
            ),
            (
                "maxConnectionReceiveWindow",
                "connection_receive_window",
                16384,
                (1u64 << 62) - 1,
            ),
            (
                "maxIncomingStreams",
                "max_concurrent_streams",
                8,
                1u64 << 60,
            ),
        ] {
            let Some(v) = params.get(src) else { continue };
            if v == 0 {
                continue;
            }
            let n = v
                .as_u64()
                .filter(|n| (min..=max).contains(n))
                .with_context(|| format!("{at}.{src}"))?;
            let value = if matches!(src, "maxIdleTimeout" | "keepAlivePeriod") {
                format!("{n}s").into()
            } else {
                n.into()
            };
            quic.insert(dest.into(), value);
        }
        opt.insert("quic_params".into(), Value::Object(quic));
    }
    Ok(())
}
