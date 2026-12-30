use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use super::{hooks, torrent};
use crate::{
    network::asn,
    users::{IGNORED_IPS, uuid},
};

type Lists = HashMap<String, Vec<Value>>;

fn valid_ip(text: &str, cidr: bool) -> bool {
    let Some((addr, bits)) = text.split_once('/') else {
        return text.parse::<IpAddr>().is_ok();
    };
    cidr && !bits.starts_with('+')
        && (bits.len() == 1 || !bits.starts_with('0'))
        && addr.parse::<IpAddr>().is_ok_and(|ip| {
            bits.parse::<u8>()
                .is_ok_and(|n| n <= if ip.is_ipv4() { 32 } else { 128 })
        })
}

fn shared_lists(shared: Value) -> Result<Lists> {
    let Value::Array(shared) = shared else {
        bail!("plugin.config.sharedLists: expected array")
    };
    let mut lists = Lists::new();
    for (index, mut list) in shared.into_iter().enumerate() {
        let at = format!("plugin.config.sharedLists[{index}]");
        let name = list["name"]
            .as_str()
            .filter(|s| s.starts_with("ext:"))
            .with_context(|| format!("{at}.name: expected ext: prefix"))?
            .to_owned();
        let items = list
            .get_mut("items")
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .with_context(|| format!("{at}.items: expected array"))?;
        let ips = match list["type"].as_str() {
            Some("ipList") => {
                for (i, item) in items.iter().enumerate() {
                    ensure!(
                        item.as_str().is_some_and(|s| valid_ip(s, true)),
                        "{at}.items[{i}]: invalid IP or CIDR"
                    );
                }
                items
            }
            Some("asList") => {
                let mut ips = Vec::new();
                let mut seen = HashSet::new();
                for (i, item) in items.iter().enumerate() {
                    let number = item
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|n| *n != 0)
                        .with_context(|| format!("{at}.items[{i}]: invalid ASN"))?;
                    if seen.insert(number) {
                        let prefixes = asn::prefixes(number)
                            .with_context(|| format!("{at}.items[{i}]: ASN {number}"))?;
                        ips.extend(prefixes.into_iter().map(Value::String));
                    }
                }
                ips
            }
            _ => bail!("{at}.type: expected ipList or asList"),
        };
        lists.insert(name, ips);
    }
    Ok(lists)
}

fn expand(field: &mut Value, lists: &Lists, cidr: bool, at: &str) -> Result<()> {
    let items = field
        .as_array_mut()
        .with_context(|| format!("plugin.config.{at}: expected array"))?;
    let mut seen = HashSet::new();
    for (i, item) in std::mem::take(items).into_iter().enumerate() {
        let ip = item
            .as_str()
            .with_context(|| format!("plugin.config.{at}[{i}]: expected string"))?;
        if ip.starts_with("ext:") {
            // Each consumer uses a set. Avoid multiplying a large list by the
            // number of repeated references to it.
            if let Some((name, values)) = lists.get_key_value(ip) {
                if seen.insert(name) {
                    items.extend_from_slice(values);
                }
            } else {
                eprintln!("[PLUGIN] plugin.config.{at}[{i}]: shared list not found");
            }
        } else {
            ensure!(valid_ip(ip, cidr), "plugin.config.{at}[{i}]: invalid IP");
            items.push(item);
        }
    }
    Ok(())
}

pub fn resolve(mut plugin: Value) -> Result<(Value, Vec<IpAddr>)> {
    let mut whitelist = IGNORED_IPS.to_vec();
    if plugin.is_null() {
        return Ok((Value::Null, whitelist));
    }
    uuid(&plugin["uuid"]).context("plugin.uuid")?;
    ensure!(plugin["name"].is_string(), "plugin.name");
    let mut config = plugin["config"].take();
    let modules = config.as_object_mut().context("plugin.config")?;
    let lists = modules
        .remove("sharedLists")
        .map(shared_lists)
        .transpose()?
        .unwrap_or_default();
    for (key, module) in modules {
        match key.as_str() {
            "preStart" | "postStart" => continue,
            "connectionDrop" | "torrentBlocker" | "ingressFilter" | "egressFilter" => {
                ensure!(
                    module["enabled"].is_boolean(),
                    "plugin.config.{key}.enabled"
                );
            }
            _ => {
                ensure!(
                    module["enabled"] != true,
                    "plugin.config.{key}: unsupported plugin"
                );
                continue;
            }
        }
        match key.as_str() {
            "connectionDrop" => {
                let ips = module
                    .get_mut("whitelistIps")
                    .context("plugin.config.connectionDrop.whitelistIps")?;
                expand(ips, &lists, false, "connectionDrop.whitelistIps")?;
                // Shared CIDRs don't match individual peers in Remnanode.
                if module["enabled"] == true {
                    whitelist.extend(
                        module["whitelistIps"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|v| v.as_str()?.parse::<IpAddr>().ok())
                            .map(|ip| ip.to_canonical()),
                    );
                }
            }
            "torrentBlocker" => {
                if let Some(ips) = module.pointer_mut("/ignoreLists/ip") {
                    expand(ips, &lists, false, "torrentBlocker.ignoreLists.ip")?;
                }
                torrent::validate(module)?;
            }
            "ingressFilter" => {
                let ips = module
                    .get_mut("blockedIps")
                    .context("plugin.config.ingressFilter.blockedIps")?;
                expand(ips, &lists, true, "ingressFilter.blockedIps")?;
            }
            "egressFilter" => {
                if let Some(ips) = module.get_mut("blockedIps") {
                    expand(ips, &lists, true, "egressFilter.blockedIps")?;
                }
                if let Some(ports) = module.get("blockedPorts") {
                    ensure!(
                        ports.as_array().is_some_and(|items| items
                            .iter()
                            .all(|v| v.as_u64().is_some_and(|p| (1..=65535).contains(&p)))),
                        "plugin.config.egressFilter.blockedPorts"
                    );
                }
            }
            _ => unreachable!(),
        }
    }
    hooks::validate(&config)?;
    Ok((config, whitelist))
}
