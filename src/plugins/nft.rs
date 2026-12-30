use std::{env, fmt::Write, net::IpAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex, time::timeout};

// Serialize plugin sync, manual commands and torrent events through the kernel commit.
static ACTIVE: Mutex<bool> = Mutex::const_new(false);

fn table_name() -> Result<String> {
    let name = env::var("NFTABLES_TABLE_NAME").unwrap_or_default();
    let name = name.trim();
    if name.is_empty() {
        return Ok("remnanode".into());
    }
    ensure!(
        name.len() <= 63
            && name.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_alphabetic() || b == b'_' || i > 0 && (b.is_ascii_digit() || b == b'-')
            }),
        "invalid NFTABLES_TABLE_NAME"
    );
    Ok(name.into())
}

fn flag(name: &str, default: bool) -> Result<bool> {
    match env::var(name).unwrap_or_default().trim() {
        "" => Ok(default),
        value => value.parse().with_context(|| format!("invalid {name}")),
    }
}

fn addresses(filter: &Value) -> Result<[String; 2]> {
    let mut groups = [String::new(), String::new()];
    if filter["enabled"] != true {
        return Ok(groups);
    }
    for value in filter["blockedIps"].as_array().into_iter().flatten() {
        let text = value.as_str().context("expected IP address")?;
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, bits)) => (addr, Some(bits.parse::<u8>()?)),
            None => (text, None),
        };
        let mut ip: IpAddr = addr.parse()?;
        let group = &mut groups[usize::from(ip.is_ipv6())];
        if !group.is_empty() {
            group.push_str(", ");
        }
        if let Some(bits) = prefix {
            ensure!(
                (1..=if ip.is_ipv4() { 32 } else { 128 }).contains(&bits),
                "invalid CIDR"
            );
            ip = match ip {
                IpAddr::V4(v) => IpAddr::V4((v.to_bits() & (u32::MAX << (32 - bits))).into()),
                IpAddr::V6(v) => IpAddr::V6((v.to_bits() & (u128::MAX << (128 - bits))).into()),
            };
            write!(group, "{ip}/{bits}")?;
        } else {
            write!(group, "{ip}")?;
        }
    }
    Ok(groups)
}

fn tables(name: &str, config: Option<&Value>) -> Result<String> {
    let mut batch = format!("destroy table ip {name}\ndestroy table ip6 {name}6\n");
    let Some(config) = config else {
        return Ok(batch);
    };
    let logging = flag("NFTABLES_LOGGING", true)?;
    let replies = flag("NFTABLES_ACCEPT_REPLY_TRAFFIC", false)?;
    let ingress = addresses(&config["ingressFilter"]).context("ingressFilter.blockedIps")?;
    let egress = &config["egressFilter"];
    let outgoing = addresses(egress).context("egressFilter.blockedIps")?;
    let mut ports = String::new();
    if egress["enabled"] == true {
        for value in egress["blockedPorts"].as_array().into_iter().flatten() {
            let port = value
                .as_u64()
                .filter(|n| (1..=65535).contains(n))
                .context("egressFilter.blockedPorts")?;
            if !ports.is_empty() {
                ports.push_str(", ");
            }
            write!(ports, "tcp . {port}, udp . {port}")?;
        }
    }
    for (i, (family, suffix, addr)) in [("ip", "", "ipv4_addr"), ("ip6", "6", "ipv6_addr")]
        .into_iter()
        .enumerate()
    {
        let table = format!("{family} {name}{suffix}");
        writeln!(batch, "add table {table}\nadd counter {table} processed")?;
        for (set, kind, elements) in [
            (
                "ingress-filter-ip",
                "flags interval; auto-merge;",
                ingress[i].as_str(),
            ),
            ("torrent-blocker", "flags timeout;", ""),
            (
                "egress-filter-ip",
                "flags interval; auto-merge;",
                outgoing[i].as_str(),
            ),
            ("egress-filter-port", "", ports.as_str()),
        ] {
            let ty = if set == "egress-filter-port" {
                "inet_proto . inet_service"
            } else {
                addr
            };
            writeln!(batch, "add counter {table} {set}{suffix}")?;
            writeln!(
                batch,
                "add set {table} {set}{suffix} {{ type {ty}; {kind} counter; }}"
            )?;
            if !elements.is_empty() {
                writeln!(batch, "add element {table} {set}{suffix} {{ {elements} }}")?;
            }
        }
        for chain in ["input", "forward", "output"] {
            writeln!(
                batch,
                "add chain {table} {chain} {{ type filter hook {chain} priority -10; policy accept; }}"
            )?;
            let rule = format!("add rule {table} {chain}");
            if chain == "output" {
                writeln!(
                    batch,
                    "{rule} {family} daddr @egress-filter-ip{suffix} counter name \"egress-filter-ip{suffix}\" drop"
                )?;
                writeln!(
                    batch,
                    "{rule} meta l4proto . th dport @egress-filter-port{suffix} counter name \"egress-filter-port{suffix}\" drop"
                )?;
                continue;
            }
            writeln!(batch, "{rule} counter name \"processed\"")?;
            if replies {
                writeln!(batch, "{rule} ct direction reply accept")?;
            }
            for set in ["ingress-filter-ip", "torrent-blocker"] {
                write!(batch, "{rule} {family} saddr @{set}{suffix} ")?;
                if logging {
                    write!(batch, "log prefix \"{set}: \" ")?;
                }
                writeln!(batch, "counter name \"{set}{suffix}\" drop")?;
            }
        }
    }
    Ok(batch)
}

fn nft() -> Command {
    let mut cmd = Command::new("nft");
    cmd.env_clear()
        .env("PATH", env::var_os("PATH").unwrap_or_default())
        .kill_on_drop(true)
        .stdout(Stdio::null());
    cmd
}

async fn apply(batch: &str, check: bool) -> Result<()> {
    // One stdin transaction across both families. No shell, temp files or ARG_MAX limit.
    timeout(Duration::from_secs(10), async {
        let mut child = nft()
            .args(check.then_some("-c"))
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .spawn()
            .context("start nft")?;
        child
            .stdin
            .take()
            .context("nft stdin")?
            .write_all(batch.as_bytes())
            .await?;
        let status = child.wait().await?;
        ensure!(status.success(), "nft failed ({status}), check NET_ADMIN");
        Ok(())
    })
    .await
    .context("nft timeout")?
}

pub async fn check(config: &Value) -> Result<()> {
    apply(&tables(&table_name()?, Some(config))?, true).await
}

pub async fn sync(config: &Value) -> Result<()> {
    let enabled = ["ingressFilter", "egressFilter", "torrentBlocker"]
        .iter()
        .any(|key| config[*key]["enabled"] == true);
    let mut active = ACTIVE.lock().await;
    if enabled || *active {
        apply(&tables(&table_name()?, enabled.then_some(config))?, false).await?;
        *active = enabled;
    }
    Ok(())
}

async fn update(recreate: bool, entries: &[(IpAddr, Option<f64>)]) -> Result<()> {
    let mut active = ACTIVE.lock().await;
    let name = table_name()?;
    let mut batch = if recreate || !*active {
        tables(&name, Some(&Value::Null))?
    } else {
        String::new()
    };
    for &(ip, seconds) in entries {
        let (family, suffix) = if ip.is_ipv4() {
            ("ip", "")
        } else {
            ("ip6", "6")
        };
        let table = format!("{family} {name}{suffix}");
        if let Some(seconds) = seconds {
            ensure!(
                (0.0..=u32::MAX as f64).contains(&seconds),
                "invalid timeout"
            );
            write!(batch, "add element {table} torrent-blocker{suffix} {{ {ip}")?;
            if seconds > 0.0 {
                write!(batch, " timeout {}ms", (seconds * 1000.0) as u64)?;
            }
            batch.push_str(" }\n");
        } else {
            writeln!(
                batch,
                "destroy element {table} torrent-blocker{suffix} {{ {ip} }}"
            )?;
            // nft 1.0.9 rejects destroy on a missing interval member, aborting
            // the entire transaction including the timed block removal.
            let element = format!("element {table} ingress-filter-ip{suffix} {{ {ip} }}");
            if *active
                && nft()
                    .arg(format!("get {element}"))
                    .stderr(Stdio::null())
                    .status()
                    .await?
                    .success()
            {
                writeln!(batch, "destroy {element}")?;
            }
        }
    }
    if !batch.is_empty() {
        apply(&batch, false).await?;
        *active = true;
    }
    Ok(())
}

pub async fn block(ips: &std::collections::HashSet<IpAddr>, seconds: u64) -> Result<()> {
    let entries = ips
        .iter()
        .map(|ip| (*ip, Some(seconds as f64)))
        .collect::<Vec<_>>();
    update(false, &entries).await
}

pub async fn command(path: &str, data: &Value) -> Option<bool> {
    let mut entries = Vec::new();
    let recreate = match path {
        "/node/plugin/nftables/recreate-tables" => true,
        "/node/plugin/nftables/block-ips" => {
            for item in data["ips"].as_array()? {
                entries.push((
                    item["ip"].as_str()?.parse().ok()?,
                    Some(item["timeout"].as_f64()?),
                ));
            }
            false
        }
        "/node/plugin/nftables/unblock-ips" => {
            for item in data["ips"].as_array()? {
                entries.push((item.as_str()?.parse().ok()?, None));
            }
            false
        }
        _ => return None,
    };
    Some(matches!(
        timeout(Duration::from_secs(10), update(recreate, &entries)).await,
        Ok(Ok(()))
    ))
}
