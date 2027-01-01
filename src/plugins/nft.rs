use std::{env, fmt::Write, net::IpAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex, time::timeout};

// Serialize plugin sync, manual commands and torrent events through the kernel commit.
static ACTIVE: Mutex<bool> = Mutex::const_new(false);
// An empty, unhooked chain distinguishes Rusty tables from a host table with the same name.
const OWNER: &str = "rusty_rw_managed";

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

fn remove_table(batch: &mut String, table: &str) -> Result<()> {
    // Missing marker aborts the whole transaction, even if the table was
    // replaced between the kernel lookup and the deletion.
    writeln!(batch, "delete chain {table} {OWNER}\ndelete table {table}")?;
    Ok(())
}

fn tables(name: &str, config: &Value, active: bool) -> Result<String> {
    let mut batch = String::new();
    if active {
        remove_table(&mut batch, &format!("ip {name}"))?;
        remove_table(&mut batch, &format!("ip6 {name}6"))?;
    }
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
        writeln!(
            batch,
            "create table {table}\nadd chain {table} {OWNER}\nadd counter {table} processed"
        )?;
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

pub async fn recover() -> Result<()> {
    // SIGKILL leaves host-network tables behind. Running without nft is supported.
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let admin = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << 12) != 0); // CAP_NET_ADMIN
    if admin {
        cleanup(true).await?;
    }
    Ok(())
}

async fn cleanup(startup: bool) -> Result<()> {
    // An administrator may have removed or replaced just one family.
    // Inspect only our empty chains, never the host rules or address sets.
    timeout(Duration::from_secs(10), async {
        let name = table_name()?;
        let mut batch = String::new();
        for table in [format!("ip {name}"), format!("ip6 {name}6")] {
            let probe = nft()
                .arg(format!("list chain {table} {OWNER}"))
                .output()
                .await;
            let output = match probe {
                Err(e) if startup && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                result => result?,
            };
            if output.status.success() {
                remove_table(&mut batch, &table)?;
            } else {
                // nft uses the same exit code for ENOENT and netlink failures.
                // env_clear() keeps these diagnostics in the C locale.
                ensure!(
                    String::from_utf8_lossy(&output.stderr).contains("No such file or directory"),
                    "nft: cannot inspect {table}"
                );
            }
        }
        if !batch.is_empty() {
            apply(&batch, false).await?;
        }
        Ok(())
    })
    .await
    .context("nft cleanup timeout")?
}

pub async fn check(config: &Value) -> Result<()> {
    let active = ACTIVE.lock().await;
    apply(&tables(&table_name()?, config, *active)?, true).await
}

pub async fn sync(config: &Value) -> Result<()> {
    let enabled = ["ingressFilter", "egressFilter", "torrentBlocker"]
        .iter()
        .any(|key| config[*key]["enabled"] == true);
    let mut active = ACTIVE.lock().await;
    if enabled {
        let batch = tables(&table_name()?, config, *active)?;
        apply(&batch, false).await?;
    } else if *active {
        cleanup(false).await?;
    }
    *active = enabled;
    Ok(())
}

// Only retain the range of each element, not all the per-address counters.
#[derive(Deserialize)]
#[serde(try_from = "Value")]
struct Interval(IpAddr, IpAddr);

impl TryFrom<Value> for Interval {
    type Error = anyhow::Error;

    fn try_from(value: Value) -> Result<Self> {
        let key = value.get("elem").map_or(&value, |elem| &elem["val"]);
        let address = |v: &Value| -> Result<IpAddr> {
            Ok(v.as_str().context("missing nft address")?.parse()?)
        };
        if let Some(range) = key.get("range") {
            let first = address(&range[0])?;
            let last = address(&range[1])?;
            ensure!(
                first.is_ipv4() == last.is_ipv4() && first <= last,
                "invalid nft range"
            );
            return Ok(Self(first, last));
        }
        if let Some(prefix) = key.get("prefix") {
            let first = address(&prefix["addr"])?;
            let len = prefix["len"]
                .as_u64()
                .context("missing nft prefix length")?;
            ensure!(
                len <= if first.is_ipv4() { 32 } else { 128 },
                "invalid nft prefix"
            );
            let last = match first {
                IpAddr::V4(v) => {
                    let host = u32::MAX.checked_shr(len as u32).unwrap_or(0);
                    IpAddr::V4((v.to_bits() | host).into())
                }
                IpAddr::V6(v) => {
                    let host = u128::MAX.checked_shr(len as u32).unwrap_or(0);
                    IpAddr::V6((v.to_bits() | host).into())
                }
            };
            return Ok(Self(first, last));
        }
        let ip = address(key)?;
        Ok(Self(ip, ip))
    }
}

fn present(output: &[u8], ips: &[IpAddr]) -> Result<Vec<IpAddr>> {
    #[derive(Deserialize)]
    struct Listing {
        nftables: Vec<Item>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Item {
        Metainfo(serde::de::IgnoredAny),
        Set {
            #[serde(default)]
            elem: Vec<Interval>,
        },
    }

    let listing: Listing = serde_json::from_slice(output)?;
    let Some(Item::Set { elem }) = listing.nftables.last() else {
        anyhow::bail!("missing nft set")
    };
    let mut matched = Vec::new();
    for &Interval(first, last) in elem {
        let start = ips.partition_point(|ip| *ip < first);
        matched.extend(ips[start..].iter().take_while(|ip| **ip <= last).copied());
    }
    Ok(matched)
}

fn destroy(batch: &mut String, set: &str, ips: &[IpAddr]) -> Result<()> {
    if let Some((first, rest)) = ips.split_first() {
        write!(batch, "destroy element {set} {{ {first}")?;
        for ip in rest {
            write!(batch, ", {ip}")?;
        }
        batch.push_str(" }\n");
    }
    Ok(())
}

async fn unblock(batch: &mut String, name: &str, active: bool, ips: &[IpAddr]) -> Result<()> {
    let (v4, v6) = ips.split_at(ips.partition_point(IpAddr::is_ipv4));
    for (family, suffix, ips) in [("ip", "", v4), ("ip6", "6", v6)] {
        if ips.is_empty() {
            continue;
        }
        let table = format!("{family} {name}{suffix}");
        destroy(batch, &format!("{table} torrent-blocker{suffix}"), ips)?;
        if !active {
            continue;
        }
        // Missing interval members abort the whole transaction on nft 1.0.9.
        // A multi-address get also fails if even one address is absent.
        let set = format!("{table} ingress-filter-ip{suffix}");
        if let [ip] = ips {
            let output = nft()
                .arg(format!("get element {set} {{ {ip} }}"))
                .output()
                .await?;
            if output.status.success() {
                destroy(batch, &set, ips)?;
            } else {
                ensure!(
                    String::from_utf8_lossy(&output.stderr).contains("No such file or directory"),
                    "nft: cannot inspect {set}"
                );
            }
        } else {
            let output = nft()
                .arg("-j")
                .arg(format!("list set {set}"))
                .stdout(Stdio::piped())
                .output()
                .await?;
            ensure!(output.status.success(), "nft: cannot inspect {set}");
            destroy(batch, &set, &present(&output.stdout, ips)?)?;
        }
    }
    Ok(())
}

async fn update(recreate: bool, entries: &[(IpAddr, f64)], remove: &[IpAddr]) -> Result<()> {
    let mut active = ACTIVE.lock().await;
    let name = table_name()?;
    let mut batch = if recreate || !*active {
        tables(&name, &Value::Null, *active)?
    } else {
        format!("flush chain ip {name} {OWNER}\nflush chain ip6 {name}6 {OWNER}\n")
    };
    for &(ip, seconds) in entries {
        let (family, suffix) = if ip.is_ipv4() {
            ("ip", "")
        } else {
            ("ip6", "6")
        };
        let table = format!("{family} {name}{suffix}");
        ensure!(
            (0.0..=u32::MAX as f64).contains(&seconds),
            "invalid timeout"
        );
        write!(batch, "add element {table} torrent-blocker{suffix} {{ {ip}")?;
        if seconds > 0.0 {
            write!(batch, " timeout {}ms", (seconds * 1000.0) as u64)?;
        }
        batch.push_str(" }\n");
    }
    unblock(&mut batch, &name, *active, remove).await?;
    if !batch.is_empty() {
        apply(&batch, false).await?;
        *active = true;
    }
    Ok(())
}

pub async fn block(ips: &std::collections::HashSet<IpAddr>, seconds: u64) -> Result<()> {
    let entries = ips
        .iter()
        .map(|ip| (*ip, seconds as f64))
        .collect::<Vec<_>>();
    update(false, &entries, &[]).await
}

pub async fn command(path: &str, data: &Value) -> Option<bool> {
    let mut entries = Vec::new();
    let mut remove = Vec::new();
    let recreate = match path {
        "/node/plugin/nftables/recreate-tables" => true,
        "/node/plugin/nftables/block-ips" => {
            for item in data["ips"].as_array()? {
                entries.push((
                    item["ip"].as_str()?.parse().ok()?,
                    item["timeout"].as_f64()?,
                ));
            }
            false
        }
        "/node/plugin/nftables/unblock-ips" => {
            for item in data["ips"].as_array()? {
                remove.push(item.as_str()?.parse().ok()?);
            }
            remove.sort_unstable();
            remove.dedup();
            false
        }
        _ => return None,
    };
    Some(matches!(
        timeout(Duration::from_secs(10), update(recreate, &entries, &remove)).await,
        Ok(Ok(()))
    ))
}
