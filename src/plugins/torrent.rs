use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use core_runtime::clash_state::{self, Flight};
use jiff::Timestamp;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use super::{hooks, nft};
use crate::{storage::reports, users::IGNORED_IPS};

const TORRENT: &str = "RW_TB_OUTBOUND_BLOCK";
const WATCH: &str = "RW_TB_RULE_";
const POLL: Duration = Duration::from_secs(1);

pub fn validate(config: &Value) -> Result<()> {
    if config.is_null() {
        return Ok(());
    }
    ensure!(
        config["enabled"].is_boolean(),
        "plugin.config.torrentBlocker.enabled"
    );
    ensure!(
        config["blockDuration"].as_u64().is_some_and(
            |s| s <= (Timestamp::MAX.as_second() - Timestamp::now().as_second()) as u64
        ),
        "plugin.config.torrentBlocker.blockDuration"
    );
    let ignore = &config["ignoreLists"];
    ensure!(
        ignore.is_object(),
        "plugin.config.torrentBlocker.ignoreLists"
    );
    if let Some(users) = ignore.get("userId") {
        ensure!(
            users
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_i64)),
            "plugin.config.torrentBlocker.ignoreLists.userId"
        );
    }
    if let Some(tags) = config.get("includeRuleTags") {
        ensure!(
            tags.as_array()
                .is_some_and(|items| !items.is_empty() && items.iter().all(Value::is_string)),
            "plugin.config.torrentBlocker.includeRuleTags"
        );
    }
    if let Some(url) = config.get("webhookUrl") {
        ensure!(
            url.as_str().is_some_and(hooks::validate_url),
            "plugin.config.torrentBlocker.webhookUrl"
        );
    }
    if let Some(position) = config.get("rulePlacement") {
        ensure!(
            position
                .as_f64()
                .is_some_and(|n| (0.0..=1000.0).contains(&n)),
            "plugin.config.torrentBlocker.rulePlacement"
        );
    }
    Ok(())
}

fn report(entry: Flight, seconds: u64, blocked: bool, now: Timestamp) -> Value {
    let until = Timestamp::from_millisecond(now.as_millisecond() + seconds as i64 * 1000)
        .unwrap_or(Timestamp::MAX);
    json!({
        "actionReport":{
            "blocked":blocked, "ip":entry.source.ip(), "blockDuration":seconds,
            "willUnblockAt":format!("{until:.3}"), "userId":entry.auth_user,
            "processedAt":format!("{now:.3}")
        },
        "xrayReport":{
            "email":entry.auth_user,"level":null,
            "protocol":(entry.outbound==TORRENT).then_some("bittorrent"),
            "network":entry.network,"source":entry.source,"destination":entry.destination,
            "routeTarget":null,"originalTarget":null,"inboundTag":entry.inbound,
            "inboundName":null,"inboundLocal":null,
            "outboundTag":entry.outbound.strip_prefix(WATCH).unwrap_or(&entry.outbound),
            "ts":entry.timestamp_ms/1000
        }
    })
}

pub async fn run(config: Value, whitelist: Vec<IpAddr>, mut stop: oneshot::Receiver<()>) {
    let seconds = config["blockDuration"].as_u64().unwrap();
    let ignore = &config["ignoreLists"];
    // Shared lists can include prefixes. Torrent Blocker only matches exact IPs.
    let mut ips = HashSet::from(IGNORED_IPS);
    ips.extend(
        ignore["ip"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str()?.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical()),
    );
    let users: HashSet<_> = ignore["userId"]
        .as_array()
        .into_iter()
        .flatten()
        .map(Value::to_string)
        .collect();
    let watched = config["includeRuleTags"].is_array();
    let whitelist: HashSet<_> = whitelist.into_iter().collect();
    // Bound a stalled hook to one report page, independently of nft and disk.
    let mut workers = tokio::task::JoinSet::new();
    let hook = config["webhookUrl"].as_str().map(|url| {
        let url = url.to_owned();
        let (tx, mut rx) = mpsc::channel::<Value>(clash_state::FLIGHT_PAGE);
        workers.spawn(async move {
            while let Some(item) = rx.recv().await {
                if let Err(e) = hooks::webhook(&url, &item).await {
                    eprintln!("Torrent Blocker webhook failed: {e}");
                }
            }
        });
        tx
    });
    drop(config);
    let mut recent = HashMap::new();
    let mut timer = tokio::time::interval(POLL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    'batches: loop {
        if !stop.is_terminated() {
            tokio::select! {
                biased;
                _ = &mut stop => {}
                _ = clash_state::wait_for_flight_batch() => {}
                _ = timer.tick() => {}
            }
        }
        // Finish the current batch, then take one last snapshot even if traffic continues.
        let final_batch = stop.is_terminated();
        let entries = clash_state::take_flights();
        if let Some(first) = entries.front()
            && first.seq > 1
        {
            eprintln!(
                "Torrent Blocker missed {} events due to queue overflow",
                first.seq - 1
            );
        }
        let received = Instant::now();
        recent.retain(|_, until| *until > received);
        let mut blocked = HashSet::new();
        let mut selected = Vec::new();
        for entry in entries {
            let ip = entry.source.ip();
            if (entry.outbound != TORRENT && !(watched && entry.outbound.starts_with(WATCH)))
                || ips.contains(&ip)
                || users.contains(&entry.auth_user)
            {
                continue;
            }
            let std::collections::hash_map::Entry::Vacant(slot) =
                recent.entry((ip, entry.auth_user.clone()))
            else {
                continue;
            };
            slot.insert(received + Duration::from_secs(5));
            blocked.insert(ip);
            selected.push(entry);
        }
        if selected.is_empty() {
            if final_batch {
                break;
            }
            continue;
        }
        // One atomic transaction per Flight batch, including repeated sources.
        let result = nft::block(&blocked, seconds).await;
        let now = Timestamp::now();
        if let Err(e) = &result {
            eprintln!("Torrent Blocker failed to block IPs: {e}");
        } else {
            blocked.retain(|ip| !whitelist.contains(ip));
            if !blocked.is_empty() {
                clash_state::kick_ips(&blocked);
            }
        }
        let mut pending = selected
            .into_iter()
            .map(|entry| report(entry, seconds, result.is_ok(), now));
        let mut next_page = || {
            pending
                .by_ref()
                .take(clash_state::FLIGHT_PAGE)
                .collect::<Vec<_>>()
        };
        let mut page = next_page();
        // Finish a started block and publish its report even on reconfiguration.
        while !page.is_empty() {
            let Ok((saved, items)) =
                tokio::task::spawn_blocking(move || (reports::append(&page), page)).await
            else {
                eprintln!("Torrent Blocker storage task failed");
                break 'batches;
            };
            if let Err(e) = saved {
                eprintln!("Failed to store Torrent Blocker reports: {e}");
                if stop.is_terminated() {
                    break 'batches;
                }
                // Retry a pending write once on stop, without waiting for another tick.
                tokio::select! {
                    _ = &mut stop => {}
                    _ = tokio::time::sleep(POLL) => {}
                }
                page = items;
                continue;
            }
            // Drop this page before allocating the next, even without a webhook.
            for item in items {
                let Some(tx) = &hook else { break };
                if tx.try_send(item).is_err() {
                    eprintln!("Torrent Blocker webhook queue full");
                    break;
                }
            }
            page = next_page();
        }
        if final_batch {
            break;
        }
    }
    drop(hook);
    // Share one webhook timeout across the entire queue during shutdown.
    if tokio::time::timeout(Duration::from_secs(5), workers.join_next())
        .await
        .is_err()
    {
        eprintln!("Torrent Blocker webhook queue timed out during shutdown");
        workers.shutdown().await;
    }
}
