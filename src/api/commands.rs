use std::time::SystemTime;

use hyper::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::task::spawn_blocking;

use super::{Delivery, Reply, encoded, reply};
use crate::{config::Control, network, stats, storage::reports, users};
use core_runtime::clash_state::{self, Group};

// Panel capabilities are negotiated with the Remnanode version, not the package version.
const NODE_VERSION: &str = concat!("3.4.6+rusty.", env!("CARGO_PKG_VERSION"));

pub(super) fn changes_access(path: &str) -> bool {
    matches!(
        path,
        "/node/handler/add-user"
            | "/node/handler/add-users"
            | "/node/handler/remove-user"
            | "/node/handler/remove-users"
    )
}

pub(super) fn body_optional(path: &str) -> bool {
    matches!(
        path,
        "/node/plugin/torrent-blocker/collect" | "/node/plugin/nftables/recreate-tables"
    )
}

pub(super) fn known(method: &Method, path: &str) -> bool {
    match path {
        "/node/xray/healthcheck"
        | "/node/xray/stop"
        | "/node/stats/get-system-stats"
        | "/node/stats/get-users-ip-list" => method == Method::GET,
        "/node/xray/start"
        | "/node/handler/drop-users-connections"
        | "/node/handler/drop-ips"
        | "/node/stats/get-user-online-status"
        | "/node/stats/get-user-ip-list"
        | "/node/stats/get-users-stats"
        | "/node/stats/get-inbound-stats"
        | "/node/stats/get-outbound-stats"
        | "/node/stats/get-all-inbounds-stats"
        | "/node/stats/get-all-outbounds-stats"
        | "/node/stats/get-combined-stats"
        | "/node/stats/get-geocheck"
        | "/node/plugin/sync"
        | "/node/plugin/torrent-blocker/collect"
        | "/node/plugin/nftables/block-ips"
        | "/node/plugin/nftables/unblock-ips"
        | "/node/plugin/nftables/recreate-tables" => method == Method::POST,
        _ => method == Method::POST && changes_access(path),
    }
}

fn invalid(field: &[&str]) -> Reply {
    reply(
        StatusCode::BAD_REQUEST,
        json!({
            "statusCode":400, "message":"Validation failed",
            "errors":[{"code":"invalid_type","path":field,"message":"Invalid input"}]
        }),
    )
}

pub(super) fn failure(path: &str, code: &str) -> Reply {
    failure_message(path, code, "Command unavailable")
}

fn failure_message(path: &str, code: &str, message: &str) -> Reply {
    let time = x509_cert::der::DateTime::from_system_time(SystemTime::now())
        .map(|t| t.to_string())
        .unwrap_or_default();
    reply(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({
            "timestamp":time, "path":path, "message":message, "errorCode":code
        }),
    )
}

fn valid_internals(value: &Value) -> bool {
    let hashes = &value["hashes"];
    hashes["emptyConfig"].is_string()
        && hashes["inbounds"].as_array().is_some_and(|entries| {
            entries.iter().all(|e| {
                e["tag"].is_string() && e["hash"].is_string() && e["usersCount"].is_number()
            })
        })
        && value.get("forceRestart").is_none_or(Value::is_boolean)
        && value.get("integrations").is_none_or(Value::is_object)
        && value.get("metadata").is_none_or(|m| {
            m["id"].is_number()
                && m["name"].is_string()
                && m["uuid"].is_string()
                && m["countryCode"].is_string()
                && m["tags"]
                    .as_array()
                    .is_some_and(|tags| tags.iter().all(Value::is_string))
        })
}

pub(super) async fn dispatch(
    path: &str,
    get: bool,
    mut data: Value,
    control: &Control,
    delivery: Delivery,
) -> Reply {
    if !get && !data.is_object() && !body_optional(path) {
        if changes_access(path) {
            let _ = control.suspend().await;
        }
        return invalid(&[]);
    }
    let ready = control.ready();
    let result = match path {
        "/node/xray/healthcheck" => json!({
            "isAlive":true, "xrayInternalStatusCached":ready,
            "xrayVersion":core_runtime::VERSION, "nodeVersion":NODE_VERSION
        }),
        "/node/xray/start" => {
            if !valid_internals(&data["internals"]) {
                return invalid(&["internals"]);
            }
            if !data["xrayConfig"].is_object() {
                return invalid(&["xrayConfig"]);
            }
            let Ok(system) = spawn_blocking(|| network::system(true)).await else {
                return failure(path, "A010");
            };
            let error = control
                .start(data)
                .await
                .err()
                .map(|e| core_runtime::panel::message(&e));
            json!({
                "isStarted": error.is_none(), "error": error, "version": core_runtime::VERSION,
                "nodeInformation": {"version": NODE_VERSION}, "system": system
            })
        }
        "/node/xray/stop" => json!({"isStopped":control.stop().await.is_ok()}),
        "/node/stats/get-system-stats" => {
            // The panel retries start on A010, but only marks the node offline on null xrayInfo.
            if !ready {
                return failure_message(path, "A010", "Failed to get system stats");
            }
            let Ok(stats) = spawn_blocking(|| {
                json!({
                    "xrayInfo": network::xray_info(),
                    "system": network::system(false),
                    "plugins": {"torrentBlocker":{"reportsCount":reports::count()}}
                })
            })
            .await
            else {
                return failure(path, "A010");
            };
            stats
        }
        "/node/plugin/sync" => {
            let Some(plugin) = data.get_mut("plugin") else {
                return invalid(&["plugin"]);
            };
            let accepted = control.sync(plugin.take()).await.unwrap_or_else(|error| {
                let message = core_runtime::panel::message(&error.context("plugin"));
                eprintln!("[PLUGIN] plugin/sync: {message}");
                false
            });
            json!({"accepted":accepted})
        }
        "/node/plugin/torrent-blocker/collect" => {
            let Ok(Ok((result, confirm))) = spawn_blocking(reports::collect).await else {
                return failure(path, "A001");
            };
            delivery.after_flush(move || {
                spawn_blocking(confirm);
            });
            result
        }
        "/node/stats/get-users-ip-list"
        | "/node/stats/get-user-online-status"
        | "/node/stats/get-user-ip-list" => {
            let route = path.to_owned();
            return spawn_blocking(move || {
                let Some(result) = stats::online::dispatch(&route, &data) else {
                    return invalid(&[if route.ends_with("status") {
                        "username"
                    } else {
                        "userId"
                    }]);
                };
                reply(
                    if get {
                        StatusCode::OK
                    } else {
                        StatusCode::CREATED
                    },
                    json!({"response":result}),
                )
            })
            .await
            .unwrap_or_else(|_| failure(path, "A001"));
        }
        "/node/stats/get-geocheck" => {
            for key in ["ip", "interface"] {
                if data.get(key).is_some_and(|v| !v.is_string()) {
                    return invalid(&[key]);
                }
            }
            match network::geocheck::run(&data).await {
                Ok(report) => report,
                Err(message) => return failure_message(path, "A018", &message),
            }
        }
        path if path.starts_with("/node/plugin/nftables/") => match control.nft(path, data).await {
            Ok(accepted) => json!({"accepted":accepted}),
            Err(_) => return invalid(&["ips"]),
        },
        _ if path.starts_with("/node/stats/") => {
            return traffic(path, data, control, delivery).await;
        }
        _ if changes_access(path) => {
            let route = path.to_owned();
            let update = spawn_blocking(move || users::update(&route, data)).await;
            let Ok(Ok(command)) = update else {
                let _ = control.suspend().await;
                return match update {
                    Ok(Err(field)) => invalid(&[field]),
                    _ => failure(path, "A001"),
                };
            };
            // Panel queues only check HTTP success for changes to access rights.
            if !matches!(control.users(command).await, Ok(true)) {
                return failure(path, "A001");
            }
            json!({"success":true,"error":null})
        }
        "/node/handler/drop-users-connections" | "/node/handler/drop-ips" => {
            let by_ip = path == "/node/handler/drop-ips";
            let Some(command) = users::drop_connections(&data, by_ip) else {
                return invalid(&[if by_ip { "ips" } else { "userIds" }]);
            };
            json!({"success":control.users(command).await.unwrap_or(false)})
        }
        _ => return failure(path, "A001"),
    };
    reply(
        if get {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        json!({"response":result}),
    )
}

async fn traffic(path: &str, data: Value, control: &Control, delivery: Delivery) -> Reply {
    let Some(reset) = data["reset"].as_bool() else {
        return invalid(&["reset"]);
    };
    let tag = data["tag"].as_str();
    let (group, code) = match path {
        "/node/stats/get-users-stats" => (Group::Users, "A011"),
        "/node/stats/get-inbound-stats" | "/node/stats/get-outbound-stats" => {
            let Some(tag) = tag else {
                return invalid(&["tag"]);
            };
            if path == "/node/stats/get-inbound-stats" {
                (Group::Inbounds(Some(tag.to_owned())), "A012")
            } else {
                (Group::Outbounds(Some(tag.to_owned())), "A013")
            }
        }
        "/node/stats/get-all-inbounds-stats" => (Group::Inbounds(None), "A015"),
        "/node/stats/get-all-outbounds-stats" => (Group::Outbounds(None), "A016"),
        "/node/stats/get-combined-stats" => (Group::Combined, "A017"),
        _ => return failure(path, "A001"),
    };
    drop(data);
    // Only polls share this lock. Relays, profile updates and revocations do not.
    static POLLS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let guard = POLLS.lock().await;
    let known = control.tags();
    let Ok(Some((body, bank, guard))) = spawn_blocking(move || {
        stats::traffic(group, reset, known).map(|(body, bank)| (body, bank, guard))
    })
    .await
    else {
        return failure(path, code);
    };
    if let Some(bank) = bank {
        delivery.after_flush(move || {
            clash_state::commit(bank);
            drop(guard);
        });
    }
    encoded(StatusCode::CREATED, body)
}
