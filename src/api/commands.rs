use std::time::SystemTime;

use hyper::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::task::spawn_blocking;

use super::{Reply, reply};
use crate::{config::Control, network, users};

// Panel capabilities are negotiated with the Remnanode version, not the package version.
const NODE_VERSION: &str = "3.4.6";

pub(super) fn changes_access(path: &str) -> bool {
    matches!(
        path,
        "/node/handler/add-user"
            | "/node/handler/add-users"
            | "/node/handler/remove-user"
            | "/node/handler/remove-users"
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
    let time = x509_cert::der::DateTime::from_system_time(SystemTime::now())
        .map(|t| t.to_string())
        .unwrap_or_default();
    reply(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({
            "timestamp":time, "path":path, "message":"Command unavailable", "errorCode":code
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

pub(super) async fn dispatch(path: &str, get: bool, data: Value, control: &Control) -> Reply {
    if !get
        && !data.is_object()
        && !path.starts_with("/node/handler/")
        && !matches!(
            path,
            "/node/plugin/torrent-blocker/collect" | "/node/plugin/nftables/recreate-tables"
        )
    {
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
            let Ok(stats) = spawn_blocking(move || {
                json!({
                    "xrayInfo": ready.then(network::xray_info),
                    "system": network::system(false),
                    "plugins": {"torrentBlocker":{"reportsCount":0}}
                })
            })
            .await
            else {
                return failure(path, "A010");
            };
            stats
        }
        "/node/plugin/sync" => {
            let Some(plugin) = data.get("plugin") else {
                return invalid(&["plugin"]);
            };
            let accepted = match users::whitelist(plugin) {
                Some(command) => control.users(command).await.unwrap_or(false),
                None => false,
            };
            json!({"accepted":accepted})
        }
        "/node/stats/get-users-ip-list" if !ready => json!({"users":[]}),
        "/node/stats/get-user-online-status" if !ready => {
            if !data["username"].is_string() {
                return invalid(&["username"]);
            }
            json!({"isOnline":false})
        }
        "/node/stats/get-user-ip-list" if !ready => {
            if !data["userId"].is_string() {
                return invalid(&["userId"]);
            }
            json!({"ips":[]})
        }
        "/node/stats/get-geocheck" => return failure(path, "A018"),
        "/node/stats/get-inbound-stats" => return failure(path, "A012"),
        "/node/stats/get-outbound-stats" => return failure(path, "A013"),
        "/node/stats/get-users-stats"
        | "/node/stats/get-all-inbounds-stats"
        | "/node/stats/get-all-outbounds-stats"
        | "/node/stats/get-combined-stats" => {
            if !data["reset"].is_boolean() {
                return invalid(&["reset"]);
            }
            // Never report an empty batch while traffic could be flowing.
            let (code, empty) = match path {
                "/node/stats/get-users-stats" => ("A011", json!({"users":[]})),
                "/node/stats/get-all-inbounds-stats" => ("A015", json!({"inbounds":[]})),
                "/node/stats/get-all-outbounds-stats" => ("A016", json!({"outbounds":[]})),
                _ => ("A017", json!({"inbounds":[],"outbounds":[]})),
            };
            if ready {
                return failure(path, code);
            }
            empty
        }
        _ if changes_access(path) => {
            let route = path.to_owned();
            let update = spawn_blocking(move || users::update(&route, data)).await;
            let Ok(Ok(command)) = update else {
                let _ = control.stop().await;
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
