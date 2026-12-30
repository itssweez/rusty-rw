use std::time::Duration;

use core_runtime::clash_state::{LastSeen, user_activity, user_ips};
use serde_json::{Value, json};
use x509_cert::der::DateTime;

fn addresses(ips: LastSeen) -> Value {
    Value::Array(
        ips.into_iter()
            .map(|(ip, ms)| {
                let date = DateTime::from_unix_duration(Duration::from_millis(ms))
                    .unwrap_or(DateTime::INFINITY);
                let last_seen = format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
                    date.year(),
                    date.month(),
                    date.day(),
                    date.hour(),
                    date.minutes(),
                    date.seconds(),
                    ms % 1000
                );
                json!({"ip": ip, "lastSeen": last_seen})
            })
            .collect(),
    )
}

pub fn dispatch(path: &str, data: &Value) -> Option<Value> {
    match path {
        "/node/stats/get-user-online-status" => {
            let (active, _) = user_activity(data["username"].as_str()?, false);
            Some(json!({"isOnline": active > 0}))
        }
        "/node/stats/get-user-ip-list" => {
            let (_, ips) = user_activity(data["userId"].as_str()?, true);
            let mut result = Value::Null;
            result["ips"] = addresses(ips.unwrap_or_default());
            Some(result)
        }
        "/node/stats/get-users-ip-list" => {
            let mut result = Value::Null;
            result["users"] = Value::Array(
                user_ips()
                    .into_iter()
                    .map(|(id, ips)| {
                        let mut user = Value::Null;
                        user["userId"] = Value::String(id);
                        user["ips"] = addresses(ips);
                        user
                    })
                    .collect(),
            );
            Some(result)
        }
        _ => None,
    }
}
