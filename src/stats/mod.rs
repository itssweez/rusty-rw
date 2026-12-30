pub mod online;

use core_runtime::{
    BoxInstance,
    clash_state::{self, Counter, Group},
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;

#[derive(Default, Clone)]
pub struct Tags {
    inbounds: Vec<String>,
    outbounds: Vec<String>,
}

impl Tags {
    pub fn profile(profile: &Value) -> Self {
        let exits = profile["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|o| o["protocol"] != "blackhole" && o["protocol"] != "block")
            .chain(
                profile["reverse"]["portals"]
                    .as_array()
                    .into_iter()
                    .flatten(),
            )
            .chain(
                profile["routing"]["balancers"]
                    .as_array()
                    .into_iter()
                    .flatten(),
            );
        let outbounds = exits
            .filter_map(|o| o["tag"].as_str())
            .filter(|s| !s.is_empty() && !s.starts_with("RW_TB_RULE_"))
            .map(str::to_owned)
            .collect();
        Self {
            inbounds: Vec::new(),
            outbounds,
        }
    }

    pub fn listeners(&mut self, instance: &BoxInstance) {
        let tags = instance.inbound_addrs().iter().map(|(tag, _)| tag);
        if !self.inbounds.iter().eq(tags.clone()) {
            self.inbounds = tags.cloned().collect();
        }
    }
}

#[derive(Serialize)]
struct Response<T> {
    response: T,
}

#[derive(Serialize)]
struct User {
    username: String,
    uplink: u64,
    downlink: u64,
}

#[derive(Serialize)]
struct Users {
    users: Vec<User>,
}

fn tags(
    mut counters: HashMap<String, Counter>,
    names: Vec<String>,
    key: &str,
    tag: Option<&str>,
) -> Option<Value> {
    let item =
        |name: &str, bytes: Counter| json!({(key):name, "uplink":bytes.up, "downlink":bytes.down});
    if let Some(tag) = tag {
        let bytes = counters
            .remove(tag)
            .or_else(|| names.iter().any(|s| s == tag).then(Counter::default))?;
        return Some(item(tag, bytes));
    }
    for name in names {
        counters.entry(name).or_default();
    }
    Some(Value::Array(
        counters
            .into_iter()
            .map(|(name, bytes)| item(&name, bytes))
            .collect(),
    ))
}

pub fn traffic(group: Group, reset: bool, known: Tags) -> Option<(Vec<u8>, Option<u64>)> {
    let (stats, bank) = clash_state::snapshot(&group, reset);
    let response = match group {
        Group::Users => {
            let users = stats
                .users
                .into_iter()
                .map(|(username, bytes)| User {
                    username,
                    uplink: bytes.up,
                    downlink: bytes.down,
                })
                .collect();
            let body = serde_json::to_vec(&Response {
                response: Users { users },
            })
            .ok()?;
            return Some((body, bank));
        }
        Group::Inbounds(tag) => {
            let result = tags(stats.inbounds, known.inbounds, "inbound", tag.as_deref())?;
            if tag.is_some() {
                result
            } else {
                json!({"inbounds":result})
            }
        }
        Group::Outbounds(tag) => {
            let result = tags(stats.outbounds, known.outbounds, "outbound", tag.as_deref())?;
            if tag.is_some() {
                result
            } else {
                json!({"outbounds":result})
            }
        }
        Group::Combined => json!({
            "inbounds":tags(stats.inbounds,known.inbounds,"inbound",None)?,
            "outbounds":tags(stats.outbounds,known.outbounds,"outbound",None)?
        }),
    };
    Some((serde_json::to_vec(&Response { response }).ok()?, bank))
}
