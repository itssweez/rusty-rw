mod hooks;
mod nft;
mod resolve;
mod torrent;

pub use nft::recover;

use crate::users::IGNORED_IPS;
use anyhow::{Context, Result};
use core_runtime::{BoxInstance, clash_state};
use serde_json::{Value, json};
use std::net::IpAddr;
use tokio::{sync::oneshot, task::JoinHandle};

pub struct Plugins {
    config: Value,
    pub whitelist: Vec<IpAddr>,
    worker: Option<(oneshot::Sender<()>, JoinHandle<()>)>,
    post: Option<JoinHandle<()>>,
    recreated: bool,
}

fn rules(config: &Value) -> Value {
    let blocker = &config["torrentBlocker"];
    let mut settings = json!({"enabled":false,"includeRuleTags":[],"rulePosition":0});
    if blocker["enabled"] == true {
        settings["enabled"] = true.into();
        settings["rulePosition"] = blocker["rulePlacement"].as_u64().unwrap_or_default().into();
        if let Some(tags) = blocker.get("includeRuleTags") {
            settings["includeRuleTags"] = tags.clone();
        }
    }
    settings
}

impl Plugins {
    pub fn new() -> Self {
        Self {
            config: Value::Null,
            whitelist: IGNORED_IPS.to_vec(),
            worker: None,
            post: None,
            recreated: false,
        }
    }

    pub fn prepare(&self, profile: Value, paths: Value, cold: bool) -> Result<Value> {
        let root = core_runtime::panel::embedded(profile, rules(&self.config), paths)?;
        if cold {
            hooks::pre_start(&self.config)?;
        }
        Ok(root)
    }

    fn listen(&mut self) {
        let blocker = &self.config["torrentBlocker"];
        if blocker["enabled"] == true {
            let (tx, rx) = oneshot::channel();
            self.worker = Some((
                tx,
                tokio::spawn(torrent::run(blocker.clone(), self.whitelist.clone(), rx)),
            ));
        }
    }

    pub fn started(&mut self, metadata: &Value) {
        self.listen();
        if hooks::post_enabled(&self.config) {
            let config = json!({"postStart":self.config["postStart"]});
            let metadata = metadata.clone();
            self.post = Some(tokio::spawn(async move {
                hooks::post_start(&config, &metadata).await
            }));
        }
    }

    async fn pause(&mut self) {
        if let Some((tx, worker)) = self.worker.take() {
            let _ = tx.send(());
            let _ = worker.await;
        }
    }

    pub async fn stop(&mut self) {
        self.pause().await;
        if let Some(post) = self.post.take() {
            post.abort();
        }
        drop(clash_state::take_flights());
    }

    // Explicit panel stop discards the plugin configuration. An internal
    // stop awaiting a fresh profile keeps the last confirmed settings.
    pub async fn reset(&mut self) -> Result<()> {
        self.stop().await;
        *self = Self::new();
        nft::sync(&Value::Null).await
    }

    pub async fn shutdown(&mut self) {
        if let Err(e) = self.reset().await {
            eprintln!("nft cleanup: {e:#}");
        }
    }

    fn set_config(&mut self, config: Value) {
        if self.config["postStart"] != config["postStart"]
            && let Some(post) = self.post.take()
        {
            post.abort();
        }
        self.config = config;
    }

    pub async fn sync(&mut self, plugin: Value, active: &mut Option<BoxInstance>) -> Result<bool> {
        if plugin.is_null() && self.config.is_null() {
            return Ok(false);
        }
        let (config, whitelist) =
            tokio::task::spawn_blocking(move || resolve::resolve(plugin)).await??;
        // Hook changes must preserve queued events, deduplication and timed nft blocks.
        if !self.recreated
            && !self.config.is_null()
            && !config.is_null()
            && self.whitelist == whitelist
            && ["torrentBlocker", "ingressFilter", "egressFilter"]
                .into_iter()
                .all(|key| self.config[key] == config[key])
        {
            self.set_config(config);
            return Ok(true);
        }
        self.pause().await;
        let result = async {
            let old = rules(&self.config);
            let next = rules(&config);
            let changed = old != next;
            if changed && let Some(instance) = active.as_mut() {
                if next["enabled"] == true {
                    nft::check(&config).await?;
                }
                instance.set_torrent(next).await?;
            }
            if let Err(error) = nft::sync(&config).await {
                if changed
                    && let Some(instance) = active.as_mut()
                    && instance.set_torrent(old).await.is_err()
                {
                    active.take().unwrap().shutdown_wait().await;
                    core_runtime::dns::set_service(None);
                }
                return Err(error);
            }
            self.set_config(config);
            self.whitelist = whitelist;
            self.recreated = false;
            drop(clash_state::take_flights());
            Ok(true)
        }
        .await;
        if active.is_some() {
            self.listen();
        }
        result
    }

    pub async fn command(&mut self, path: &str, data: &Value, running: bool) -> Result<bool> {
        let response = nft::command(path, data).await.context("ips")?;
        if !response {
            return Ok(false);
        }
        if path.ends_with("/recreate-tables") {
            self.recreated = true;
            if running {
                self.pause().await;
                self.listen();
            }
        }
        if path.ends_with("/block-ips") {
            let ips = data["ips"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["ip"].as_str()?.parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical())
                .filter(|ip| !self.whitelist.contains(ip))
                .collect();
            clash_state::kick_ips(&ips);
        }
        Ok(true)
    }
}
