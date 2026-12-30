use crate::stats::Tags;
use crate::users::{Command, IGNORED_IPS};
use anyhow::{Context, Result};
use core_runtime::{ApplyMode, BoxInstance, clash_state};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};

#[derive(Clone)]
pub struct Control {
    requests: mpsc::Sender<Request>,
    ready: watch::Receiver<Option<Tags>>,
    profile: watch::Receiver<()>,
}

enum Action {
    Start(Value, watch::Receiver<Option<Tags>>),
    Stop,
    Users(Command, watch::Receiver<()>),
}

struct Request {
    action: Action,
    reply: oneshot::Sender<Result<bool>>,
}

impl Control {
    pub fn ready(&self) -> bool {
        !self.requests.is_closed() && self.ready.borrow().is_some()
    }

    pub fn tags(&self) -> Tags {
        self.ready.borrow().clone().unwrap_or_default()
    }

    // A slow upload started before a revocation must not restore the old access list.
    pub fn snapshot(&self) -> Self {
        let mut current = self.clone();
        current.ready.mark_unchanged();
        current.profile.mark_unchanged();
        current
    }

    async fn submit(&self, action: Action) -> Result<bool> {
        let (reply, result) = oneshot::channel();
        let slot = if matches!(action, Action::Start(..)) {
            self.requests
                .try_reserve()
                .context("node: control unavailable")?
        } else {
            self.requests
                .reserve()
                .await
                .context("node: control stopped")?
        };
        slot.send(Request { action, reply });
        result.await.context("node: control stopped")?
    }

    pub async fn start(&self, profile: Value) -> Result<()> {
        self.submit(Action::Start(profile, self.ready.clone()))
            .await
            .map(drop)
    }

    pub async fn stop(&self) -> Result<()> {
        self.submit(Action::Stop).await.map(drop)
    }

    pub async fn users(&self, command: Command) -> Result<bool> {
        self.submit(Action::Users(command, self.profile.clone()))
            .await
    }
}

async fn stop(active: &mut Option<BoxInstance>) {
    if let Some(mut instance) = active.take() {
        instance.shutdown_wait().await;
        core_runtime::dns::set_service(None);
    }
}

// Poll on the runtime's block_on thread. No network worker owns a configuration lock.
pub fn channel(disable_hash_check: bool) -> (Control, impl Future<Output = ()> + Send + 'static) {
    // At most one waiting profile while another is being applied.
    let (requests, mut queue) = mpsc::channel::<Request>(1);
    let (status, ready) = watch::channel(None::<Tags>);
    // Parallel patches share a profile, but cannot cross a full resynchronization.
    let (synced, profile) = watch::channel(());
    let owner = async move {
        let mut active = None;
        let mut accepted = Value::Null;
        let mut whitelist = None;
        while let Some(request) = queue.recv().await {
            let result = match request.action {
                Action::Start(mut data, revision) => {
                    // Check after dequeue, as the preceding update may just have committed.
                    if revision.has_changed().unwrap_or(true) {
                        let _ = request
                            .reply
                            .send(Err(anyhow::anyhow!("node: stale profile")));
                        continue;
                    }
                    drop(revision);
                    let profile = data["xrayConfig"].take();
                    let mut internals = data["internals"].take();
                    drop(data);
                    let mut tags = Tags::profile(&profile);
                    let mode = if disable_hash_check || internals["forceRestart"] == true {
                        ApplyMode::Force
                    } else if accepted["hashes"] == internals["hashes"] {
                        // Panel hashes omit some credentials. Confirm equality in the core.
                        ApplyMode::Compare
                    } else {
                        ApplyMode::Changed
                    };
                    // A disconnected request cannot cancel an accepted update. Shutdown can.
                    let result = tokio::select! {
                        biased;
                        _ = status.closed() => break,
                        result = core_runtime::apply_profile(&mut active, profile, mode) => result,
                    };
                    if result.is_ok() {
                        internals
                            .as_object_mut()
                            .unwrap()
                            .retain(|key, _| matches!(key.as_str(), "hashes" | "metadata"));
                        accepted = internals;
                        synced.send_replace(());
                        if status.borrow().is_none() {
                            crate::network::started();
                        }
                        tags.listeners(active.as_ref().unwrap());
                        status.send_replace(Some(tags));
                    } else if active.is_none() && status.borrow().is_some() {
                        accepted = Value::Null;
                        status.send_replace(None);
                    }
                    result.map(|_| true)
                }
                Action::Stop => {
                    status.send_replace(None);
                    accepted = Value::Null;
                    stop(&mut active).await;
                    Ok(true)
                }
                Action::Users(Command::Update(changes), revision) => {
                    let result = match active.as_mut() {
                        Some(instance) if !revision.has_changed().unwrap_or(true) => {
                            instance.update_users(changes).await
                        }
                        _ => Err(anyhow::anyhow!("node: full sync required")),
                    };
                    // Even an idempotent revoke invalidates older in-flight profiles.
                    if result.is_err() {
                        status.send_replace(None);
                        accepted = Value::Null;
                        stop(&mut active).await;
                    } else {
                        status.send_modify(|tags| {
                            tags.as_mut().unwrap().listeners(active.as_ref().unwrap())
                        });
                        // Only a full start supplies hashes for the complete profile.
                        accepted["hashes"] = Value::Null;
                    }
                    result.map(|_| true)
                }
                Action::Users(Command::Whitelist(next), _) => {
                    let changed = next.is_some() || whitelist.is_some();
                    whitelist = next;
                    Ok(changed)
                }
                Action::Users(Command::DropUsers(names), _) => {
                    clash_state::kick_users(&names, whitelist.as_deref().unwrap_or(&IGNORED_IPS));
                    Ok(true)
                }
                Action::Users(Command::DropIps(mut ips), _) => {
                    for ip in whitelist.as_deref().unwrap_or(&IGNORED_IPS) {
                        ips.remove(ip);
                    }
                    clash_state::kick_ips(&ips);
                    Ok(true)
                }
            };
            let _ = request.reply.send(result);
        }
        stop(&mut active).await;
    };
    (
        Control {
            requests,
            ready,
            profile,
        },
        owner,
    )
}
