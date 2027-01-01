use crate::{
    geodata::{self, Plan},
    plugins::Plugins,
    stats::Tags,
    users::Command,
};
use anyhow::{Context, Result};
use core_runtime::{ApplyMode, BoxInstance, clash_state, route::Router};
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::{Mutex, OwnedMutexGuard, mpsc, oneshot, watch};

#[derive(Clone)]
pub struct Control {
    requests: mpsc::Sender<Request>,
    ready: watch::Receiver<Option<Status>>,
    profile: watch::Receiver<()>,
    geo: watch::Receiver<Option<Arc<Geo>>>,
    gate: Arc<Mutex<()>>,
}

struct Status {
    tags: Tags,
    healthy: bool,
}

struct Geo {
    plan: Plan,
    paths: Value,
    router: Arc<Router>,
}

struct Candidate {
    plan: Plan,
    prepared: geodata::Prepared,
    // Keep the cache generation pinned until the owner commits or rejects it.
    _guard: OwnedMutexGuard<()>,
}

async fn refresh(current: Option<Arc<Geo>>, gate: Arc<Mutex<()>>) -> Result<Candidate> {
    let Some(geo) = current else {
        return std::future::pending().await;
    };
    let Some(delay) = geo.plan.schedule.as_ref().and_then(|s| s.delay()) else {
        return std::future::pending().await;
    };
    tokio::time::sleep(delay).await;
    let guard = gate.lock_owned().await;
    let prepared = geo
        .plan
        .prepare(Some(geo.router.clone()), &geo.paths)
        .await?;
    Ok(Candidate {
        plan: geo.plan.clone(),
        prepared,
        _guard: guard,
    })
}

enum Action {
    Start(
        Value,
        watch::Receiver<Option<Status>>,
        Option<Box<Candidate>>,
    ),
    Sync(Value),
    Nft(String, Value),
    Stop {
        reset_plugins: bool,
    },
    Users(Command, watch::Receiver<()>),
}

struct Request {
    action: Action,
    reply: oneshot::Sender<Result<bool>>,
}

impl Control {
    pub fn ready(&self) -> bool {
        !self.requests.is_closed() && self.ready.borrow().as_ref().is_some_and(|s| s.healthy)
    }

    pub fn tags(&self) -> Tags {
        self.ready
            .borrow()
            .as_ref()
            .map(|s| s.tags.clone())
            .unwrap_or_default()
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
        let plan = geodata::plan(&profile["xrayConfig"])?;
        let guard = self.gate.clone().try_lock_owned();
        let current = self.geo.borrow().clone();
        if guard.is_err() && current.as_ref().is_some_and(|geo| geo.plan == plan) {
            // Access updates can use the confirmed generation while HTTPS is pending.
            return self
                .submit(Action::Start(profile, self.ready.clone(), None))
                .await
                .map(drop);
        }
        let guard = guard.context("geodata: update pending")?;
        let router = current
            .as_ref()
            .filter(|geo| geo.plan.can_fetch(&plan))
            .map(|geo| geo.router.clone());
        let prepared = plan
            .prepare(
                router,
                current.as_ref().map_or(&Value::Null, |geo| &geo.paths),
            )
            .await
            .context("geodata")?;
        self.submit(Action::Start(
            profile,
            self.ready.clone(),
            Some(Box::new(Candidate {
                plan,
                prepared,
                _guard: guard,
            })),
        ))
        .await
        .map(drop)
    }

    pub async fn sync(&self, plugin: Value) -> Result<bool> {
        self.submit(Action::Sync(plugin)).await
    }

    pub async fn nft(&self, path: &str, data: Value) -> Result<bool> {
        self.submit(Action::Nft(path.to_owned(), data)).await
    }

    pub async fn stop(&self) -> Result<()> {
        self.submit(Action::Stop {
            reset_plugins: true,
        })
        .await
        .map(drop)
    }

    pub async fn suspend(&self) -> Result<()> {
        self.submit(Action::Stop {
            reset_plugins: false,
        })
        .await
        .map(drop)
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
pub fn channel(
    disable_hash_check: bool,
) -> (
    Control,
    oneshot::Sender<()>,
    impl Future<Output = ()> + Send + 'static,
) {
    let (shutdown, mut closing) = oneshot::channel();
    // At most one waiting profile while another is being applied.
    let (requests, mut queue) = mpsc::channel::<Request>(1);
    let (status, ready) = watch::channel(None::<Status>);
    // Parallel patches share a profile, but cannot cross a full resynchronization.
    let (synced, profile) = watch::channel(());
    let (geo_tx, geo) = watch::channel(None::<Arc<Geo>>);
    let gate = Arc::new(Mutex::new(()));
    let cache = gate.clone();
    let owner = async move {
        let mut active: Option<BoxInstance> = None;
        let mut accepted = Value::Null;
        let mut plugins = Plugins::new();
        let mut timer = Box::pin(refresh(None, cache.clone()));
        // Bound retries on a busy port without scanning listeners on every user change.
        let mut recovery = tokio::time::interval(std::time::Duration::from_secs(1));
        recovery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let request = tokio::select! {
                _ = &mut closing => break,
                _ = recovery.tick(), if active.is_some() => {
                    let result = active.as_mut().unwrap().recover_listeners().await;
                    status.send_if_modified(|status| {
                        let Some(current) = status else { return false };
                        if current.healthy == result.is_ok() {
                            return false;
                        }
                        current.healthy = result.is_ok();
                        if let Err(e) = result {
                            eprintln!("listener recovery: {e:#}");
                        }
                        true
                    });
                    continue;
                }
                item = queue.recv() => match item {
                    Some(request) => request,
                    None => break,
                },
                result = &mut timer => {
                    let result = async {
                        let next = result?;
                        let instance = active.as_mut().context("core stopped")?;
                        instance.set_geodata(next.prepared.paths().clone()).await?;
                        geo_tx.send_replace(Some(Arc::new(Geo {
                            plan: next.plan,
                            paths: next.prepared.commit(),
                            router: instance.router(),
                        })));
                        Ok::<_, anyhow::Error>(())
                    }.await;
                    if let Err(e) = result {
                        eprintln!("geodata refresh: {e:#}");
                    }
                    timer.set(refresh(geo_tx.borrow().clone(), cache.clone()));
                    continue;
                }
            };
            let result = match request.action {
                Action::Start(mut data, revision, candidate) => {
                    // Check after dequeue, as the preceding update may just have committed.
                    if revision.has_changed().unwrap_or(true) {
                        let _ = request
                            .reply
                            .send(Err(anyhow::anyhow!("node: stale profile")));
                        continue;
                    }
                    drop(revision);
                    // A refresh may have completed while this request was queued.
                    let (plan, prepared, _pin) = match candidate {
                        Some(next) => (next.plan, next.prepared, Some(next._guard)),
                        None => {
                            let geo = geo_tx.borrow();
                            let current = geo
                                .as_ref()
                                .expect("confirmed profile at the same revision");
                            (
                                current.plan.clone(),
                                geodata::Prepared::reuse(current.paths.clone()),
                                None,
                            )
                        }
                    };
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
                        _ = &mut closing => break,
                        result = async {
                            let root = plugins.prepare(profile, prepared.paths().clone(), active.is_none())?;
                            core_runtime::apply_prepared(&mut active, root, mode).await
                        } => result,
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
                            plugins.started(&accepted["metadata"]);
                        }
                        let current = Arc::new(Geo {
                            plan,
                            paths: prepared.commit(),
                            router: active.as_ref().unwrap().router(),
                        });
                        let previous = geo_tx.send_replace(Some(current.clone()));
                        if previous.is_none_or(|old| {
                            old.plan != current.plan
                                || old.paths != current.paths
                                || !Arc::ptr_eq(&old.router, &current.router)
                        }) {
                            timer.set(refresh(Some(current), cache.clone()));
                        }
                        tags.listeners(active.as_ref().unwrap());
                        status.send_replace(Some(Status {
                            tags,
                            healthy: true,
                        }));
                    } else if active.is_none() && status.borrow().is_some() {
                        accepted = Value::Null;
                        status.send_replace(None);
                    }
                    result.map(|_| true)
                }
                Action::Stop { reset_plugins } => {
                    status.send_replace(None);
                    accepted = Value::Null;
                    stop(&mut active).await;
                    if reset_plugins {
                        plugins.reset().await.map(|()| true)
                    } else {
                        Ok(true)
                    }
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
                            tags.as_mut()
                                .unwrap()
                                .tags
                                .listeners(active.as_ref().unwrap())
                        });
                        // Only a full start supplies hashes for the complete profile.
                        accepted["hashes"] = Value::Null;
                    }
                    result.map(|_| true)
                }
                Action::Sync(plugin) => plugins.sync(plugin, &mut active).await,
                Action::Nft(path, data) => plugins.command(&path, &data, active.is_some()).await,
                Action::Users(Command::DropUsers(names), _) => {
                    clash_state::kick_users(&names, &plugins.whitelist);
                    Ok(true)
                }
                Action::Users(Command::DropIps(mut ips), _) => {
                    for ip in &plugins.whitelist {
                        ips.remove(ip);
                    }
                    clash_state::kick_ips(&ips);
                    Ok(true)
                }
            };
            if active.is_none() && geo_tx.borrow().is_some() {
                status.send_replace(None);
                accepted = Value::Null;
                geo_tx.send_replace(None);
                timer.set(refresh(None, cache.clone()));
                plugins.stop().await;
            }
            let _ = request.reply.send(result);
        }
        stop(&mut active).await;
        plugins.shutdown().await;
    };
    (
        Control {
            requests,
            geo,
            gate,
            ready,
            profile,
        },
        shutdown,
        owner,
    )
}
