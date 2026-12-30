use anyhow::{Context, Result};
use core_runtime::{ApplyMode, BoxInstance};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};

#[derive(Clone)]
pub struct Control {
    requests: mpsc::Sender<Request>,
    ready: watch::Receiver<bool>,
}

struct Request {
    profile: Option<(Value, watch::Receiver<bool>)>,
    reply: oneshot::Sender<Result<()>>,
}

impl Control {
    pub fn ready(&self) -> bool {
        !self.requests.is_closed() && *self.ready.borrow()
    }

    // A slow upload started before a stop must not restore the old access list.
    pub fn snapshot(&self) -> Self {
        let mut current = self.clone();
        current.ready.mark_unchanged();
        current
    }

    pub async fn start(&self, profile: Value) -> Result<()> {
        let (reply, result) = oneshot::channel();
        let slot = self
            .requests
            .try_reserve()
            .context("node: control unavailable")?;
        slot.send(Request {
            profile: Some((profile, self.ready.clone())),
            reply,
        });
        result.await.context("node: control stopped")?
    }

    pub async fn stop(&self) -> Result<()> {
        let (reply, result) = oneshot::channel();
        self.requests
            .send(Request {
                profile: None,
                reply,
            })
            .await
            .map_err(|_| anyhow::anyhow!("node: control stopped"))?;
        result.await.context("node: control stopped")?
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
    let (status, ready) = watch::channel(false);
    let owner = async move {
        let mut active = None;
        let mut accepted = Value::Null;
        while let Some(request) = queue.recv().await {
            let result = if let Some((mut data, revision)) = request.profile {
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
                    status.send_replace(true);
                } else if active.is_none() && *status.borrow() {
                    accepted = Value::Null;
                    status.send_replace(false);
                }
                result
            } else {
                status.send_replace(false);
                accepted = Value::Null;
                stop(&mut active).await;
                Ok(())
            };
            let _ = request.reply.send(result);
        }
        stop(&mut active).await;
    };
    (Control { requests, ready }, owner)
}
