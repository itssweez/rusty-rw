use anyhow::{Context, Result};
use core_runtime::BoxInstance;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};

#[derive(Clone)]
pub struct Control {
    requests: mpsc::Sender<Request>,
    ready: watch::Receiver<bool>,
}

struct Request {
    profile: Option<Value>,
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
        anyhow::ensure!(!self.ready.has_changed()?, "node: stale profile");
        slot.send(Request {
            profile: Some(profile),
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
pub fn channel() -> (Control, impl Future<Output = ()> + Send + 'static) {
    // At most one waiting profile while another is being applied.
    let (requests, mut queue) = mpsc::channel::<Request>(1);
    let (status, ready) = watch::channel(false);
    let owner = async move {
        let mut active = None;
        while let Some(request) = queue.recv().await {
            let result = if let Some(profile) = request.profile {
                // A disconnected request cannot cancel an accepted update. Shutdown can.
                tokio::select! {
                    biased;
                    _ = status.closed() => break,
                    result = core_runtime::apply_profile(&mut active, profile) => result,
                }
            } else {
                status.send_replace(false);
                stop(&mut active).await;
                Ok(())
            };
            status.send_replace(active.is_some());
            let _ = request.reply.send(result);
        }
        stop(&mut active).await;
    };
    (Control { requests, ready }, owner)
}
