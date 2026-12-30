//! A nonzero Xray Global ID can outlive the Mux stream carrying it.
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use super::proxy::User;
use super::udp::{DatagramFrame, Reply, StopHub, UdpHub};
use super::{AnyWrite, Target};
use crate::clash_state::{KickGuard, watch_kick};
use crate::route::Router;

type Users = watch::Receiver<HashMap<[u8; 16], User>>;
type Key = (String, [u8; 16], [u8; 8]);
const MAX_DETACHED: usize = 4096;
const MIGRATION_WINDOW: Duration = Duration::from_secs(60);

pub(crate) struct Registry {
    flows: Mutex<HashMap<Key, Weak<Flow>>>,
    detached: Arc<Semaphore>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            flows: Mutex::default(),
            detached: Arc::new(Semaphore::new(MAX_DETACHED)),
        }
    }
}

struct Writer {
    id: u16,
    stream: Arc<tokio::sync::Mutex<AnyWrite>>,
}

enum Owner {
    Live(Arc<Writer>),
    Waiting {
        token: Weak<Writer>,
        _permit: OwnedSemaphorePermit,
    },
    Closed,
}

impl Owner {
    fn owns(&self, writer: &Arc<Writer>) -> bool {
        matches!(self, Self::Live(current) if Arc::ptr_eq(current,writer))
    }

    fn waiting(&self, token: &Weak<Writer>) -> bool {
        matches!(self, Self::Waiting { token: current, .. } if Weak::ptr_eq(current,token))
    }
}

#[derive(Clone)]
pub(crate) struct ReturnPath(watch::Receiver<Owner>);

impl ReturnPath {
    pub(super) async fn send(&self, frame: &mut [u8]) -> io::Result<()> {
        let current = match &*self.0.borrow() {
            Owner::Live(current) => current.clone(),
            _ => return Ok(()),
        };
        let mut writer = current.stream.lock().await;
        if self.0.borrow().owns(&current) {
            frame[2..4].copy_from_slice(&current.id.to_be_bytes());
            writer.write_all(frame).await?;
        }
        Ok(())
    }
}

struct Flow {
    key: Key,
    router: Arc<Router>,
    users: Users,
    user: User,
    source: SocketAddr,
    // A kick also retires a detached Global ID, even before sniffing opens a flow.
    kick: Option<KickGuard>,
    hub: StopHub,
    writer: watch::Sender<Owner>,
}

impl Drop for Flow {
    fn drop(&mut self) {
        if self.key.2 != [0; 8] {
            let mut registry = self.router.xudp.flows.lock().unwrap();
            if registry
                .get(&self.key)
                .is_some_and(|slot| std::ptr::eq(slot.as_ptr(), self))
            {
                registry.remove(&self.key);
            }
        }
    }
}

pub(super) struct XudpSession {
    flow: Arc<Flow>,
    writer: Arc<Writer>,
    reply: Reply,
    target: Target,
}

impl XudpSession {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn new(
        target: Target,
        id: u16,
        global_id: [u8; 8],
        peer: SocketAddr,
        local: SocketAddr,
        tag: &str,
        router: &Arc<Router>,
        users: &Users,
        user: &User,
        reply: Reply,
    ) -> io::Result<Self> {
        let Reply::Stream(stream) = reply else {
            return Err(io::Error::other("xudp: expected stream"));
        };
        let writer = Arc::new(Writer { id, stream });
        let key = (tag.to_owned(), user.uuid, global_id);
        let create = || {
            Arc::new(Flow {
                key: key.clone(),
                router: router.clone(),
                users: users.clone(),
                user: user.clone(),
                source: peer,
                kick: (global_id != [0; 8]).then(|| watch_kick(&user.name, peer.ip())),
                hub: StopHub(UdpHub::with_metadata(
                    router.clone(),
                    Duration::ZERO,
                    DatagramFrame::Xudp(id),
                    Some(user.name.clone()),
                    Some(local),
                    Some(user.route()),
                )),
                writer: watch::Sender::new(Owner::Live(writer.clone())),
            })
        };
        let (flow, reply) = if global_id == [0; 8] {
            (create(), Reply::Stream(writer.stream.clone()))
        } else {
            let mut registry = router.xudp.flows.lock().unwrap();
            let previous = registry.get(&key).and_then(Weak::upgrade);
            // Re-evaluate access and routing on a different listener or source IP.
            let flow = match &previous {
                Some(active)
                    if active.users.same_channel(users)
                        && active.user == *user
                        && active.source.ip() == peer.ip()
                        && active.hub.0.local == Some(local)
                        && active
                            .kick
                            .as_ref()
                            .is_some_and(|kick| !kick.signal.is_closed())
                        && active.writer.send_if_modified(|slot| {
                            if matches!(slot, Owner::Closed) {
                                return false;
                            }
                            *slot = Owner::Live(writer.clone());
                            true
                        }) =>
                {
                    active.clone()
                }
                _ => {
                    let flow = create();
                    registry.insert(key, Arc::downgrade(&flow));
                    flow
                }
            };
            drop(registry);
            drop(previous);
            let path = ReturnPath(flow.writer.subscribe());
            (flow, Reply::Xudp(path))
        };
        Ok(Self {
            flow,
            writer,
            reply,
            target,
        })
    }

    pub(super) async fn send(&mut self, target: Option<Target>, data: &[u8]) -> io::Result<()> {
        if let Some(target) = target {
            self.target = target;
        }
        let flow = &self.flow;
        if !flow.writer.borrow().owns(&self.writer) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "xudp: session migrated",
            ));
        }
        flow.hub
            .0
            .handle_target(
                self.reply.clone(),
                flow.source,
                &self.target,
                data,
                &flow.key.0,
            )
            .await
    }

    pub(super) fn abort(&mut self) {
        if self.flow.writer.send_if_modified(|active| {
            if !active.owns(&self.writer) {
                return false;
            }
            *active = Owner::Closed;
            true
        }) {
            self.flow.hub.0.stop();
        }
    }
}

impl Drop for XudpSession {
    fn drop(&mut self) {
        let Some(kick) = &self.flow.kick else {
            return;
        };
        let mut users = self.flow.users.clone();
        if kick.signal.is_closed()
            || users.has_changed().is_err()
            || users.borrow().get(&self.flow.user.uuid) != Some(&self.flow.user)
        {
            self.abort();
            return;
        }
        // Bound the reconnect cache without refusing new, active UDP streams.
        let Ok(permit) = self.flow.router.xudp.detached.clone().try_acquire_owned() else {
            self.abort();
            return;
        };
        let token = Arc::downgrade(&self.writer);
        if !self.flow.writer.send_if_modified(|active| {
            if !active.owns(&self.writer) {
                return false;
            }
            *active = Owner::Waiting {
                token: token.clone(),
                _permit: permit,
            };
            true
        }) {
            return;
        }
        let flow = self.flow.clone();
        let kicked = kick.signal.clone();
        let mut owner = flow.writer.subscribe();
        // Only detached sessions need a timer. A rapid second handoff must
        // never let an earlier timer close the new transport's socket.
        tokio::spawn(async move {
            tokio::select! {
                _ = owner.wait_for(|state| !state.waiting(&token)) => return,
                _ = kicked.wait() => {},
                _ = users.wait_for(|table| table.get(&flow.user.uuid) != Some(&flow.user)) => {},
                _ = tokio::time::sleep(MIGRATION_WINDOW) => {},
            }
            if flow.writer.send_if_modified(|current| {
                if !current.waiting(&token) {
                    return false;
                }
                *current = Owner::Closed;
                true
            }) {
                flow.hub.0.stop();
            }
        });
    }
}
