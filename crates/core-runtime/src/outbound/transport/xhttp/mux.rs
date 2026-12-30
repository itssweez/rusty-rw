//! Shared XHTTP connections. One lease represents one tunnel. Its GET and
//! uploads share the request budget, even when they run in different tasks.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use portable_atomic::AtomicU64;
use tokio::sync::Notify;

use super::super::xmux::XmuxConfig;
use super::{AnyStream, h3};

pub(super) enum Sender {
    H2(h2::client::SendRequest<Bytes>),
    H3(h3::Client),
}

struct Client {
    sender: Sender,
    active: AtomicUsize,
    requests: AtomicU64,
    expires: Option<Instant>,
}

impl Client {
    fn available(&self) -> bool {
        self.requests.load(Ordering::Relaxed) != 0
            && self.expires.is_none_or(|t| Instant::now() < t)
            && !matches!(&self.sender, Sender::H3(c) if c.closed())
    }

    fn take_request(&self) -> bool {
        self.available()
            && self
                .requests
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_ok()
    }
}

// Clones of the Arc share one active count. A retiring connection lives until
// its final stream ends. In particular H3 must retain the last SendRequest.
pub(super) struct Lease(Arc<Client>);

impl Lease {
    pub(super) fn sender(&self) -> &Sender {
        &self.0.sender
    }

    pub(super) fn take_request(&self) -> bool {
        self.0.take_request()
    }

    pub(super) fn retire(&self) {
        self.0.requests.store(0, Ordering::Relaxed);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Entry {
    client: Arc<Client>,
    uses: u64,
}

#[derive(Default)]
struct State {
    clients: Vec<Entry>,
    dialing: usize,
}

pub(super) struct Pool {
    config: XmuxConfig,
    connections: usize,
    concurrency: usize,
    state: Mutex<State>,
    changed: Notify,
}

pub(super) enum Checkout<'a> {
    Reuse(Arc<Lease>),
    Dial(Reservation<'a>),
}

// A cancelled handshake must free its slot for waiters.
pub(super) struct Reservation<'a>(&'a Pool);

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().dialing -= 1;
        self.0.changed.notify_waiters();
    }
}

impl Pool {
    pub(super) fn new(config: XmuxConfig) -> Self {
        Self {
            config,
            connections: config.max_connections.roll() as usize,
            concurrency: config.max_concurrency.roll() as usize,
            state: Mutex::default(),
            changed: Notify::new(),
        }
    }

    fn checkout(&self) -> Option<Checkout<'_>> {
        let mut state = self.state.lock().unwrap();
        state
            .clients
            .retain(|entry| entry.uses > 0 && entry.client.available());
        if self.connections > 0 && state.clients.len() + state.dialing < self.connections {
            state.dialing += 1;
            return Some(Checkout::Dial(Reservation(self)));
        }
        let active = |entry: &Entry| entry.client.active.load(Ordering::Relaxed);
        if let Some(entry) = state
            .clients
            .iter_mut()
            .filter(|entry| self.concurrency == 0 || active(entry) < self.concurrency)
            .min_by_key(|entry| active(entry))
            && entry.client.take_request()
        {
            entry.uses -= 1;
            entry.client.active.fetch_add(1, Ordering::Relaxed);
            return Some(Checkout::Reuse(Arc::new(Lease(entry.client.clone()))));
        }
        if state.dialing != 0 && (self.connections > 0 || self.concurrency == 0) {
            return None;
        }
        state.dialing += 1;
        Some(Checkout::Dial(Reservation(self)))
    }

    pub(super) async fn acquire(&self) -> Checkout<'_> {
        loop {
            let notified = self.changed.notified();
            if let Some(result) = self.checkout() {
                return result;
            }
            notified.await;
        }
    }

    pub(super) fn insert(&self, sender: Sender) -> Arc<Lease> {
        let client = Arc::new(Client {
            sender,
            active: AtomicUsize::new(1),
            requests: AtomicU64::new(self.config.h_max_request_times.limit() - 1),
            expires: self.config.expires(),
        });
        let uses = self.config.c_max_reuse_times.limit() - 1;
        if uses != 0 && client.available() {
            self.state.lock().unwrap().clients.push(Entry {
                client: client.clone(),
                uses,
            });
        }
        Arc::new(Lease(client))
    }

    pub(super) fn keep_alive(&self, default: u64) -> Option<Duration> {
        match self.config.keep_alive_period {
            ..0 => None,
            0 => Some(Duration::from_secs(default)),
            secs => Some(Duration::from_secs(secs as u64)),
        }
    }

    pub(super) async fn h2(&self, stream: AnyStream) -> io::Result<Sender> {
        let (sender, mut connection) = super::super::h2io::client_builder()
            .handshake(stream)
            .await
            .map_err(io::Error::other)?;
        let interval = self.keep_alive(45);
        tokio::spawn(async move {
            if let Some(period) = interval
                && let Some(mut ping) = connection.ping_pong()
            {
                let pings = async move {
                    loop {
                        tokio::time::sleep(period).await;
                        if !matches!(
                            tokio::time::timeout(
                                Duration::from_secs(15),
                                ping.ping(h2::Ping::opaque())
                            )
                            .await,
                            Ok(Ok(_))
                        ) {
                            break;
                        }
                    }
                };
                tokio::select! {
                    _ = pings => {},
                    _ = connection => {},
                }
            } else {
                let _ = connection.await;
            }
        });
        Ok(Sender::H2(sender))
    }
}
