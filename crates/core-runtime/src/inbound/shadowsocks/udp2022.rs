//! SIP022 AES UDP sessions and SIP023 single-port identity headers.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use std::collections::{HashMap, hash_map::Entry};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use super::{Account, Accounts, TIMESTAMP_WINDOW_SECS, decode_target, now_secs};
use crate::fastgcm::Gcm;
use crate::inbound::Target;
use crate::inbound::udp::{DatagramFrame, Reply, StopHub, UdpHub};
use crate::outbound::shadowsocks::crypto::{AEAD_TAG, Method, derive_subkey, random_bytes};
use crate::route::Router;

// Do not evict a live replay filter when the table fills. Even with clock
// skew and whole-second timestamps every accepted packet must have expired.
const MAX_SESSIONS: usize = 8192;
pub(crate) const MIN_LIFETIME: Duration = Duration::from_secs(2 * TIMESTAMP_WINDOW_SECS + 1);

pub(crate) type SessionId = [u8; 8];
type UserId = [u8; 16];
type SessionKey = (UserId, SessionId);

#[derive(Clone, Copy, Default)]
pub(crate) struct Window {
    highest: u64,
    seen: u128,
}

impl Window {
    pub(crate) fn accept(&mut self, packet: u64) -> bool {
        if packet > self.highest {
            let advance = packet - self.highest;
            self.seen = if advance >= 128 {
                0
            } else {
                self.seen << advance
            };
            self.highest = packet;
        }
        let age = self.highest - packet;
        if age >= 128 || self.seen & (1 << age) != 0 {
            return false;
        }
        self.seen |= 1 << age;
        true
    }
}

pub(crate) enum HeaderKey {
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
}

impl HeaderKey {
    pub(crate) fn new(key: &[u8]) -> Self {
        match key.len() {
            16 => Self::Aes128(Box::new(aes::Aes128::new(key.into()))),
            32 => Self::Aes256(Box::new(aes::Aes256::new(key.into()))),
            _ => unreachable!("length checked at bind"),
        }
    }

    pub(crate) fn decrypt(&self, mut block: [u8; 16]) -> [u8; 16] {
        match self {
            Self::Aes128(key) => key.decrypt_block((&mut block).into()),
            Self::Aes256(key) => key.decrypt_block((&mut block).into()),
        }
        block
    }

    fn encrypt(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(key) => key.encrypt_block(block.into()),
            Self::Aes256(key) => key.encrypt_block(block.into()),
        }
    }

    pub(crate) fn seal(&self, body: &Gcm, packet: &mut Vec<u8>, with_identity: bool) {
        let (header, data) = packet.split_first_chunk_mut::<16>().unwrap();
        let data = if with_identity {
            let (id, data) = data.split_first_chunk_mut::<16>().unwrap();
            for (byte, mask) in id.iter_mut().zip(header.iter()) {
                *byte ^= mask;
            }
            self.encrypt(id);
            data
        } else {
            data
        };
        let tag = body.seal((&header[4..]).try_into().unwrap(), &[], data);
        self.encrypt(header);
        packet.extend_from_slice(&tag);
    }
}

pub(crate) fn session_key(method: Method, key: &[u8], id: &SessionId) -> Gcm {
    let (key, len) = derive_subkey(method, key, id);
    Gcm::new(&key[..len])
}

pub(crate) struct Response {
    socket: Weak<UdpSocket>,
    // Every destination on a session shares one packet counter and peer.
    state: Mutex<(SocketAddr, u64)>,
    client: SessionId,
    server: SessionId,
    header: HeaderKey,
    body: Gcm,
}

impl Response {
    fn seal(&self, framed: &[u8]) -> io::Result<(SocketAddr, Vec<u8>)> {
        let (peer, number) = {
            let mut state = self.state.lock().expect("ss2022 response");
            let current = *state;
            state.1 = state
                .1
                .checked_add(1)
                .ok_or_else(|| io::Error::other("packet counter exhausted"))?;
            current
        };
        let mut packet = Vec::with_capacity(16 + 19 + framed.len() + AEAD_TAG);
        packet.extend_from_slice(&self.server);
        packet.extend_from_slice(&number.to_be_bytes());
        packet.push(1);
        packet.extend_from_slice(&now_secs().to_be_bytes());
        packet.extend_from_slice(&self.client);
        packet.extend_from_slice(&[0, 0]); // no padding
        packet.extend_from_slice(framed);
        self.header.seal(&self.body, &mut packet, false);
        Ok((peer, packet))
    }

    pub(crate) async fn send(&self, framed: &[u8]) -> io::Result<()> {
        let (peer, packet) = self.seal(framed)?;
        let socket = self
            .socket
            .upgrade()
            .ok_or_else(|| io::Error::other("UDP listener stopped"))?;
        socket.send_to(&packet, peer).await.map(|_| ())
    }
}

struct Session {
    user: Account,
    last: Instant,
    window: Window,
    receive: Gcm,
    response: Arc<Response>,
    // Keep the flow key stable across port-only NAT rebinding.
    source: SocketAddr,
    hub: StopHub,
}

pub(super) struct Server {
    draining: bool,
    socket: Weak<UdpSocket>,
    local: Option<SocketAddr>,
    router: Arc<Router>,
    timeout: Duration,
    header: HeaderKey,
    sessions: HashMap<SessionKey, Session>,
    // Keep only the replay state across a rapid removal and re-addition.
    retired: HashMap<SessionKey, (Window, Instant)>,
}

impl Server {
    pub(super) fn new(
        socket: &Arc<UdpSocket>,
        router: Arc<Router>,
        timeout: Duration,
        users: &Accounts,
    ) -> Self {
        let key = users
            .server
            .as_deref()
            .unwrap_or_else(|| &users.users[&[0; 16]].key);
        Self {
            draining: false,
            socket: Arc::downgrade(socket),
            local: socket.local_addr().ok(),
            router,
            timeout: timeout.max(MIN_LIFETIME),
            header: HeaderKey::new(key),
            sessions: HashMap::new(),
            retired: HashMap::new(),
        }
    }

    fn update(&mut self, users: &Accounts) {
        self.sessions.retain(|key, session| {
            if users.users.get(&key.0) == Some(&session.user) {
                return true;
            }
            self.retired.insert(*key, (session.window, session.last));
            false
        });
    }

    fn expire(&mut self, now: Instant) {
        self.sessions
            .retain(|_, session| now.duration_since(session.last) < self.timeout);
        self.retired
            .retain(|_, (_, last)| now.duration_since(*last) < MIN_LIFETIME);
    }

    fn open<'a>(
        &mut self,
        users: &Accounts,
        peer: SocketAddr,
        packet: &'a mut [u8],
    ) -> Option<(SessionKey, &Session, Target, &'a [u8])> {
        let (encrypted, rest) = packet.split_first_chunk_mut::<16>()?;
        let header = self.header.decrypt(*encrypted);
        let client: SessionId = header[..8].try_into().unwrap();
        let number = u64::from_be_bytes(header[8..].try_into().unwrap());
        let (id, rest) = if users.server.is_some() {
            let (identity, body) = rest.split_first_chunk_mut::<16>()?;
            let mut id = self.header.decrypt(*identity);
            for (byte, mask) in id.iter_mut().zip(header) {
                *byte ^= mask;
            }
            (id, body)
        } else {
            ([0; 16], rest)
        };
        let account = users.users.get(&id)?;
        let (body, tag) = rest.split_last_chunk_mut::<AEAD_TAG>()?;
        let full = self.sessions.len() + self.retired.len() >= MAX_SESSIONS;
        let entry = self.sessions.entry((id, client));
        let mut new_key = None;
        let key = match &entry {
            Entry::Occupied(entry) => &entry.get().receive,
            Entry::Vacant(_) if self.draining => return None,
            Entry::Vacant(entry) if full && !self.retired.contains_key(entry.key()) => return None,
            Entry::Vacant(_) => new_key.insert(session_key(users.method, &account.key, &client)),
        };
        if body.len() < 11
            || !key.open(header[4..].try_into().unwrap(), &[], body, tag)
            || body[0] != 0
        {
            return None;
        }
        let timestamp = i64::from_be_bytes(body[1..9].try_into().unwrap());
        if now_secs().abs_diff(timestamp) > TIMESTAMP_WINDOW_SECS {
            return None;
        }
        let padding = u16::from_be_bytes([body[9], body[10]]) as usize;
        let data = body.get(11 + padding..)?;
        let (target, consumed) = decode_target(data).ok()?;
        if target.port() == 0 || matches!(&target, Target::Domain(h, _) if h.is_empty()) {
            return None;
        }

        // Authentication, timestamp and address checks must all precede any
        // change to the window or the reply address.
        let open_hub = || {
            StopHub(UdpHub::with_metadata(
                self.router.clone(),
                self.timeout,
                DatagramFrame::Shadowsocks,
                account.name.clone(),
                self.local,
                None,
            ))
        };
        let session = match entry {
            Entry::Occupied(entry) => {
                let session = entry.into_mut();
                if !session.window.accept(number) {
                    return None;
                }
                session
            }
            Entry::Vacant(entry) => {
                let mut window = self
                    .retired
                    .get(entry.key())
                    .map(|r| r.0)
                    .unwrap_or_default();
                if !window.accept(number) {
                    return None;
                }
                let mut server = [0; 8];
                random_bytes(&mut server).ok()?;
                if server == client {
                    return None;
                }
                let response = Arc::new(Response {
                    socket: self.socket.clone(),
                    state: Mutex::new((peer, 0)),
                    client,
                    server,
                    header: HeaderKey::new(&account.key),
                    body: session_key(users.method, &account.key, &server),
                });
                self.retired.remove(entry.key());
                entry.insert(Session {
                    user: account.clone(),
                    last: Instant::now(),
                    window,
                    receive: new_key.expect("new session"),
                    response,
                    source: peer,
                    hub: open_hub(),
                })
            }
        };
        if session.source.ip() != peer.ip() {
            // IP-based routing, IP limits and accounting must see the new
            // source, but the replay window and response counter survive.
            session.hub = open_hub();
            session.source = peer;
        }
        session.last = Instant::now();
        session.response.state.lock().expect("ss2022 response").0 = peer;
        Some(((id, client), session, target, &data[consumed..]))
    }
}

pub(super) async fn serve(
    server: &mut Server,
    socket: Arc<UdpSocket>,
    mut users: watch::Receiver<Accounts>,
    tag: String,
    retire: &tokio::sync::Notify,
) {
    server.draining = false;
    server.update(&users.borrow());
    let mut cleanup = tokio::time::interval(Duration::from_secs(10));
    let mut buf = vec![0u8; 65535];
    loop {
        if server.draining && server.sessions.is_empty() {
            return;
        }
        let received = tokio::select! {
            biased;
            changed = users.changed() => {
                if changed.is_err() { return; }
                server.update(&users.borrow_and_update());
                continue;
            }
            _ = retire.notified(), if !server.draining => {
                server.draining = true;
                continue;
            }
            _ = cleanup.tick() => {
                server.expire(Instant::now());
                continue;
            }
            received = socket.recv_from(&mut buf) => received,
        };
        let Ok((n, peer)) = received else { continue };
        let Some((key, session, target, payload)) =
            server.open(&users.borrow(), peer, &mut buf[..n])
        else {
            continue;
        };
        let hub = session.hub.0.clone();
        let reply = Reply::Shadowsocks2022(session.response.clone());
        let dispatch = hub.handle_target(reply, session.source, &target, payload, &tag);
        tokio::pin!(dispatch);
        // Revoke other sessions promptly without restarting this lookup or dial.
        loop {
            tokio::select! {
                biased;
                changed = users.changed() => {
                    if changed.is_err() { return; }
                    server.update(&users.borrow_and_update());
                    if !server.sessions.contains_key(&key) { break; }
                }
                _ = &mut dispatch => break,
            }
        }
    }
}
