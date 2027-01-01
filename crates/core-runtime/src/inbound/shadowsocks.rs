//! shadowsocks as a server inbound (F5). Both AEAD families come out of the
//! outbound's own crypto: the legacy 2017 one (HKDF-SHA1 subkeys, a bare
//! address in the first chunk) and the 2022 one (blake3 session subkeys, a
//! sealed head with a timestamp and a length). Reference:
//! `sing-shadowsocks/shadowaead.Service.newConnection` and
//! `shadowaead_2022.Service.newConnection`.
//!
//! Legacy AEAD authenticates with each configured key. For 2022 AES the
//! identity header selects a key before the payload is authenticated.

pub(crate) mod udp2022;

use super::proxy::UserTable;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use tokio::sync::watch;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UdpSocket};

use super::tls::ServerTls;
use super::transport::{Accepted, Transport};
use crate::inbound::udp::{DEFAULT_UDP_TIMEOUT, DatagramFrame, Reply, StopHub, UdpHub};
use crate::inbound::{
    AnyRead, AnyStream, AnyWrite, ClientConn, Target, drive_authenticated, parse_listen,
};
use crate::logging;
use crate::outbound::shadowsocks::crypto::{
    AEAD_TAG, Cipher, Method, derive_subkey, identity_subkey, master_key, random_bytes, user_id,
};
use crate::outbound::urltest::parse_duration;
use crate::route::Router;

/// The 2022 head carries the client's clock; the reference allows 30 seconds.
pub(crate) const TIMESTAMP_WINDOW_SECS: u64 = 30;

#[derive(Clone, PartialEq)]
struct Account {
    name: Option<String>,
    key: Arc<Vec<u8>>,
}

struct Accounts {
    method: Method,
    server: Option<Vec<u8>>,
    users: HashMap<[u8; 16], Account>,
}

pub(crate) fn check_users(obj: &Value, at: &str) -> anyhow::Result<()> {
    accounts(obj, at).map(|_| ())
}

fn accounts(obj: &Value, at: &str) -> anyhow::Result<Accounts> {
    let method = obj
        .get("method")
        .and_then(Value::as_str)
        .and_then(Method::parse)
        .ok_or_else(|| anyhow::anyhow!("{at}: method not implemented"))?;
    let key = |entry: &Value| -> anyhow::Result<Vec<u8>> {
        let password = entry
            .get("password")
            .and_then(Value::as_str)
            .filter(|pw| !pw.is_empty())
            .ok_or_else(|| anyhow::anyhow!("{at}: missing password"))?;
        let key = master_key(method, password)?;
        anyhow::ensure!(
            key.len() == method.key_len(),
            "{at}: the 2022 pre-shared key must be {} bytes, got {}",
            method.key_len(),
            key.len()
        );
        Ok(key)
    };
    let Some(list) = obj.get("users") else {
        return Ok(Accounts {
            method,
            server: None,
            users: HashMap::from([(
                [0; 16],
                Account {
                    name: None,
                    key: Arc::new(key(obj)?),
                },
            )]),
        });
    };
    let list = list
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow::anyhow!("{at}: empty user list"))?;
    let server = if method.is_2022() {
        anyhow::ensure!(
            method != Method::Blake3ChaCha20Poly1305 && obj.get("password").is_some(),
            "{at}: multi-user 2022 requires AES and a server password"
        );
        Some(key(obj)?)
    } else {
        None
    };
    let mut users = HashMap::with_capacity(list.len());
    for (i, entry) in list.iter().enumerate() {
        let key = key(entry)?;
        let name = entry
            .get("email")
            .or_else(|| entry.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| i.to_string());
        let id = user_id(&key);
        let user = Account {
            name: Some(name),
            key: Arc::new(key),
        };
        anyhow::ensure!(
            users.insert(id, user).is_none(),
            "{at}.users[{i}]: duplicate password"
        );
    }
    Ok(Accounts {
        method,
        server,
        users,
    })
}

impl Accounts {
    /// Each attempt needs the original encrypted bytes, including after an
    /// authentication failure. Scratch space is reused for every candidate.
    fn open(
        &self,
        salt: &[u8],
        encrypted: &[u8],
        scratch: &mut [u8],
        hint: Option<&[u8; 16]>,
    ) -> io::Result<([u8; 16], Account, Cipher)> {
        // A UDP source can change users. Always authenticate against the
        // current table and fall back to the remaining accounts on a miss.
        let first = hint.and_then(|id| self.users.get_key_value(id));
        for (id, account) in first
            .into_iter()
            .chain(self.users.iter().filter(|(id, _)| Some(*id) != hint))
        {
            let (key, len) = derive_subkey(self.method, &account.key, salt);
            let cipher = Cipher::new(self.method, &key[..len]);
            scratch.copy_from_slice(encrypted);
            if cipher.open_slice(0, scratch).is_ok() {
                return Ok((*id, account.clone(), cipher));
            }
        }
        Err(io::Error::other("invalid shadowsocks header"))
    }

    fn identity(&self, salt: &[u8], mut block: [u8; 16]) -> io::Result<([u8; 16], Account)> {
        use aes::cipher::{BlockDecrypt, KeyInit};
        let id = if let Some(server) = &self.server {
            let key = identity_subkey(server, salt);
            if server.len() == 16 {
                aes::Aes128::new((&key[..16]).into()).decrypt_block((&mut block).into());
            } else {
                aes::Aes256::new((&key).into()).decrypt_block((&mut block).into());
            }
            block
        } else {
            [0; 16]
        };
        let user = self
            .users
            .get(&id)
            .ok_or_else(|| io::Error::other("unknown shadowsocks account"))?;
        Ok((id, user.clone()))
    }
}

type Hubs = HashMap<[u8; 16], (Account, StopHub)>;

enum UdpState {
    Aead(Hubs),
    Modern(udp2022::Server),
}

pub struct Shadowsocks {
    connections: super::Connections,
    drain: tokio::sync::oneshot::Receiver<super::udp::Drain>,
    listener: Option<Arc<TcpListener>>,
    proxy_protocol: bool,
    udp_socket: Option<Arc<UdpSocket>>,
    udp_state: Option<Arc<tokio::sync::Mutex<UdpState>>>,
    tag: String,
    router: Arc<Router>,
    uot: watch::Sender<bool>,
    users: watch::Sender<Accounts>,
    tls: Option<Arc<ServerTls>>,
    transport: Option<Arc<Transport>>,
    udp_timeout: std::time::Duration,
}

impl Shadowsocks {
    pub(crate) fn users(&self) -> UserTable {
        UserTable::new(&self.users, accounts, |t| &t.users, |t| &mut t.users)
    }

    pub async fn bind(obj: &Value, router: Arc<Router>) -> anyhow::Result<Self> {
        Self::bind_with(obj, router, &mut Default::default())
    }

    pub(crate) fn bind_with(
        obj: &Value,
        router: Arc<Router>,
        sockets: &mut super::Sockets,
    ) -> anyhow::Result<Self> {
        let object = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("inbound: must be an object"))?;
        let tag = object
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("shadowsocks")
            .to_string();
        let at = format!("inbound[{tag}]");
        for (field, why) in [
            ("destinations", "shadowsocks relays"),
            ("managed", "managed shadowsocks servers"),
        ] {
            if object.contains_key(field) {
                anyhow::bail!("{at}: {why} are not implemented by this server");
            }
        }
        let users = sockets.sessions.users(|| accounts(obj, &at))?;
        let method = users.borrow().method;
        let listen = parse_listen(object, &at)?;
        let (listener, udp_socket) = sockets.pair(SocketAddr::from(listen), object)?;
        let udp_timeout = parse_duration(
            object.get("udp_timeout"),
            DEFAULT_UDP_TIMEOUT,
            &format!("{at}: udp_timeout"),
        )?;
        Ok(Self {
            connections: sockets.sessions.connections(),
            drain: sockets.drain_request(),
            listener,
            proxy_protocol: object
                .get("proxy_protocol")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            udp_state: udp_socket.as_ref().map(|sock| {
                sockets.udp_state(|| {
                    tokio::sync::Mutex::new(
                        if matches!(method, Method::Blake3Aes128Gcm | Method::Blake3Aes256Gcm) {
                            UdpState::Modern(udp2022::Server::new(
                                sock,
                                router.clone(),
                                udp_timeout,
                                &users.borrow(),
                            ))
                        } else {
                            UdpState::Aead(HashMap::new())
                        },
                    )
                })
            }),
            udp_socket,
            tag,
            router,
            uot: sockets
                .sessions
                .uot
                .get_or_insert_with(|| watch::Sender::new(obj["uot"] == true))
                .clone(),
            users,
            tls: ServerTls::from_inbound(obj, &at)?,
            transport: Transport::from_inbound(obj, &at)?.map(Arc::new),
            udp_timeout,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.listener {
            Some(tcp) => tcp.local_addr(),
            None => self.udp_socket.as_ref().expect("UDP listener").local_addr(),
        }
    }

    pub async fn serve(self) {
        let Self {
            connections,
            drain,
            listener,
            proxy_protocol,
            udp_socket,
            udp_state,
            tag,
            router,
            uot,
            users,
            tls,
            transport,
            udp_timeout,
        } = self;
        // The UDP half is joined into this future, not spawned beside it: a
        // task that outlives `serve` holds the port bound, and the next start
        // gets `EADDRINUSE` (issue #5).
        let (udp_router, udp_users, udp_tag) = (router.clone(), users.subscribe(), tag.clone());
        let retire = &tokio::sync::Notify::new();
        let udp = async move {
            let Some(udp) = udp_socket else {
                std::future::pending::<()>().await;
                return;
            };
            let state = udp_state.unwrap();
            // The receive loop owns the table until the port is handed back.
            match &mut *state.lock().await {
                UdpState::Modern(server) => {
                    udp2022::serve(server, udp, udp_users, udp_tag, retire).await
                }
                UdpState::Aead(hubs) => {
                    serve_udp(
                        hubs,
                        udp,
                        udp_users,
                        udp_router,
                        udp_timeout,
                        udp_tag,
                        retire,
                    )
                    .await
                }
            }
        };
        let tcp = async move {
            let Some(listener) = listener else {
                return std::future::pending::<()>().await;
            };
            let mut connections = connections.lock().await;
            loop {
                match listener.accept().await {
                    Ok((mut stream, peer)) => {
                        let _ = stream.set_nodelay(true);
                        let users = users.subscribe();
                        let uot = uot.subscribe();
                        let tag = tag.clone();
                        let router = Arc::clone(&router);
                        let tls = tls.clone();
                        let transport = transport.clone();
                        while connections.try_join_next().is_some() {}
                        connections.spawn(async move {
                            let Some(peer) =
                                super::proxy_protocol::source(&mut stream, peer, proxy_protocol)
                                    .await
                            else {
                                return;
                            };
                            let local = stream.local_addr().unwrap_or(peer);
                            let result = async {
                                if let Some(transport) = transport {
                                    let stream: AnyStream = match tls {
                                        Some(tls) => Box::new(
                                            tls.accept_from(stream, Some((peer, local))).await?,
                                        ),
                                        None => Box::new(stream),
                                    };
                                    let Accepted::Once(stream, forwarded) =
                                        transport.accept(stream).await.map_err(io::Error::other)?
                                    else {
                                        return Err(io::Error::other(
                                            "shadowsocks: expected WebSocket",
                                        ));
                                    };
                                    handle(
                                        stream,
                                        forwarded.unwrap_or(peer),
                                        local,
                                        uot,
                                        users,
                                        tag,
                                        router,
                                    )
                                    .await
                                } else if let Some(tls) = tls {
                                    let stream =
                                        tls.accept_from(stream, Some((peer, local))).await?;
                                    handle(stream, peer, local, uot, users, tag, router).await
                                } else {
                                    handle(stream, peer, local, uot, users, tag, router).await
                                }
                            }
                            .await;
                            if let Err(err) = result {
                                logging::debug(format_args!("shadowsocks {peer}: {err}"));
                            }
                        });
                    }
                    Err(err) => {
                        super::serve_stalled("shadowsocks accept", &err).await;
                    }
                }
            }
        };
        super::udp::serve_pair(tcp, udp, drain, retire).await;
    }
}

async fn serve_udp(
    hubs: &mut Hubs,
    sock: Arc<UdpSocket>,
    mut users: watch::Receiver<Accounts>,
    router: Arc<Router>,
    timeout: std::time::Duration,
    tag: String,
    retire: &tokio::sync::Notify,
) {
    struct Pending {
        id: [u8; 16],
        flow: (SocketAddr, SocketAddr),
        route: std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send>>,
    }

    let mut pending = VecDeque::<Pending>::new();
    let mut draining = false;
    let mut cleanup = tokio::time::interval(std::time::Duration::from_secs(1));
    let mut buf = vec![0u8; 65535];
    let mut scratch = vec![0u8; 65535];
    let local = sock.local_addr().ok();
    let method = users.borrow().method;
    let salt_len = method.salt_len();
    // Bound the recent-peer index independently of the profile size. At
    // most 48 KiB of address/ID pairs per listener, no keys or sessions.
    let mut peers = lru::LruCache::new(std::num::NonZeroUsize::new(1024).unwrap());
    hubs.retain(|id, (user, _)| users.borrow().users.get(id) == Some(user));
    loop {
        let datagram = tokio::select! {
            biased;
            changed = users.changed() => {
                if changed.is_err() { return; }
                let table = users.borrow_and_update();
                peers.clear();
                hubs.retain(|id, (user, _)| table.users.get(id) == Some(user));
                pending.retain(|p| hubs.contains_key(&p.id));
                continue;
            }
            _ = retire.notified(), if !draining => {
                draining = true;
                pending.retain(|p| {
                    let (_, hub) = &hubs[&p.id];
                    hub.0.has_active_flow(p.flow.0, p.flow.1)
                });
                cleanup.reset_immediately();
                continue;
            }
            _ = cleanup.tick(), if draining || !hubs.is_empty() => {
                hubs.retain(|id, (_, hub)| {
                    let idle = if draining { hub.0.is_idle() } else { hub.0.mux_finished() };
                    !idle || pending.iter().any(|p| p.id == *id)
                });
                if draining {
                    if hubs.is_empty() { return; }
                } else {
                    cleanup.reset_after(super::udp::SWEEP_INTERVAL);
                }
                continue;
            }
            _ = async { pending.front_mut().unwrap().route.as_mut().await }, if !pending.is_empty() => {
                pending.pop_front();
                continue;
            }
            // At most one backlog per listener (under 4 MiB of payloads).
            received = sock.recv_from(&mut buf), if pending.len() < super::udp::UDP_BACKLOG_MAX => received,
        };
        let (n, peer) = match datagram {
            Ok(res) => res,
            Err(e) => {
                logging::debug(format_args!("shadowsocks udp recv: {e}"));
                continue;
            }
        };
        let packet = &mut buf[..n];
        if packet.len() < salt_len + 16 + 7 {
            continue;
        }
        let (salt, encrypted) = packet.split_at(salt_len);
        let Ok((id, user, _)) = users.borrow().open(
            salt,
            encrypted,
            &mut scratch[..encrypted.len()],
            peers.peek(&peer),
        ) else {
            continue;
        };
        let plaintext = &scratch[..encrypted.len() - AEAD_TAG];
        let (destination, addr_len) = match decode_target(plaintext) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let payload = &plaintext[addr_len..];

        if users.borrow().users.get(&id) != Some(&user) || draining && !hubs.contains_key(&id) {
            continue;
        }
        peers.put(peer, id);
        let (account, hub) = hubs.entry(id).or_insert_with(|| {
            let hub = UdpHub::with_metadata(
                router.clone(),
                timeout,
                DatagramFrame::Shadowsocks,
                user.name.clone(),
                local,
                None,
            );
            (user, StopHub(hub))
        });
        let Ok(Some(key)) = hub.0.target_key(&destination) else {
            continue;
        };
        if draining && !hub.0.has_active_flow(peer, key.addr) {
            continue;
        }
        // A pending dial can already have published its socket. Only other
        // flows may bypass it while the first datagrams are still being sent.
        let flow = (peer, key.addr);
        if !pending.iter().any(|p| p.id == id && p.flow == flow)
            && hub.0.try_existing(peer, key.addr, payload)
        {
            continue;
        }
        let reply = Reply::Shadowsocks {
            socket: Arc::downgrade(&sock),
            method,
            master_key: Arc::clone(&account.key),
        };
        let hub = hub.0.clone();
        let tag = tag.clone();
        let payload = payload.to_vec();
        pending.push_back(Pending {
            id,
            flow,
            route: Box::pin(async move {
                let result = hub
                    .handle_routed(reply, peer, key.addr, &payload, &tag, &destination)
                    .await;
                drop(key);
                result
            }),
        });
    }
}

/// The head, and whatever the client pipelined behind it.
struct Head {
    destination: Target,
    /// plaintext already decrypted and not consumed by the head
    prefix: Vec<u8>,
    /// the request cipher's counter, which the payload stream carries on from
    counter: u64,
}

async fn handle<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    mut uot: watch::Receiver<bool>,
    mut users: watch::Receiver<Accounts>,
    tag: String,
    router: Arc<Router>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let method = users.borrow().method;
    let (salt, id, user, cipher, head) = super::before(super::handshake_deadline(), async {
        let mut salt = vec![0u8; method.salt_len()];
        stream.read_exact(&mut salt).await?;
        let (id, user, cipher, head) = if method.is_2022() {
            let mut identity = [0; 16];
            if users.borrow().server.is_some() {
                stream.read_exact(&mut identity).await?;
            }
            let (id, user) = users.borrow().identity(&salt, identity)?;
            let (key, len) = derive_subkey(method, &user.key, &salt);
            let mut cipher = Cipher::new(method, &key[..len]);
            let head = read_2022_head(&mut stream, &mut cipher).await?;
            (id, user, cipher, head)
        } else {
            let mut length = [0; 2 + AEAD_TAG];
            let mut decoded = [0; 2 + AEAD_TAG];
            stream.read_exact(&mut length).await?;
            let (id, user, mut cipher) = users.borrow().open(&salt, &length, &mut decoded, None)?;
            let len = u16::from_be_bytes([decoded[0], decoded[1]]);
            if len == 0 || len > method.max_chunk() {
                return Err(io::Error::other("invalid chunk length"));
            }
            let head = read_legacy_head(&mut stream, &mut cipher, len as usize).await?;
            (id, user, cipher, head)
        };
        Ok((salt, id, user, cipher, head))
    })
    .await?;

    let (read_half, write_half) = tokio::io::split(stream);
    // whatever the head already decrypted is the first thing the reader hands
    // out: it sits at the front of the read buffer as an unread payload
    let prefix_len = head.prefix.len();
    let framed: AnyStream = Box::new(ServerStream {
        read: ChunkReader {
            inner: Box::new(read_half) as AnyRead,
            cipher,
            counter: head.counter,
            rbuf: head.prefix,
            rpos: prefix_len,
            rend: prefix_len,
            pos: 0,
            pend: prefix_len,
            want: 2 + AEAD_TAG,
            want_length: true,
            read_buf: read_buf(method),
        },
        write: ServerWriter {
            inner: Box::new(write_half) as AnyWrite,
            method,
            master_key: user.key.clone(),
            request_salt: salt,
            // the response salt is only drawn once there is something to send,
            // which is what the reference does
            session: None,
            flushing: None,
            spare: Vec::new(),
            consumed: 0,
        },
    });
    use crate::outbound::uot::{UOT_LEGACY_MAGIC, UOT_MAGIC};
    if let Target::Domain(host, _) = &head.destination
        && matches!(host.as_str(), UOT_MAGIC | UOT_LEGACY_MAGIC)
        && *uot.borrow_and_update()
        && let Some(name) = &user.name
    {
        tokio::select! {
            biased;
            // Even a quick off/on invalidates the old carrier.
            _ = uot.changed() => return Ok(()),
            _ = users.wait_for(|table| table.users.get(&id) != Some(&user)) => return Ok(()),
            _ = crate::clash_state::carrier_kicked(name, peer.ip()) => return Ok(()),
            result = super::proxy::relay_uot(framed, peer, local, &tag, router, name, host == UOT_MAGIC) => return result,
        }
    }
    logging::info(format_args!(
        "shadowsocks inbound connection to {}",
        head.destination
    ));
    let relay = drive_authenticated(
        ClientConn::framed(framed, local),
        peer,
        head.destination,
        &tag,
        &router,
        user.name.clone(),
    );
    tokio::select! {
        biased;
        _ = users.wait_for(|table| table.users.get(&id) != Some(&user)) => Ok(()),
        result = relay => result,
    }
}

/// `[type=0][epoch u64][varLen u16]`, then `varLen` bytes holding the address,
/// the padding length, the padding and whatever payload the client pipelined
/// behind them. Neither block carries a length prefix: the 2022 client seals
/// them straight off the session key (`shadowio.Writer.Encrypt`), and only what
/// follows them is chunked.
async fn read_2022_head<S>(stream: &mut S, cipher: &mut Cipher) -> io::Result<Head>
where
    S: AsyncRead + Unpin,
{
    let mut counter = 0;
    let fixed = read_sealed(stream, cipher, &mut counter, 11).await?;
    if fixed.first() != Some(&0) {
        return Err(io::Error::other("bad header type"));
    }
    let epoch = i64::from_be_bytes(fixed[1..9].try_into().expect("8 bytes"));
    if now_secs().abs_diff(epoch) > TIMESTAMP_WINDOW_SECS {
        return Err(io::Error::other("bad timestamp"));
    }
    let var_len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
    if var_len < 2 {
        return Err(io::Error::other("bad header"));
    }
    let var = read_sealed(stream, cipher, &mut counter, var_len).await?;
    let (destination, at) = decode_target(&var)?;
    let padding_len = var
        .get(at..at + 2)
        .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        .ok_or_else(|| io::Error::other("bad padding length"))?;
    // the padding has to be there, and at least a byte of it: that is all the
    // reference asks for
    if at + 2 + padding_len > var.len() || (padding_len == 0 && var.len() == at + 2) {
        return Err(io::Error::other("no padding"));
    }
    Ok(Head {
        destination,
        prefix: var[at + 2 + padding_len..].to_vec(),
        counter,
    })
}

/// The legacy head is the bare address; the client puts it in the first chunk.
async fn read_legacy_head<S>(stream: &mut S, cipher: &mut Cipher, len: usize) -> io::Result<Head>
where
    S: AsyncRead + Unpin,
{
    let mut counter = 1;
    let first = read_sealed(stream, cipher, &mut counter, len).await?;
    let (destination, at) = decode_target(&first)?;
    Ok(Head {
        destination,
        prefix: first[at..].to_vec(),
        counter,
    })
}

/// SOCKS5-style address with the port last, as `SocksaddrSerializer` reads it.
/// Returns the target and how many bytes it took.
pub(crate) fn decode_target(buf: &[u8]) -> io::Result<(Target, usize)> {
    let short = || io::Error::new(io::ErrorKind::UnexpectedEof, "short address");
    match buf.first() {
        Some(0x01) => {
            let raw = buf.get(1..7).ok_or_else(short)?;
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&raw[..4]);
            Ok((
                Target::Ip(SocketAddr::from((
                    Ipv4Addr::from(octets),
                    u16::from_be_bytes([raw[4], raw[5]]),
                ))),
                7,
            ))
        }
        Some(0x03) => {
            let len = usize::from(*buf.get(1).ok_or_else(short)?);
            let host = buf.get(2..2 + len).ok_or_else(short)?;
            let port = buf.get(2 + len..4 + len).ok_or_else(short)?;
            Ok((
                Target::Domain(
                    String::from_utf8_lossy(host).into_owned(),
                    u16::from_be_bytes([port[0], port[1]]),
                ),
                4 + len,
            ))
        }
        Some(0x04) => {
            let raw = buf.get(1..19).ok_or_else(short)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[..16]);
            Ok((
                Target::Ip(SocketAddr::from((
                    Ipv6Addr::from(octets),
                    u16::from_be_bytes([raw[16], raw[17]]),
                ))),
                19,
            ))
        }
        _ => Err(io::Error::other("bad address type")),
    }
}

pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// A block sealed straight off the session key, with no length in front of it.
async fn read_sealed<S>(
    stream: &mut S,
    cipher: &mut Cipher,
    counter: &mut u64,
    len: usize,
) -> io::Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut payload = vec![0u8; len + AEAD_TAG];
    stream.read_exact(&mut payload).await?;
    cipher.open(*counter, &mut payload)?;
    *counter += 1;
    Ok(payload)
}

/// Seal one chunk onto `out`, the way `shadowaead.Writer.WriteChunk` does.
fn write_chunk(cipher: &mut Cipher, counter: &mut u64, out: &mut Vec<u8>, data: &[u8]) {
    let head = out.len();
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    cipher
        .seal_at(*counter, out, head)
        .expect("seal cannot fail");
    *counter += 1;
    write_sealed(cipher, counter, out, data);
}

/// A block sealed straight off the session key, with no length in front of it:
/// the 2022 head and the first payload on either side of it. Sealed where it
/// lands, so there is no copy to seal and another to append.
fn write_sealed(cipher: &mut Cipher, counter: &mut u64, out: &mut Vec<u8>, data: &[u8]) {
    let at = out.len();
    out.extend_from_slice(data);
    cipher.seal_at(*counter, out, at).expect("seal cannot fail");
    *counter += 1;
}

/// The payload side: the request cipher carried on from where the head left
/// it, plus whatever the head had already decrypted.
struct ChunkReader {
    inner: AnyRead,
    cipher: Cipher,
    counter: u64,
    /// Bytes off the wire that nothing has consumed yet: `rbuf[rpos..rend]`.
    /// Reads take as much as fits, so several chunks come in per syscall and
    /// each is opened where it sits.
    rbuf: Vec<u8>,
    rpos: usize,
    rend: usize,
    /// the plaintext being handed out: `rbuf[pos..pend]`
    pos: usize,
    pend: usize,
    /// the sealed block that has to be complete before it is opened, and
    /// whether it is a length rather than a payload
    want: usize,
    want_length: bool,
    /// what `rbuf` is grown to when the first record is waited for
    read_buf: usize,
}

/// Read buffer floor: on single-worker router runtimes, 48 KiB easily fits
/// several records while staying cache-resident on in-order Cortex-A55 cores.
/// Multi-core hosts use 256 KiB for maximum syscall amortization.
fn default_read_buf() -> usize {
    use crate::hardware::{HardwareProfile, MemoryTier};
    let hp = HardwareProfile::detect();
    match hp.mem_tier {
        MemoryTier::Constrained => 32 * 1024,
        MemoryTier::Router => 48 * 1024,
        MemoryTier::Midrange => 128 * 1024,
        MemoryTier::DesktopServer => {
            if hp.workers == 1 {
                48 * 1024
            } else {
                256 * 1024
            }
        }
    }
}

/// Every sealed block carries a tag; the wire overhead of one chunk is its length
/// block, the tag on that block and the tag on the payload.
const BLOCK_OVERHEAD: usize = 2 + AEAD_TAG + AEAD_TAG;

/// Read buffer big enough for one whole record of `method` plus the length block
/// of the next one.
fn read_buf(method: Method) -> usize {
    (usize::from(method.max_chunk()) + BLOCK_OVERHEAD).max(default_read_buf())
}

/// Most plaintext one write turns into a frame, sized to the relay's read so a
/// frame of several records leaves as one syscall.
fn write_frame_limit() -> usize {
    crate::hardware::HardwareProfile::detect().relay_buf_size
}

/// How much of `avail` one frame takes: whole chunks, and as much of
/// [`write_frame_limit()`] as fits in them.
fn frame_take(avail: usize, max_chunk: usize) -> usize {
    let room = write_frame_limit().max(max_chunk);
    let whole = avail.min(room) / max_chunk * max_chunk;
    whole.max(max_chunk).min(avail)
}

impl AsyncRead for ChunkReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while this.pos >= this.pend {
            // a block is only opened once every byte of it has arrived: the
            // counter moves with it, and a half-read block must not be able to
            // step over the bytes still in flight
            ready!(poll_fill(
                &mut this.inner,
                cx,
                &mut this.rbuf,
                &mut this.rpos,
                &mut this.rend,
                this.want,
                this.read_buf
            ))?;
            let at = this.rpos;
            this.cipher
                .open_slice(this.counter, &mut this.rbuf[at..at + this.want])?;
            this.counter += 1;
            if this.want_length {
                let len = usize::from(u16::from_be_bytes([this.rbuf[at], this.rbuf[at + 1]]));
                if len == 0 {
                    return Poll::Ready(Err(io::Error::other("zero-length chunk")));
                }
                this.rpos += this.want;
                this.want_length = false;
                this.want = len + AEAD_TAG;
                continue;
            }
            this.pos = at;
            this.pend = at + this.want - AEAD_TAG;
            this.rpos += this.want;
            this.want_length = true;
            this.want = 2 + AEAD_TAG;
        }
        let n = out.remaining().min(this.pend - this.pos);
        out.put_slice(&this.rbuf[this.pos..this.pos + n]);
        this.pos += n;
        Poll::Ready(Ok(()))
    }
}

/// Make `rbuf[*rpos..*rend]` at least `want` bytes across as many `Pending`s as
/// it takes. Only called with no payload left to hand out, so moving the unread
/// bytes to the front disturbs nothing.
#[allow(clippy::too_many_arguments)]
fn poll_fill(
    inner: &mut AnyRead,
    cx: &mut Context<'_>,
    rbuf: &mut Vec<u8>,
    rpos: &mut usize,
    rend: &mut usize,
    want: usize,
    read_buf: usize,
) -> Poll<io::Result<()>> {
    if *rend - *rpos >= want {
        return Poll::Ready(Ok(()));
    }
    if *rpos == *rend {
        *rpos = 0;
        *rend = 0;
    }
    let needed = want - (*rend - *rpos);
    if rbuf.len() < *rend + needed {
        if *rpos > 0 {
            rbuf.copy_within(*rpos..*rend, 0);
            *rend -= *rpos;
            *rpos = 0;
        }
        if rbuf.len() < *rend + needed {
            rbuf.resize((*rend + needed + 2 + AEAD_TAG).max(read_buf), 0);
        }
    }
    while *rend - *rpos < want {
        let mut read_buf = ReadBuf::new(&mut rbuf[*rend..]);
        match std::pin::Pin::new(&mut **inner).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "stream closed mid-chunk",
                    )));
                }
                *rend += n;
            }
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => {
                if *rpos == *rend && crate::hardware::is_memory_pressured() {
                    *rbuf = Vec::new();
                    *rpos = 0;
                    *rend = 0;
                }
                return Poll::Pending;
            }
        }
    }
    Poll::Ready(Ok(()))
}

struct ServerStream {
    read: ChunkReader,
    write: ServerWriter,
}

impl AsyncRead for ServerStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

/// The response side: a fresh salt, chunks under a subkey derived from it, and
/// for the 2022 family a sealed head that echoes the request salt. Both go out
/// with the first payload, which is the only shape a client can read.
struct ServerWriter {
    inner: AnyWrite,
    method: Method,
    master_key: Arc<Vec<u8>>,
    request_salt: Vec<u8>,
    /// the response cipher, drawn on the first write
    session: Option<(Cipher, u64)>,
    /// a frame being drained, and how much of the payload it covers
    flushing: Option<(Vec<u8>, usize)>,
    /// the last drained frame's buffer, kept for the next one
    spare: Vec<u8>,
    consumed: usize,
}

impl ServerWriter {
    /// The response salt, the 2022 head, and the first payload.
    fn open(&self, payload: &[u8]) -> io::Result<(Cipher, u64, Vec<u8>)> {
        let mut salt = vec![0u8; self.method.salt_len()];
        random_bytes(&mut salt)?;
        let subkey = derive_subkey(self.method, &self.master_key, &salt);
        let mut cipher = Cipher::new(self.method, &subkey.0[..subkey.1]);
        let mut counter = 0u64;
        let mut out = salt;
        // the 2022 head goes out as a bare sealed block, the way the client
        // reads it; the legacy one has no head at all
        let seal_first =
            |cipher: &mut Cipher, counter: &mut u64, out: &mut Vec<u8>, data: &[u8]| {
                if self.method.is_2022() {
                    write_sealed(cipher, counter, out, data);
                } else {
                    write_chunk(cipher, counter, out, data);
                }
            };
        if self.method.is_2022() {
            let mut head = Vec::with_capacity(11 + self.request_salt.len());
            head.push(0x01); // header type: server
            head.extend_from_slice(&now_secs().to_be_bytes());
            head.extend_from_slice(&self.request_salt);
            head.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            write_sealed(&mut cipher, &mut counter, &mut out, &head);
        }
        seal_first(&mut cipher, &mut counter, &mut out, payload);
        Ok((cipher, counter, out))
    }
}

impl AsyncWrite for ServerWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        loop {
            if let Some((frame, off)) = &mut this.flushing {
                while *off < frame.len() {
                    let n = ready!(
                        std::pin::Pin::new(&mut *this.inner).poll_write(cx, &frame[*off..])
                    )?;
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "shadowsocks: chunk write stalled",
                        )));
                    }
                    *off += n;
                }
                if let Some((frame, _)) = this.flushing.take() {
                    this.spare = frame;
                }
                return Poll::Ready(Ok(this.consumed));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut frame = std::mem::take(&mut this.spare);
            frame.clear();
            let max_chunk = usize::from(this.method.max_chunk());
            match &mut this.session {
                None => {
                    // the salt and the 2022 head go with the first payload,
                    // which stays one chunk
                    let take = buf.len().min(max_chunk);
                    let (cipher, counter, bytes) = this.open(&buf[..take])?;
                    this.session = Some((cipher, counter));
                    frame = bytes;
                    this.consumed = take;
                }
                Some((cipher, counter)) => {
                    let take = frame_take(buf.len(), max_chunk);
                    for segment in buf[..take].chunks(max_chunk) {
                        write_chunk(cipher, counter, &mut frame, segment);
                    }
                    this.consumed = take;
                }
            }
            this.flushing = Some((frame, 0));
        }
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}
