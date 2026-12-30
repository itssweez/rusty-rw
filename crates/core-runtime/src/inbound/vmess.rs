//! VMess server inbound. Shares header and body primitives with `outbound::vmess`.
//! For direct UDP each decoded VMess record supplies one datagram to the relay.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::watch;

use super::proxy::{Listener, Settings, UserTable};
use super::transport::Transport;
use super::udp::{CarrierActivity, relay_stream_datagrams};
use crate::inbound::{AnyStream, AnyWrite, ClientConn, Target, drive_authenticated};
use crate::logging;
use crate::outbound::vmess::framing::{BodyWriter, FrameAssembler};
use crate::outbound::vmess::kdf::{cmd_key, crc32_ieee, kdf, kdf16, parse_uuid};
use crate::outbound::vmess::wire::{derive_response_keys, gcm_open, gcm_seal};
use crate::route::Router;

const SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const SALT_HDR_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const SALT_HDR_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const SALT_HDR_KEY: &[u8] = b"VMess Header AEAD Key";
const SALT_HDR_IV: &[u8] = b"VMess Header AEAD Nonce";
const SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";

const COMMAND_TCP: u8 = 1;
const COMMAND_UDP: u8 = 2;
const COMMAND_MUX: u8 = 3;

const OPT_CHUNK_STREAM: u8 = 0x01;
const OPT_CHUNK_MASKING: u8 = 0x04;
const OPT_GLOBAL_PADDING: u8 = 0x08;
const OPT_AUTHENTICATED_LENGTH: u8 = 0x10;

/// The auth id carries the client's clock, so the reference allows two minutes
/// either way and remembers what it has seen for the same window.
const AUTH_WINDOW_SECS: i64 = 120;

/// The edge belongs to the window, one second past it does not.
fn timestamp_fresh(now: i64, timestamp: i64) -> bool {
    now.abs_diff(timestamp) <= AUTH_WINDOW_SECS as u64
}

/// One configured user. The auth id is an AES block encrypted under a key only
/// this user's uuid produces, so a server tries every user and checks whether
/// the decrypted block is a well-formed, fresh timestamp.
#[derive(Clone, PartialEq)]
struct User {
    name: String,
    key: [u8; 16],
    auth_key: [u8; 16],
}

/// `replay.NewSimple(120s)`: one decrypted id may be used once.
#[derive(Default)]
pub(super) struct Replay {
    window: Mutex<ReplayWindow>,
}

#[derive(Default)]
struct ReplayWindow {
    seen: HashMap<[u8; 16], i64>,
    last_sweep: i64,
}

impl Replay {
    /// `true` when this id is new, which is the only case the caller accepts.
    fn check(&self, id: &[u8; 16]) -> bool {
        self.window
            .lock()
            .expect("replay filter poisoned")
            .check(id, unix_now())
    }
}

impl ReplayWindow {
    fn check(&mut self, id: &[u8; 16], now: i64) -> bool {
        // Expiry can only change when the whole second changes.
        if self.last_sweep != now {
            self.seen.retain(|_, at| now - *at <= AUTH_WINDOW_SECS);
            self.last_sweep = now;
        }
        !self.seen.contains_key(id) && self.seen.insert(*id, now).is_none()
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

type Users = HashMap<[u8; 16], User>;

fn accounts(obj: &Value, at: &str) -> anyhow::Result<Users> {
    let list = obj["users"]
        .as_array()
        .filter(|users| !users.is_empty())
        .ok_or_else(|| anyhow::anyhow!("{at}: missing users or empty user list"))?;
    let mut users = Users::with_capacity(list.len());
    for (index, entry) in list.iter().enumerate() {
        let raw = entry
            .get("id")
            .or_else(|| entry.get("uuid"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}.users[{index}]: missing uuid"))?;
        let uuid = parse_uuid(raw).map_err(|e| anyhow::anyhow!("{at}.users[{index}]: {e}"))?;
        let name = entry
            .get("email")
            .or_else(|| entry.get("name"))
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .map_or_else(|| index.to_string(), str::to_owned);
        let key = cmd_key(&uuid);
        let user = User {
            name,
            auth_key: kdf16(&key, &[SALT_AUTH_ID]),
            key,
        };
        anyhow::ensure!(
            users.insert(key, user).is_none(),
            "{at}.users[{index}]: duplicate uuid"
        );
    }
    Ok(users)
}

pub(super) fn check_users(obj: &Value, at: &str) -> anyhow::Result<()> {
    accounts(obj, at).map(drop)
}

pub struct Vmess {
    connections: super::Connections,
    listener: Listener,
    pub(crate) settings: watch::Sender<Settings>,
    tag: String,
    router: Arc<Router>,
    users: watch::Sender<Users>,
    replay: Arc<Replay>,
}

impl Vmess {
    pub(crate) fn users(&self) -> UserTable {
        UserTable::new(&self.users, accounts, |t| t, |t| t)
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
            .unwrap_or("vmess")
            .to_string();
        let at = format!("inbound[{tag}]");
        let users = sockets.sessions.users(|| accounts(obj, &at))?;
        let settings = sockets.settings(obj, &at)?;
        let listener = Listener::bind(obj, &at, sockets)?;
        Ok(Self {
            connections: sockets.sessions.connections(),
            listener,
            tag,
            router,
            users,
            settings,
            replay: sockets.sessions.replay.get_or_insert_default().clone(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub(crate) fn shutdown_endpoint(&self) -> Option<crate::QuicEndpoint> {
        self.listener.shutdown_endpoint()
    }

    pub async fn serve(self) {
        let listener = match self.listener {
            Listener::Tcp(listener) => listener,
            Listener::Unix(listener) => {
                return super::unix::serve(
                    listener,
                    self.connections,
                    self.settings,
                    move |stream, peer, settings| {
                        wrapped(
                            stream,
                            settings.transport(),
                            peer,
                            super::unix::ADDRESS,
                            self.users.subscribe(),
                            self.replay.clone(),
                            self.tag.clone(),
                            self.router.clone(),
                        )
                    },
                )
                .await;
            }
            Listener::Kcp(_) => unreachable!("mKCP does not support VMess"),
            Listener::H3(h3) => {
                return h3
                    .serve(&self.settings, |stream, peer, local| {
                        handle(
                            stream,
                            peer,
                            local,
                            self.users.subscribe(),
                            self.replay.clone(),
                            self.tag.clone(),
                            self.router.clone(),
                        )
                    })
                    .await;
            }
        };
        let mut connections = self.connections.lock().await;
        loop {
            match listener.accept().await {
                Ok((mut stream, peer)) => {
                    logging::debug(format_args!("vmess accept from {peer}"));
                    let _ = stream.set_nodelay(true);
                    let users = self.users.subscribe();
                    let replay = Arc::clone(&self.replay);
                    let tag = self.tag.clone();
                    let router = Arc::clone(&self.router);
                    let (tls, mask, transport, proxy_protocol) = {
                        let settings = self.settings.borrow();
                        (
                            settings.tls.clone(),
                            settings.mask.clone(),
                            settings.transport(),
                            settings.proxy_protocol,
                        )
                    };
                    while connections.try_join_next().is_some() {}
                    connections.spawn(async move {
                        let Some(peer) =
                            super::proxy_protocol::source(&mut stream, peer, proxy_protocol).await
                        else {
                            return;
                        };
                        let local = stream.local_addr().unwrap_or(peer);
                        let result = match (mask, tls) {
                            (Some(mask), tls) => {
                                match super::proxy::accept_masked(stream, mask, tls, peer, local)
                                    .await
                                {
                                    Ok(stream) => {
                                        wrapped(
                                            stream, transport, peer, local, users, replay, tag,
                                            router,
                                        )
                                        .await
                                    }
                                    Err(err) => Err(err),
                                }
                            }
                            (None, Some(tls)) => {
                                match tls.accept_from(stream, Some((peer, local))).await {
                                    Ok(stream) => {
                                        wrapped(
                                            stream, transport, peer, local, users, replay, tag,
                                            router,
                                        )
                                        .await
                                    }
                                    Err(err) => Err(err),
                                }
                            }
                            (None, None) => {
                                wrapped(stream, transport, peer, local, users, replay, tag, router)
                                    .await
                            }
                        };
                        if let Err(err) = result {
                            logging::debug(format_args!("vmess {peer}: {err}"));
                        }
                    });
                }
                Err(err) => {
                    super::serve_stalled("vmess accept", &err).await;
                }
            }
        }
    }
}

/// Take the transport off the front of the connection, if the listener has one,
/// and hand what is left to the protocol. The order is the reference's: TLS first
/// (the handshake is inside it), then the transport, then the protocol header.
#[allow(clippy::too_many_arguments)]
async fn wrapped<S>(
    stream: S,
    transport: Option<Arc<Transport>>,
    peer: SocketAddr,
    local: SocketAddr,
    users: watch::Receiver<Users>,
    replay: Arc<Replay>,
    tag: String,
    router: Arc<Router>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match transport {
        None => handle(stream, peer, local, users, replay, tag, router).await,
        Some(transport) => {
            let stream: AnyStream = Box::new(stream);
            let accepted = transport.accept(stream).await.map_err(io::Error::other)?;
            // gRPC hands out a session per stream and drives the connection
            // while it waits for the next one, so the sessions run as tasks;
            // anything else here carries exactly one session. The session's
            // own error is the one line that describes it, logged here
            // whatever the shape.
            crate::inbound::transport::serve_sessions(accepted, move |stream, forwarded| {
                let peer = forwarded.unwrap_or(peer);
                let users = users.clone();
                let replay = replay.clone();
                let tag = tag.clone();
                let router = router.clone();
                async move {
                    if let Err(err) = handle(stream, peer, local, users, replay, tag, router).await
                    {
                        logging::debug(format_args!("vmess {peer}: {err}"));
                    }
                }
            })
            .await
        }
    }
}

/// What the request header carries once it is open.
struct Request {
    user: User,
    request_key: [u8; 16],
    request_iv: [u8; 16],
    response_header: u8,
    option: u8,
    security: u8,
    command: u8,
    destination: Option<Target>,
}

async fn handle<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    mut users: watch::Receiver<Users>,
    replay: Arc<Replay>,
    tag: String,
    router: Arc<Router>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = super::before(
        super::handshake_deadline(),
        read_request(&mut stream, &users, &replay),
    )
    .await?;
    let user = request.user.clone();
    let carrier = request.command != COMMAND_TCP
        || request
            .destination
            .as_ref()
            .is_some_and(crate::inbound::mux::is_mux_target);
    tokio::select! {
        biased;
        _ = users.wait_for(|table| table.get(&user.key) != Some(&user)) => Ok(()),
        _ = crate::clash_state::carrier_kicked(&user.name, peer.ip()), if carrier => Ok(()),
        result = relay(stream, peer, local, request, tag, router) => result,
    }
}

async fn relay<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    request: Request,
    tag: String,
    router: Arc<Router>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // legacy: aes-128-cfb under a key hashed from the auth id's timestamp
    if request.security == crate::outbound::vmess::SEC_LEGACY {
        return Err(io::Error::other(
            "aes-128-cfb with a SHA1 key is not implemented by this server",
        ));
    }
    // Security 3 and 4 seal the body. With none (5) or zero (6) and chunking
    // disabled the relay reads the TCP stream or length-prefixed UDP directly.
    if !matches!(request.security, 3..=6) {
        return Err(io::Error::other(format!(
            "vmess security {} is not implemented by this server",
            request.security
        )));
    }
    let bare_body = matches!(request.security, 5 | 6) && request.option & OPT_CHUNK_STREAM == 0;
    let (response_key, response_iv) =
        derive_response_keys(&request.request_key, &request.request_iv);
    let datagram = request.command == COMMAND_UDP;
    if datagram && bare_body {
        // Unchunked none/zero packet connections use a bare response.
        stream.write_all(&[0, 0]).await?;
    } else {
        let answer = seal_response_header(
            &response_key,
            &response_iv,
            request.response_header,
            request.option,
        );
        stream.write_all(&answer).await?;
    }

    let global_padding = request.option & OPT_GLOBAL_PADDING != 0;
    let chunk_masking = request.option & OPT_CHUNK_MASKING != 0;
    let authenticated_length = request.option & OPT_AUTHENTICATED_LENGTH != 0;
    let framed: AnyStream = if bare_body {
        Box::new(stream)
    } else {
        Box::new(ServerStream {
            datagram,
            inner: Box::new(stream),
            // what the client writes is keyed with the request keys on both sides
            read: FrameAssembler::new(
                request.security,
                &request.request_key,
                &request.request_iv,
                &request.request_key,
                &request.request_iv,
                global_padding,
                chunk_masking,
                authenticated_length,
                None,
            ),
            write: WriterState {
                body: BodyWriter::new(
                    request.security,
                    &response_key,
                    &response_iv,
                    global_padding,
                    chunk_masking,
                    authenticated_length.then_some((&request.request_key, &request.request_iv)),
                ),
                flushing: None,
                spare: Vec::new(),
                consumed: 0,
            },
        })
    };
    let Some(destination) = request.destination else {
        use super::proxy::mux_cool::{self, Carrier};
        let name = &request.user.name;
        let seconds = crate::clash_state::policy::limits_for(Some(&tag), Some(name)).idle;
        if seconds == 0 {
            return Ok(());
        }
        let activity = CarrierActivity::default();
        let relay = mux_cool::serve(
            Box::new(MuxStream(framed, activity.clone())),
            peer,
            local,
            &tag,
            &router,
            Carrier::Vmess(name),
        );
        return tokio::select! {
            result = relay => result,
            _ = activity.idle(Duration::from_secs(seconds.into())) => Ok(()),
        };
    };
    if datagram {
        logging::info(format_args!(
            "vmess [{}] inbound packet connection to {destination}",
            request.user.name
        ));
        let (reader, writer) = tokio::io::split(framed);
        return relay_stream_datagrams(
            reader,
            Arc::new(tokio::sync::Mutex::new(Box::new(writer) as AnyWrite)),
            peer,
            destination,
            &tag,
            &router,
            request.user.name,
            (local, None),
        )
        .await;
    }

    if crate::inbound::mux::is_mux_target(&destination) {
        logging::info(format_args!(
            "vmess [{}] inbound mux session",
            request.user.name
        ));
        return crate::inbound::mux::serve_mux(
            framed,
            peer,
            local,
            &tag,
            &router,
            request.user.name,
        )
        .await;
    }
    logging::info(format_args!(
        "vmess [{}] inbound connection to {}",
        request.user.name, destination
    ));
    drive_authenticated(
        ClientConn::framed(framed, local),
        peer,
        destination,
        &tag,
        &router,
        Some(request.user.name),
    )
    .await
}

/// authID || GCM(length, AAD=authID) || connNonce(8) || GCM(header, AAD=authID).
async fn read_request<S>(
    stream: &mut S,
    users: &watch::Receiver<Users>,
    replay: &Replay,
) -> io::Result<Request>
where
    S: AsyncRead + Unpin,
{
    let mut auth_id = [0u8; 16];
    stream.read_exact(&mut auth_id).await?;
    let (user, decoded, timestamp) = find_user(users.borrow().values(), &auth_id)?;
    if !timestamp_fresh(unix_now(), timestamp) {
        return Err(io::Error::other("bad timestamp"));
    }
    if !replay.check(&decoded) {
        return Err(io::Error::other("replayed request"));
    }

    let mut sealed_len = [0u8; 18];
    stream.read_exact(&mut sealed_len).await?;
    let mut conn_nonce = [0u8; 8];
    stream.read_exact(&mut conn_nonce).await?;

    let len_key = kdf16(&user.key, &[SALT_HDR_LEN_KEY, &auth_id, &conn_nonce]);
    let len_nonce = nonce(&user.key, SALT_HDR_LEN_IV, &auth_id, &conn_nonce);
    let mut length = sealed_len;
    gcm_open(&len_key, &len_nonce, &auth_id, &mut length)?;
    let header_len = usize::from(u16::from_be_bytes([length[0], length[1]]));
    if header_len < 38 {
        return Err(io::Error::other("bad header"));
    }
    let mut sealed_header = vec![0u8; header_len + 16];
    stream.read_exact(&mut sealed_header).await?;
    let hdr_key = kdf16(&user.key, &[SALT_HDR_KEY, &auth_id, &conn_nonce]);
    let hdr_nonce = nonce(&user.key, SALT_HDR_IV, &auth_id, &conn_nonce);
    let plain = gcm_open(&hdr_key, &hdr_nonce, &auth_id, &mut sealed_header)?;
    parse_header(user, &sealed_header[..plain])
}

fn nonce(key: &[u8; 16], salt: &[u8], auth_id: &[u8; 16], conn_nonce: &[u8; 8]) -> [u8; 12] {
    kdf(key, &[salt, auth_id, conn_nonce])[..12]
        .try_into()
        .expect("kdf output is 32 bytes")
}

/// The auth id decrypts to `i64 seconds || 4 random || crc32 of the first 12`
/// under this user's key, so a wrong user leaves no valid checksum behind.
fn find_user<'a>(
    users: impl IntoIterator<Item = &'a User>,
    auth_id: &[u8; 16],
) -> io::Result<(User, [u8; 16], i64)> {
    use aes::cipher::{BlockDecrypt as _, KeyInit as _};
    for user in users {
        let cipher = aes::Aes128::new_from_slice(&user.auth_key).expect("aes key length");
        let mut block = aes::Block::clone_from_slice(auth_id);
        cipher.decrypt_block(&mut block);
        let decoded: [u8; 16] = block.into();
        let checksum = u32::from_be_bytes([decoded[12], decoded[13], decoded[14], decoded[15]]);
        if crc32_ieee(&decoded[..12]) != checksum {
            continue;
        }
        let timestamp = i64::from_be_bytes(decoded[..8].try_into().expect("8 bytes"));
        return Ok((user.clone(), decoded, timestamp));
    }
    Err(io::Error::other("bad request"))
}

fn parse_header(user: User, header: &[u8]) -> io::Result<Request> {
    if header.first() != Some(&1) {
        return Err(io::Error::other("bad version"));
    }
    if header.len() < 41 {
        return Err(io::Error::other("bad header"));
    }
    let request_iv: [u8; 16] = header[1..17].try_into().expect("16 bytes");
    let request_key: [u8; 16] = header[17..33].try_into().expect("16 bytes");
    let response_header = header[33];
    let option = header[34];
    let padding_len = usize::from(header[35] >> 4);
    let security = header[35] & 0x0f;
    let command = header[37];
    match command {
        COMMAND_TCP | COMMAND_UDP | COMMAND_MUX => {}
        other => return Err(io::Error::other(format!("unknown command: {other}"))),
    }
    // Mux.Cool puts each destination in its New frame, not in this header.
    let mut at = 38usize;
    let destination = if command == COMMAND_MUX {
        None
    } else {
        let port = u16::from_be_bytes([header[at], header[at + 1]]);
        at += 2;
        let destination = match header.get(at) {
            Some(0x01) => {
                let addr: [u8; 4] = header
                    .get(at + 1..at + 5)
                    .ok_or_else(|| io::Error::other("bad header"))?
                    .try_into()
                    .expect("4 bytes");
                at += 5;
                Target::Ip(SocketAddr::from((addr, port)))
            }
            Some(0x02) => {
                let len = usize::from(
                    *header
                        .get(at + 1)
                        .ok_or_else(|| io::Error::other("bad header"))?,
                );
                let host = header
                    .get(at + 2..at + 2 + len)
                    .ok_or_else(|| io::Error::other("bad header"))?;
                at += 2 + len;
                Target::Domain(String::from_utf8_lossy(host).into_owned(), port)
            }
            Some(0x03) => {
                let addr: [u8; 16] = header
                    .get(at + 1..at + 17)
                    .ok_or_else(|| io::Error::other("bad header"))?
                    .try_into()
                    .expect("16 bytes");
                at += 17;
                Target::Ip(SocketAddr::from((addr, port)))
            }
            _ => return Err(io::Error::other("bad address type")),
        };
        Some(destination)
    };
    // padding and the trailing four bytes are skipped unread, exactly as the
    // reference does -- the header is authenticated with AEAD either way
    if at + padding_len + 4 > header.len() {
        return Err(io::Error::other("bad padding"));
    }
    Ok(Request {
        user,
        request_key,
        request_iv,
        response_header,
        option,
        security,
        command,
        destination,
    })
}

fn seal_response_header(
    response_key: &[u8; 16],
    response_iv: &[u8; 16],
    response_header: u8,
    option: u8,
) -> Vec<u8> {
    let len_key = kdf16(response_key, &[SALT_RESP_LEN_KEY]);
    let len_nonce: [u8; 12] = kdf(response_iv, &[SALT_RESP_LEN_IV])[..12]
        .try_into()
        .expect("kdf output is 32 bytes");
    let length = gcm_seal(&len_key, &len_nonce, &[], &4u16.to_be_bytes());
    let hdr_key = kdf16(response_key, &[SALT_RESP_KEY]);
    let hdr_nonce: [u8; 12] = kdf(response_iv, &[SALT_RESP_IV])[..12]
        .try_into()
        .expect("kdf output is 32 bytes");
    let payload = gcm_seal(&hdr_key, &hdr_nonce, &[], &[response_header, option, 0, 0]);
    let mut out = Vec::with_capacity(length.len() + payload.len());
    out.extend_from_slice(&length);
    out.extend_from_slice(&payload);
    out
}

// Count decoded VMess traffic, including Mux control frames and replies on other streams.
struct MuxStream(AnyStream, CarrierActivity);

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            self.1.update();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.0).poll_write(cx, buf))?;
        if n > 0 {
            self.1.update();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Reads the request body and writes the response body with their respective
/// keys. Authenticated lengths use the request keys in both directions.
struct ServerStream {
    datagram: bool,
    inner: AnyStream,
    read: FrameAssembler,
    write: WriterState,
}

struct WriterState {
    body: BodyWriter,
    /// a frame being drained onto the socket, and how far it has got
    flushing: Option<(Vec<u8>, usize)>,
    /// Reused for the next stream batch or datagram.
    spare: Vec<u8>,
    consumed: usize,
}

impl AsyncRead for ServerStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.read.poll_read(&mut this.inner, cx, buf, this.datagram)
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        loop {
            if let Some((frame, off)) = &mut this.write.flushing {
                while *off < frame.len() {
                    let n = ready!(
                        std::pin::Pin::new(&mut *this.inner).poll_write(cx, &frame[*off..])
                    )?;
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "vmess: frame write stalled",
                        )));
                    }
                    *off += n;
                }
                if let Some((frame, _)) = this.write.flushing.take() {
                    this.write.spare = frame;
                }
                return Poll::Ready(Ok(this.write.consumed));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut frame = std::mem::take(&mut this.write.spare);
            let taken = this.write.body.write_into(buf, &mut frame, this.datagram)?;
            this.write.flushing = Some((frame, 0));
            this.write.consumed = taken;
        }
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}
