//! Hysteria2 server inbound: accepts QUIC connections with HTTP/3 auth (status 233),
//! forwards TCP streams (FRAME_TCP_REQUEST 0x401), and handles UDP datagrams
//! with reassembly and response routing.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use portable_atomic::AtomicU64;
use serde_json::Value;

use super::proxy::UserTable;
use super::tls::ServerTls;
use super::udp::{DatagramFrame, Reply, UdpHub, now_ms};
use crate::finalmask::realm::Registration;
use crate::inbound::{AnyStream, ClientConn, Target, drive_authenticated, parse_listen};
use crate::logging;
use crate::outbound::hysteria2::{
    AUTH_STATUS_OK, FRAME_TCP_REQUEST, MAX_ADDRESS, MAX_PADDING, parse_hy2_packet, read_exact_vec,
    read_varint_stream, send_hy2_packet,
};
use crate::outbound::quic::{Defragger, HysteriaSocket, QuicStream};
use crate::route::Router;
use tokio::sync::watch;

const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(15);
type H3ServerConnection = h3::server::Connection<h3_quinn::Connection, bytes::Bytes>;
const MAX_UDP_SESSIONS: usize = 1024;

struct Hy2UdpSession {
    hub: Arc<UdpHub>,
    reply: tokio::sync::mpsc::Sender<(String, Vec<u8>)>,
    defragger: Defragger,
    last_activity: Arc<AtomicU64>,
    pump: tokio::task::JoinHandle<()>,
}

impl Hy2UdpSession {
    fn new(
        router: Arc<Router>,
        sid: u32,
        user: String,
        conn: quinn::Connection,
        local: SocketAddr,
        timeout: Duration,
    ) -> Self {
        let (reply, mut replies) = tokio::sync::mpsc::channel::<(String, Vec<u8>)>(128);
        let last_activity = Arc::new(AtomicU64::new(now_ms()));
        let activity = Arc::clone(&last_activity);
        let pump = tokio::spawn(async move {
            let counter = AtomicU32::new(0);
            while let Some((src, payload)) = replies.recv().await {
                match send_hy2_packet(&conn, sid, &src, &payload, &counter) {
                    Ok(()) => activity.store(now_ms(), Ordering::Relaxed),
                    Err(err) => logging::debug(format_args!("hysteria2 UDP reply {sid}: {err}")),
                }
            }
        });
        Self {
            hub: UdpHub::with_metadata(
                router,
                timeout,
                DatagramFrame::Raw,
                Some(user),
                Some(local),
                None,
            ),
            reply,
            defragger: Defragger::new(),
            last_activity,
            pump,
        }
    }
}

impl Drop for Hy2UdpSession {
    fn drop(&mut self) {
        self.pump.abort();
        self.hub.stop();
    }
}

pub struct Hysteria2 {
    tag: String,
    router: Arc<Router>,
    endpoint: quinn::Endpoint,
    socket: Weak<dyn quinn::AsyncUdpSocket>,
    users: watch::Sender<HashMap<String, String>>, // password -> username
    local_addr: SocketAddr,
    udp_timeout: Arc<AtomicU64>,
}

pub(crate) fn hy2_users(obj: &Value, at: &str) -> anyhow::Result<HashMap<String, String>> {
    let mut users = HashMap::new();
    if let Some(list) = obj.get("users").and_then(Value::as_array) {
        for (i, u) in list.iter().enumerate() {
            let password = u
                .get("auth")
                .or_else(|| u.get("password"))
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("{at}.users[{i}]: missing password"))?
                .to_string();
            let name = u
                .get("email")
                .or_else(|| u.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let name = if name.is_empty() { i.to_string() } else { name };
            if password.is_empty() || users.insert(password, name).is_some() {
                anyhow::bail!("{at}.users[{i}]: empty or duplicate password");
            }
        }
    } else if let Some(pw) = obj.get("password").and_then(Value::as_str) {
        users.insert(pw.to_string(), "default".to_string());
    } else {
        anyhow::bail!("{at}: missing users or password");
    }

    anyhow::ensure!(!users.is_empty(), "{at}: empty user list");
    Ok(users)
}

impl Hysteria2 {
    pub(crate) fn udp_timeout_secs(obj: &Value) -> u64 {
        obj["udp_idle_timeout_secs"].as_u64().unwrap_or(60)
    }

    pub(crate) fn users(&self) -> UserTable {
        UserTable::new(&self.users, hy2_users, |t| t, |t| t)
    }

    pub async fn bind(obj: &Value, router: Arc<Router>) -> anyhow::Result<Self> {
        let mut sockets = super::Sockets::default();
        let listener = Self::bind_with(obj, router, &mut sockets)?;
        sockets.set_realm_accepting(true);
        Ok(listener)
    }

    pub(crate) fn bind_with(
        obj: &Value,
        router: Arc<Router>,
        sockets: &mut super::Sockets,
    ) -> anyhow::Result<Self> {
        let at = "inbounds[hysteria2]";
        let tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();

        let map = obj
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: must be an object"))?;
        let (ip, port) = parse_listen(map, at)?;
        let addr = SocketAddr::new(ip, port);

        let users = sockets.sessions.users(|| hy2_users(obj, at))?;
        let mask = match obj.get("obfs") {
            None | Some(Value::Null) => None,
            Some(layers @ Value::Array(_)) => Some(crate::finalmask::DatagramMask::parse(
                layers,
                true,
                crate::finalmask::MaskTransport::Hysteria,
                at,
            )?),
            Some(Value::Object(m)) => {
                let ty = m.get("type").and_then(Value::as_str).unwrap_or("");
                match ty {
                    "salamander" => {
                        let pw = m.get("password").and_then(Value::as_str).unwrap_or("");
                        if pw.is_empty() {
                            anyhow::bail!("{at}: missing obfs password");
                        }
                        Some(crate::finalmask::DatagramMask::salamander(
                            pw.as_bytes().into(),
                        ))
                    }
                    other => anyhow::bail!("{at}: unsupported obfs type: {other}"),
                }
            }
            Some(_) => anyhow::bail!("{at}: obfs must be an object"),
        };

        if let Some(mask) = &mask {
            mask.attach_router(&router);
        }
        let server_config = ServerTls::quic_inbound(obj, at)?;

        let runtime =
            quinn::default_runtime().ok_or_else(|| anyhow::anyhow!("{at}: no quinn runtime"))?;

        let sock: std::net::UdpSocket = super::listen_socket(addr, map, true)?.into();
        let realm = mask
            .as_ref()
            .and_then(|m| m.realm.as_ref())
            .map(|realm| {
                let socket = tokio::net::UdpSocket::from_std(sock.try_clone()?)?;
                let registration = Registration::new(realm.clone(), socket);
                sockets.realm = Arc::downgrade(&registration);
                Ok::<_, io::Error>(registration)
            })
            .transpose()?;
        let mut config =
            quinn::EndpointConfig::new(Arc::new(core_tls::quic::HmacSha256Key::new(&[9u8; 32])));
        let sock =
            HysteriaSocket::wrap(sock, &runtime, &mut config, mask.map(Arc::new), None, realm)?;
        let socket = Arc::downgrade(&sock);
        let endpoint =
            quinn::Endpoint::new_with_abstract_socket(config, Some(server_config), sock, runtime)?;
        let local_addr = endpoint.local_addr()?;

        Ok(Self {
            tag,
            router,
            endpoint,
            socket,
            users,
            local_addr,
            udp_timeout: sockets
                .sessions
                .hy2_timeout
                .get_or_insert_with(|| Arc::new(AtomicU64::new(Self::udp_timeout_secs(obj))))
                .clone(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    pub(crate) fn shutdown_endpoint(&self) -> (quinn::Endpoint, Weak<dyn quinn::AsyncUdpSocket>) {
        (self.endpoint.clone(), self.socket.clone())
    }

    pub async fn serve(self) {
        let tag = self.tag.clone();
        logging::info(format_args!(
            "hysteria2[{tag}] listening on {}",
            self.local_addr
        ));

        let mut connections = tokio::task::JoinSet::new();
        while let Some(incoming) = self.endpoint.accept().await {
            while connections.try_join_next().is_some() {}
            let router = Arc::clone(&self.router);
            let users = self.users.subscribe();
            let tag = self.tag.clone();
            let local_addr = self.local_addr;
            let udp_timeout = self.udp_timeout.clone();

            connections.spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(e) => {
                        logging::debug(format_args!("hysteria2[{tag}] handshake failed: {e}"));
                        return;
                    }
                };
                handle_hy2_connection(conn, router, users, tag, local_addr, udp_timeout).await;
            });
        }
        connections.shutdown().await;
    }
}

async fn handle_hy2_connection(
    conn: quinn::Connection,
    router: Arc<Router>,
    mut users: watch::Receiver<HashMap<String, String>>,
    tag: String,
    local_addr: SocketAddr,
    udp_timeout: Arc<AtomicU64>,
) {
    let peer = conn.remote_address();

    // Authenticate via HTTP/3 session
    let (password, user_name, _h3_connection) =
        match tokio::time::timeout(DEFAULT_AUTH_TIMEOUT, authenticate_hy2(&conn, &users)).await {
            Ok(Ok(name)) => name,
            Ok(Err(e)) => {
                logging::debug(format_args!("hysteria2[{tag}] {peer} auth failed: {e}"));
                conn.close(quinn::VarInt::from_u32(0), b"auth failed");
                return;
            }
            Err(_) => {
                logging::debug(format_args!("hysteria2[{tag}] {peer} auth timed out"));
                conn.close(quinn::VarInt::from_u32(0), b"auth timeout");
                return;
            }
        };

    logging::info(format_args!(
        "hysteria2[{tag}] {peer} authenticated as {user_name}"
    ));

    // A reload affects new authenticated connections, including on sibling ports.
    let udp_timeout = Duration::from_secs(udp_timeout.load(Ordering::Relaxed));
    let mut tasks = tokio::task::JoinSet::new();

    // Accept bidirectional streams (TCP requests)
    let conn_bi = conn.clone();
    let router_bi = Arc::clone(&router);
    let tag_bi = tag.clone();
    let user_bi = user_name.clone();
    let limits = crate::clash_state::policy::limits_for(Some(&tag), Some(&user_name));
    let handshake = Duration::from_secs(limits.handshake.into());
    tasks.spawn(async move {
        let mut streams = tokio::task::JoinSet::new();
        loop {
            let (send, mut recv) = match conn_bi.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let router = Arc::clone(&router_bi);
            let tag = tag_bi.clone();
            let user = user_bi.clone();
            while streams.try_join_next().is_some() {}
            streams.spawn(async move {
                if handshake.is_zero() {
                    return;
                }
                let Ok(Some(target)) = tokio::time::timeout(handshake, async {
                    if read_varint_stream(&mut recv).await.ok()? != FRAME_TCP_REQUEST {
                        return None;
                    }
                    let dest_len = read_varint_stream(&mut recv).await.ok()?;
                    if dest_len == 0 || dest_len > MAX_ADDRESS as u64 {
                        return None;
                    }
                    let dest = read_exact_vec(&mut recv, dest_len as usize).await.ok()?;
                    let pad_len = read_varint_stream(&mut recv).await.ok()?;
                    if pad_len > MAX_PADDING as u64 {
                        return None;
                    }
                    read_exact_vec(&mut recv, pad_len as usize).await.ok()?;
                    parse_target_str(std::str::from_utf8(&dest).ok()?)
                })
                .await
                else {
                    return;
                };

                // Send TCP response: status 0, msg_len 0, pad_len 0
                let mut send = send;
                let resp = [0u8, 0, 0];
                if send.write_all(&resp).await.is_err() {
                    return;
                }

                let stream: AnyStream = Box::new(QuicStream::new(send, recv));
                let client = ClientConn::framed(stream, local_addr);
                let _ = drive_authenticated(client, peer, target, &tag, &router, Some(user)).await;
            });
        }
        streams.shutdown().await;
    });

    // Accept datagrams (UDP)
    let conn_dg = conn.clone();
    let router_dg = Arc::clone(&router);
    let tag_dg = tag.clone();
    let user_dg = user_name.clone();
    tasks.spawn(async move {
        // Session ID scopes both reassembly and the outbound UDP socket. Two
        // client sessions to the same destination must not share a reply channel.
        let mut sessions = HashMap::<u32, Hy2UdpSession>::new();
        let mut cleanup = tokio::time::interval(Duration::from_secs(1));
        cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let data = tokio::select! {
                result = conn_dg.read_datagram() => match result { Ok(d) => d, Err(_) => break },
                _ = cleanup.tick(), if !sessions.is_empty() => {
                    let now = now_ms();
                    sessions.retain(|_, session| {
                        let last = session.last_activity.load(Ordering::Relaxed);
                        Duration::from_millis(now.saturating_sub(last)) <= udp_timeout
                    });
                    continue;
                }
            };
            let Some((sid, pid, frag_id, frag_total, dest, payload)) = parse_hy2_packet(&data)
            else {
                continue;
            };
            if !sessions.contains_key(&sid) && sessions.len() >= MAX_UDP_SESSIONS {
                continue;
            }
            let session = sessions.entry(sid).or_insert_with(|| {
                Hy2UdpSession::new(
                    Arc::clone(&router_dg),
                    sid,
                    user_dg.clone(),
                    conn_dg.clone(),
                    local_addr,
                    udp_timeout,
                )
            });
            session.last_activity.store(now_ms(), Ordering::Relaxed);
            let complete =
                session
                    .defragger
                    .feed(pid, frag_id, frag_total, data.slice_ref(payload));
            if let Some(pkt) = complete {
                let target = match parse_target_str(dest) {
                    Some(t) => t,
                    None => continue,
                };
                let _ = session
                    .hub
                    .handle_target(
                        Reply::Hysteria(session.reply.clone()),
                        peer,
                        &target,
                        &pkt,
                        &tag_dg,
                    )
                    .await;
            }
        }
    });

    // Wait until connection closes
    tokio::select! {
        _ = conn.closed() => {}
        _ = users.wait_for(|table| table.get(&password) != Some(&user_name)) => {
            conn.close(quinn::VarInt::from_u32(0), b"access revoked");
        }
        _ = crate::clash_state::carrier_kicked(&user_name, peer.ip()) => {
            conn.close(quinn::VarInt::from_u32(0), b"session closed");
        }
    }
    tasks.shutdown().await;
    logging::info(format_args!("hysteria2[{tag}] {peer} disconnected"));
}

async fn authenticate_hy2(
    conn: &quinn::Connection,
    users: &watch::Receiver<HashMap<String, String>>,
) -> io::Result<(String, String, H3ServerConnection)> {
    let h3 = h3_quinn::Connection::new(conn.clone());
    let mut h3_conn: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
        .build(h3)
        .await
        .map_err(|e| io::Error::other(format!("h3 handshake failed: {e}")))?;

    let resolver = h3_conn
        .accept()
        .await
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("no request on h3"))?;

    let (request, mut stream) = resolver.resolve_request().await.map_err(io::Error::other)?;
    let auth_header = request
        .headers()
        .get("Hysteria-Auth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    while let Some(_chunk) = stream.recv_data().await.map_err(io::Error::other)? {}

    let user_name = users.borrow().get(auth_header).cloned();
    let Some(user_name) = user_name else {
        let resp = http::Response::builder()
            .status(401)
            .body(())
            .map_err(io::Error::other)?;
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
        return Err(io::Error::other("invalid hysteria2 auth"));
    };

    let response = http::Response::builder()
        .status(AUTH_STATUS_OK)
        .header("Hysteria-UDP", "true")
        .body(())
        .map_err(io::Error::other)?;

    stream
        .send_response(response)
        .await
        .map_err(io::Error::other)?;
    stream.finish().await.map_err(io::Error::other)?;

    // Keep HTTP/3 alive until the QUIC connection closes: dropping it immediately
    // sends H3_NO_ERROR over the proxy transport. Leaking it with mem::forget
    // instead retains the UDP socket forever and prevents configuration reload.
    Ok((auth_header.to_owned(), user_name, h3_conn))
}

fn parse_target_str(s: &str) -> Option<Target> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Some(Target::Ip(addr));
    }
    let (host, port_str) = s.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Some(Target::Ip(SocketAddr::new(ip, port)))
    } else {
        Some(Target::Domain(host.to_string(), port))
    }
}
