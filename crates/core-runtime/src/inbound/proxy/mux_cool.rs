//! Xray Mux.Cool (VLESS and VMess command 3). The sing-mux H2 protocol is separate.
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, WriteHalf};
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinSet;

use super::{User, VlessUsers, read_vless_target};
use crate::inbound::Target;
use crate::inbound::udp::{DatagramFrame, Reply, StopHub, UdpHub};
use crate::inbound::xudp::XudpSession;
use crate::inbound::{AnyStream, AnyWrite, ClientConn, drive_authenticated};
use crate::route::Router;

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEP_ALIVE: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const TCP: u8 = 1;
const UDP: u8 = 2;

const MAX_SESSIONS: usize = 1024;
const MAX_TCP: usize = 128;
const CHUNK: usize = 8192; // Xray's stream writer splits payloads at 8 KiB.

type Writer = Arc<Mutex<AnyWrite>>;
enum Session {
    Tcp {
        input: WriteHalf<DuplexStream>,
        cancel: oneshot::Sender<()>,
    },
    Udp(XudpSession),
    ScopedUdp(StopHub, Target, SocketAddr, bool),
    Control,
}

async fn end(writer: &Writer, id: u16, option: u8) -> io::Result<()> {
    let [hi, lo] = id.to_be_bytes();
    writer
        .lock()
        .await
        .write_all(&[0, 4, hi, lo, END, option])
        .await
}

// The carrier owns every relay via the JoinSet. Cancelling just one stream
// must never interrupt a partially written frame on the shared socket.
async fn relay_tcp(
    id: u16,
    mut output: tokio::io::ReadHalf<DuplexStream>,
    mut cancel: oneshot::Receiver<()>,
    writer: Writer,
    relay: impl Future<Output = io::Result<()>>,
) -> io::Result<u16> {
    let [hi, lo] = id.to_be_bytes();
    let mut frame = vec![0; 8 + CHUNK];
    frame[..6].copy_from_slice(&[0, 4, hi, lo, KEEP, DATA]);
    let mut failed = None;
    tokio::pin!(relay);
    let graceful = loop {
        let n = tokio::select! {
            biased;
            signal = &mut cancel => break signal.is_ok(),
            result = &mut relay, if failed.is_none() => {
                // Drain any bytes already written before sending End.
                failed = Some(result.is_err());
                continue;
            }
            result = output.read(&mut frame[8..]) => result?,
        };
        let mut writer = writer.lock().await;
        match cancel.try_recv() {
            Ok(()) => break true,
            Err(oneshot::error::TryRecvError::Closed) => break false,
            Err(oneshot::error::TryRecvError::Empty) => {}
        }
        if n == 0 {
            let option = if failed.unwrap_or(false) { ERROR } else { 0 };
            writer.write_all(&[0, 4, hi, lo, END, option]).await?;
            return Ok(id);
        }
        frame[6..8].copy_from_slice(&(n as u16).to_be_bytes());
        writer.write_all(&frame[..8 + n]).await?;
    };
    if graceful && failed.is_none() {
        // A pipelined End must not discard preceding uploads during the dial.
        let _ = tokio::time::timeout(Duration::from_secs(15), relay).await;
    }
    Ok(id)
}

pub(crate) enum Carrier<'a> {
    Vless(&'a watch::Receiver<VlessUsers>, &'a User),
    Vmess(&'a str),
    Bridge(oneshot::Sender<()>),
    Reverse(oneshot::Sender<()>, Option<&'a str>),
}

// Only CommandRvs carries the original source and local addresses after
// the target. An ordinary VLESS mux may carry an XUDP global ID here.
async fn reverse_address(meta: &mut &[u8]) -> io::Result<Option<SocketAddr>> {
    let Some((&network, address)) = meta.split_first() else {
        return Ok(None);
    };
    if network == 0 {
        return Ok(None);
    }
    if !matches!(network, TCP | UDP) {
        return Err(io::Error::other("reverse: invalid network"));
    }
    *meta = address;
    let Target::Ip(addr) = read_vless_target(meta).await? else {
        return Err(io::Error::other("reverse: expected IP endpoint"));
    };
    Ok(Some(addr))
}

pub(crate) async fn serve(
    stream: AnyStream,
    peer: SocketAddr,
    local: SocketAddr,
    tag: &str,
    router: &Arc<Router>,
    carrier: Carrier<'_>,
) -> io::Result<()> {
    let reverse = matches!(carrier, Carrier::Reverse(..));
    let mut udp_ends = matches!(carrier, Carrier::Vmess(_))
        .then(|| mpsc::channel::<(u16, Weak<UdpHub>, bool)>(MAX_SESSIONS));
    let (vless, name, mut drain) = match carrier {
        Carrier::Vless(users, user) => (Some((users, user)), Some(user.name.as_str()), None),
        Carrier::Vmess(name) => (None, Some(name), None),
        Carrier::Bridge(signal) => (None, None, Some(signal)),
        Carrier::Reverse(signal, name) => (None, name, Some(signal)),
    };
    let bridge = drain.is_some();
    let (mut reader, writer) = tokio::io::split(stream);
    let writer: Writer = Arc::new(Mutex::new(Box::new(writer)));
    let mut sessions = HashMap::<u16, Session>::new();
    let mut tasks = JoinSet::<io::Result<u16>>::new();
    let mut metadata = [0; 512];
    let mut payload = Vec::new();
    loop {
        let length = if bridge {
            tokio::time::timeout(Duration::from_secs(60), reader.read_u16()).await?
        } else if let Some((_, ended)) = &mut udp_ends {
            // An End must not cancel a partially read frame length.
            let length = reader.read_u16();
            tokio::pin!(length);
            loop {
                tokio::select! {
                    biased;
                    Some((id, old, error)) = ended.recv() => {
                        if let Some(Session::ScopedUdp(hub, ..)) = sessions.get(&id)
                            && std::ptr::eq(old.as_ptr(), Arc::as_ptr(&hub.0))
                            && hub.0.mux_finished()
                        {
                            sessions.remove(&id);
                            end(&writer, id, if error { ERROR } else { 0 }).await?;
                        }
                    }
                    result = &mut length => break result,
                }
            }
        } else {
            reader.read_u16().await
        };
        let len = match length {
            Ok(len) => usize::from(len),
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        };
        if !(4..=metadata.len()).contains(&len) {
            return Err(io::Error::other("mux: invalid metadata length"));
        }
        let meta = &mut metadata[..len];
        reader.read_exact(meta).await?;
        let id = u16::from_be_bytes([meta[0], meta[1]]);
        let status = meta[2];
        let option = meta[3];
        let data = option & DATA != 0;
        if data {
            payload.resize(usize::from(reader.read_u16().await?), 0);
            reader.read_exact(&mut payload).await?;
        }
        while let Some(task) = tasks.try_join_next() {
            let done = task.map_err(io::Error::other)??;
            // A new stream may already have reused this ID.
            if let Some(Session::Tcp { cancel, .. }) = sessions.get(&done)
                && cancel.is_closed()
            {
                sessions.remove(&done);
            }
        }
        let mut target = None;
        match status {
            END => {
                match sessions.remove(&id) {
                    Some(Session::Control) => {
                        if let Some(signal) = drain.take() {
                            let _ = signal.send(());
                        }
                    }
                    Some(Session::Udp(mut session)) if option & ERROR != 0 => session.abort(),
                    Some(Session::ScopedUdp(hub, _, _, global)) if udp_ends.is_some() => {
                        // Xray interrupts a local pipe but detaches XUDP with EOF.
                        drop(hub);
                        end(&writer, id, if global { 0 } else { ERROR }).await?;
                    }
                    Some(Session::Tcp { mut input, cancel }) if option & ERROR == 0 => {
                        let _ = input.shutdown().await;
                        let _ = cancel.send(());
                    }
                    _ => {}
                }
                continue;
            }
            KEEP_ALIVE => continue,
            NEW => {
                let Some(&network) = meta.get(4) else {
                    return Err(io::Error::other("mux: missing network"));
                };
                let mut address = &meta[5..];
                let destination = read_vless_target(&mut address).await?;
                let (peer, local) = if reverse
                    && let Some(source) = reverse_address(&mut address).await?
                    && let Some(local) = reverse_address(&mut address).await?
                {
                    (source, local)
                } else {
                    (peer, local)
                };
                sessions.remove(&id);
                if sessions.len() >= MAX_SESSIONS || (network == TCP && tasks.len() >= MAX_TCP) {
                    end(&writer, id, ERROR).await?;
                    continue;
                }
                let session = match (network, vless) {
                    (TCP, _) => {
                        if vless.is_some_and(|(_, user)| !user.flow.is_empty()) {
                            return Err(io::Error::other("mux: Vision allows only UDP"));
                        }
                        let (client, pipe) = tokio::io::duplex(64 * 1024);
                        let (output, input) = tokio::io::split(pipe);
                        let (cancel, closed) = oneshot::channel();
                        let tag = tag.to_owned();
                        let router = Arc::clone(router);
                        let name = name.map(str::to_owned);
                        let route = vless.map(|(_, user)| user.route());
                        let relay = async move {
                            let mut client = ClientConn::framed(Box::new(client), local);
                            client.vless_route = route;
                            drive_authenticated(client, peer, destination, &tag, &router, name)
                                .await
                        };
                        tasks.spawn(relay_tcp(id, output, closed, Arc::clone(&writer), relay));
                        Session::Tcp { input, cancel }
                    }
                    (UDP, None) => {
                        if bridge
                            && matches!(&destination,Target::Domain(host,0) if host=="reverse")
                        {
                            Session::Control
                        } else {
                            Session::ScopedUdp(
                                StopHub(UdpHub::with_metadata(
                                    router.clone(),
                                    Duration::ZERO,
                                    DatagramFrame::Xudp(id),
                                    name.map(str::to_owned),
                                    Some(local),
                                    None,
                                )),
                                destination,
                                peer,
                                udp_ends.is_some()
                                    && data
                                    && address.get(..8).is_some_and(|id| id != [0; 8]),
                            )
                        }
                    }
                    (UDP, Some((users, user))) => {
                        let mut global_id = [0; 8];
                        if data && address.len() >= 8 {
                            global_id.copy_from_slice(&address[..8]);
                        }
                        let reply = Reply::Stream(Arc::clone(&writer));
                        match XudpSession::new(
                            destination,
                            id,
                            global_id,
                            peer,
                            local,
                            tag,
                            router,
                            users,
                            user,
                            reply,
                        )
                        .await
                        {
                            Ok(session) => Session::Udp(session),
                            Err(_) => {
                                end(&writer, id, ERROR).await?;
                                continue;
                            }
                        }
                    }
                    _ => return Err(io::Error::other("mux: invalid network")),
                };
                sessions.insert(id, session);
            }
            KEEP => {
                if meta.get(4) == Some(&UDP) {
                    target = Some(read_vless_target(&mut &meta[5..]).await?);
                }
            }
            _ => return Err(io::Error::other("mux: invalid session status")),
        }
        if !data {
            continue;
        }
        let delivered = match sessions.get_mut(&id) {
            Some(Session::Tcp { input, .. }) if target.is_none() => {
                // Bound backpressure from a single stalled upstream.
                matches!(
                    tokio::time::timeout(Duration::from_secs(2), input.write_all(&payload)).await,
                    Ok(Ok(()))
                )
            }
            Some(Session::Udp(session)) => session.send(target, &payload).await.is_ok(),
            Some(Session::Control) => true,
            Some(Session::ScopedUdp(hub, destination, source, _)) => {
                if let Some(target) = target {
                    *destination = target;
                }
                let reply = match &udp_ends {
                    Some((ended, _)) => Reply::VmessMux {
                        writer: writer.clone(),
                        ended: ended.clone(),
                    },
                    None => Reply::Stream(writer.clone()),
                };
                hub.0
                    .handle_target(reply, *source, destination, &payload, tag)
                    .await
                    .is_ok()
            }
            _ => false,
        };
        if !delivered {
            if let Some(Session::Udp(mut session)) = sessions.remove(&id) {
                session.abort();
            }
            end(&writer, id, ERROR).await?;
        }
    }
}
