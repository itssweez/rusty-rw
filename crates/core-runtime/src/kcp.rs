//! Xray mKCP. The wire format uses a 16-bit conversation and selective ACKs.
use crate::finalmask::{DatagramMask, FrameSender, Frames, MaskTransport};
use crate::inbound::AnyStream;
use crate::outbound::dial::{self, DialOptions};
use anyhow::{Context, ensure};
use bytes::{Buf, Bytes, BytesMut};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

const DATA: u8 = 1;
const TERMINATE: u8 = 2;
const PING: u8 = 3;
const HEADER: usize = 18;
const MAX_PACKET: usize = 2048;
pub(crate) const DEFAULT_MTU: usize = 1350;

#[derive(Clone)]
pub(crate) struct Config {
    mask: Option<Arc<DatagramMask>>,
    mtu: usize,
    retry: Duration,
    up: usize,
    down: u32,
}

impl Config {
    pub(crate) fn has_realm(&self) -> bool {
        self.mask.as_ref().is_some_and(|m| m.realm.is_some())
    }

    pub fn parse(map: &Map<String, Value>) -> anyhow::Result<Self> {
        Self::parse_for(map, false)
    }

    fn parse_for(map: &Map<String, Value>, server: bool) -> anyhow::Result<Self> {
        let read = |key: &str, default: u64| match map.get(key) {
            None => Ok(default),
            Some(value) => value
                .as_u64()
                .filter(|&n| n <= u32::MAX as u64)
                .with_context(|| format!("kcpSettings.{key}")),
        };
        let mtu = read("mtu", DEFAULT_MTU as u64)?;
        let tti = read("tti", 50)?;
        ensure!(
            (576..=1460).contains(&mtu) && (10..=5000).contains(&tti),
            "invalid mKCP mtu or tti"
        );
        let multiplier = read("cwndMultiplier", 1)?;
        let buffer = read("maxSendingWindow", 2 * 1024 * 1024)?;
        ensure!(
            multiplier > 0,
            "kcpSettings.cwndMultiplier: expected at least 1"
        );
        ensure!(
            buffer >= mtu,
            "kcpSettings.maxSendingWindow: expected at least one MTU"
        );
        let window = |key, default| -> anyhow::Result<u64> {
            let capacity = read(key, default)?;
            Ok((capacity * 1048576 / mtu * tti / 1000).clamp(8, 128))
        };
        let mask = map
            .get("obfs")
            .map(|v| {
                DatagramMask::parse(v, server, MaskTransport::Kcp(mtu as usize), "finalmask.udp")
            })
            .transpose()?;
        Ok(Self {
            mask: mask.map(Arc::new),
            mtu: mtu as usize,
            retry: Duration::from_millis((tti * 3).clamp(100, 5000)),
            // We send immediately, so both limits apply to the unacknowledged packets.
            up: (window("uplinkCapacity", 5)? * multiplier).min(buffer / mtu) as usize,
            down: window("downlinkCapacity", 20)? as u32,
        })
    }
}

type Key = (SocketAddr, u16);

#[derive(Default)]
struct Sessions {
    peers: HashMap<Key, mpsc::Sender<Bytes>>,
    tasks: JoinSet<Key>,
}

pub(crate) struct Listener {
    sessions: Arc<Mutex<Sessions>>,
    drain: oneshot::Receiver<crate::inbound::udp::Drain>,
    socket: Arc<UdpSocket>,
    config: Config,
}

impl Listener {
    pub fn new(
        socket: Arc<UdpSocket>,
        sockets: &mut crate::inbound::Sockets,
        transport: &Value,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            socket,
            sessions: sockets.udp_state(Mutex::default),
            drain: sockets.drain_request(),
            config: Config::parse_for(
                transport.as_object().context("missing kcp transport")?,
                true,
            )?,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub async fn serve<F, Fut>(mut self, router: &Arc<crate::route::Router>, process: F)
    where
        F: Fn(AnyStream, SocketAddr, SocketAddr) -> Fut,
        Fut: Future<Output = io::Result<()>> + Send + 'static,
    {
        let Ok(local) = self.local_addr() else { return };
        let counters = self
            .config
            .mask
            .as_deref()
            .map(DatagramMask::noise_counters)
            .unwrap_or_default();
        if let Some(mask) = &self.config.mask {
            mask.attach_router(router);
        }
        // The receive loop owns the table until the port is reclaimed or idle.
        let Sessions { peers, tasks } = &mut *self.sessions.lock().await;
        let mut realm = self
            .config
            .mask
            .as_ref()
            .and_then(|mask| mask.realm.as_ref())
            .map(|r| r.serve(self.socket.clone()));
        let mut idle = None;
        let mut accepting = true;
        let mut buffer = BytesMut::new();
        loop {
            buffer.reserve(
                self.config
                    .mask
                    .as_ref()
                    .map_or(MAX_PACKET, |m| m.wire_limit + 1),
            );
            let received = tokio::select! {
                biased;
                request = &mut self.drain, if accepting => {
                    accepting = false;
                    if let Ok(request) = request {
                        // Stop advertising the old port while established sessions drain.
                        realm = None;
                        let _ = request.released.send(());
                        idle = Some(request.idle);
                    }
                    continue;
                }
                result = tasks.join_next(), if !tasks.is_empty() || idle.is_some() => {
                    match result {
                        Some(Ok(key)) => { peers.remove(&key); }
                        Some(Err(_)) => peers.retain(|_, tx| !tx.is_closed()),
                        None => {
                            let _ = idle.take().unwrap().send(());
                            return std::future::pending().await;
                        }
                    }
                    continue;
                }
                received = self.socket.recv_buf_from(&mut buffer) => received,
            };
            let Ok((_, peer)) = received else { break };
            if realm.as_ref().is_some_and(|r| r.input(&buffer, peer)) {
                buffer.clear();
                continue;
            }
            let Some(packet) = unpack(&mut buffer, self.config.mask.as_deref(), peer) else {
                continue;
            };
            if packet.len() < 4 {
                continue;
            }
            let conv = u16::from_be_bytes([packet[0], packet[1]]);
            let key = (peer, conv);
            if let Some(tx) = peers.get(&key) {
                let _ = tx.try_send(packet);
                continue;
            }
            // Never create session state for stray acks, probes or late retransmissions.
            if idle.is_some()
                || peers.len() >= 1024
                || packet.len() <= HEADER
                || packet[2] != DATA
                || word(&packet, 8) != 0
                || data_len(&packet) == 0
                || data_len(&packet) + HEADER > packet.len()
            {
                continue;
            }
            let (tx, rx) = mpsc::channel(32);
            let _ = tx.try_send(packet);
            peers.insert(key, tx);
            let (application, wire) = tokio::io::duplex(32 * 1024);
            let serve = process(Box::new(application), peer, local);
            let socket = self.socket.clone();
            let config = self.config.clone();
            let counters = counters.clone();
            tasks.spawn(async move {
                let _ = tokio::try_join!(
                    serve,
                    transfer(socket, peer, conv, config, wire, Some(rx), counters)
                );
                key
            });
        }
    }
}

pub(crate) async fn connect(
    config: Config,
    host: &str,
    port: u16,
    dial: &DialOptions,
) -> io::Result<AnyStream> {
    let socket = if let Some(realm) = config.mask.as_ref().and_then(|m| m.realm.as_ref()) {
        let (socket, peer) = realm.dial(dial, None).await?;
        socket.connect(peer).await?;
        socket
    } else if let Some(hop) = &dial.hop {
        hop.connect_udp(&dial.proxy_target(host, port).await?)
            .await?
    } else {
        if dial.detour.is_some() {
            return Err(io::Error::other("mKCP: unresolved UDP proxy"));
        }
        let addr = dial::resolve_with(host, port, dial.domain_strategy)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::other("mKCP: empty DNS answer"))?;
        dial::connect_udp(addr, dial).await?
    };
    let peer = socket.peer_addr()?;
    let conv = getrandom::u32().map_err(|_| io::Error::other("mKCP: rng"))? as u16;
    let (application, wire) = tokio::io::duplex(32 * 1024);
    let counters = config
        .mask
        .as_deref()
        .map(DatagramMask::noise_counters)
        .unwrap_or_default();
    tokio::spawn(transfer(
        Arc::new(socket),
        peer,
        conv,
        config,
        wire,
        None,
        counters,
    ));
    Ok(Box::new(application))
}

fn word(packet: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(packet[offset..offset + 4].try_into().unwrap())
}

fn data_len(packet: &[u8]) -> usize {
    u16::from_be_bytes([packet[16], packet[17]]) as usize
}

fn unpack(buf: &mut BytesMut, mask: Option<&DatagramMask>, peer: SocketAddr) -> Option<Bytes> {
    let mut packet = buf.split();
    if let Some(mask) = mask {
        if packet.len() > mask.wire_limit {
            return None;
        }
        let opened = mask.open(&mut packet, peer)?;
        if opened.range.len() >= MAX_PACKET {
            return None;
        }
        if let Some(joined) = opened.joined {
            return Some(Bytes::from(joined).slice(opened.range));
        }
        packet.truncate(opened.range.end);
        packet.advance(opened.range.start);
    }
    (packet.len() < MAX_PACKET).then(|| packet.freeze())
}

// One scratch buffer per session. Retransmissions keep the original segments
// and generate fresh framing, including new nonces, on every send.
struct Sender<'a> {
    socket: &'a UdpSocket,
    peer: SocketAddr,
    mask: Option<&'a DatagramMask>,
    scratch: Vec<u8>,
    noise_at: Vec<Option<std::time::Instant>>,
    counters: &'a [AtomicU32],
}

impl FrameSender for (&UdpSocket, SocketAddr) {
    async fn send(&self, frames: Frames<'_>) -> io::Result<()> {
        let (socket, peer) = *self;
        for frame in frames.iter_for(peer) {
            socket.send_to(frame, peer).await?;
        }
        Ok(())
    }
}

impl Sender<'_> {
    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if let Some(mask) = self.mask {
            mask.send(
                packet,
                &mut self.scratch,
                &mut self.noise_at,
                self.counters,
                (self.socket, self.peer),
            )
            .await?;
        } else {
            self.socket.send_to(packet, self.peer).await?;
        }
        Ok(())
    }
}

async fn receive(
    socket: &UdpSocket,
    peer: SocketAddr,
    mask: Option<&DatagramMask>,
    input: &mut Option<mpsc::Receiver<Bytes>>,
    buf: &mut BytesMut,
) -> io::Result<Bytes> {
    if let Some(rx) = input {
        return rx
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into());
    }
    loop {
        buf.reserve(mask.map_or(MAX_PACKET, |m| m.wire_limit + 1));
        socket.recv_buf(buf).await?;
        if let Some(packet) = unpack(buf, mask, peer) {
            return Ok(packet);
        }
    }
}

async fn transfer(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    conv: u16,
    config: Config,
    mut wire: DuplexStream,
    mut input: Option<mpsc::Receiver<Bytes>>,
    counters: Arc<[AtomicU32]>,
) -> io::Result<()> {
    let mut unacked = BTreeMap::<u32, (Vec<u8>, Instant, u8)>::new();
    let mut received = BTreeMap::<u32, Bytes>::new();
    let mut next = 0u32;
    let mut send = 0u32;
    let mut limit: Option<u32> = None;
    let mut sender = Sender {
        socket: &socket,
        peer,
        mask: config.mask.as_deref(),
        scratch: Vec::new(),
        noise_at: vec![None; counters.len()],
        counters: &counters,
    };
    let mut closing = false;
    let start = Instant::now();
    let mut last_packet = start;
    let mut last_send = start;
    let mut timer = tokio::time::interval(config.retry);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut output = vec![0; config.mtu];
    output[..2].copy_from_slice(&conv.to_be_bytes());
    output[2] = DATA;
    let mut control = [0; 21];
    control[..2].copy_from_slice(&conv.to_be_bytes());
    let mut buffer = BytesMut::new();
    loop {
        let oldest = unacked.keys().next().copied().unwrap_or(send);
        if closing && unacked.is_empty() {
            control[2] = TERMINATE;
            control[3] = 1;
            control[4..8].copy_from_slice(&send.to_be_bytes());
            control[8..12].copy_from_slice(&next.to_be_bytes());
            sender.send(&control[..16]).await?;
            return Ok(());
        }
        tokio::select! {
            data = receive(&socket, peer, config.mask.as_deref(), &mut input, &mut buffer) => {
                let mut packet = data?;
                while packet.len() >= 16 && packet[..2] == conv.to_be_bytes() {
                    let close = packet[3] & 1 != 0;
                    match packet[2] {
                        DATA if packet.len() >= HEADER => {
                            let len = data_len(&packet);
                            if len == 0 || HEADER + len > packet.len() { break; }
                            let index = word(&packet, 8);
                            let time = word(&packet, 4);
                            packet.advance(HEADER);
                            let payload = packet.split_to(len);
                            if index.wrapping_sub(next) < config.down {
                                received.entry(index).or_insert(payload);
                                while let Some(payload) = received.remove(&next) {
                                    timeout(Duration::from_secs(30), wire.write_all(&payload)).await??;
                                    next = next.wrapping_add(1);
                                }
                            } else if index.wrapping_sub(next) < 1<<31 { continue; }
                            control[2] = 0;
                            control[4..8].copy_from_slice(&next.wrapping_add(config.down).to_be_bytes());
                            control[8..12].copy_from_slice(&next.to_be_bytes());
                            control[12..16].copy_from_slice(&time.to_be_bytes());
                            control[16] = 1;
                            control[17..].copy_from_slice(&index.to_be_bytes());
                            sender.send(&control).await?;
                            last_send = Instant::now();
                        }
                        0 | PING => {
                            let count = if packet[2] == 0 {
                                let Some(&n) = packet.get(16) else { break };
                                let size = 17 + 4 * usize::from(n);
                                if packet.len() < size { break; }
                                // Reordered ACKs must never close a newer receive window.
                                let end = word(&packet,4);
                                if limit.is_none_or(|old| end.wrapping_sub(old) < 1<<31) {
                                    limit = Some(end);
                                }
                                for offset in (17..size).step_by(4) {
                                    unacked.remove(&word(&packet, offset));
                                }
                                size
                            } else { 16 };
                            let ack = word(&packet, 8);
                            while let Some((&index, _)) = unacked.first_key_value() {
                                if ack == index || ack.wrapping_sub(index) >= 1<<31 { break; }
                                unacked.pop_first();
                            }
                            packet.advance(count);
                        }
                        TERMINATE => return Ok(()),
                        _ => break,
                    }
                    last_packet = Instant::now();
                    if close { return Ok(()); }
                }
            }
            n = wire.read(&mut output[HEADER..]), if !closing && unacked.len() < config.up && limit.is_none_or(|end| end != send && end.wrapping_sub(send) < 1<<31) => {
                let n = n?;
                if n == 0 { closing = true; continue; }
                output[4..8].copy_from_slice(&(start.elapsed().as_millis() as u32).to_be_bytes());
                output[8..12].copy_from_slice(&send.to_be_bytes());
                output[12..16].copy_from_slice(&oldest.to_be_bytes());
                output[16..18].copy_from_slice(&(n as u16).to_be_bytes());
                output.truncate(HEADER+n);
                sender.send(&output).await?;
                last_send = Instant::now();
                let packet = std::mem::replace(&mut output, vec![0; config.mtu]);
                output[..2].copy_from_slice(&conv.to_be_bytes());
                output[2] = DATA;
                unacked.insert(send, (packet,last_send,0));
                send = send.wrapping_add(1);
            }
            _ = timer.tick() => {
                if last_packet.elapsed() >= Duration::from_secs(30) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                for (packet, timestamp, retries) in unacked.values_mut() {
                    if timestamp.elapsed() < config.retry { continue; }
                    if *retries >= 12 { return Err(io::ErrorKind::TimedOut.into()); }
                    packet[12..16].copy_from_slice(&oldest.to_be_bytes());
                    sender.send(packet).await?;
                    *timestamp = Instant::now();
                    *retries += 1;
                    last_send = *timestamp;
                }
                if last_send.elapsed() >= Duration::from_secs(3) {
                    control[2] = PING;
                    control[4..8].copy_from_slice(&oldest.to_be_bytes());
                    control[8..12].copy_from_slice(&next.to_be_bytes());
                    control[12..16].copy_from_slice(&(config.retry.as_millis() as u32).to_be_bytes());
                    sender.send(&control[..16]).await?;
                    last_send = Instant::now();
                }
            }
        }
    }
}
