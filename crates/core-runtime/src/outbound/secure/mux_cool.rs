//! Xray Mux.Cool uses VLESS and VMess command 3. The sing-mux client uses a TCP
//! destination and HTTP/2 and must remain a separate protocol.
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::{AnyStream, CMD_MUX, Carrier, Target, Vless, encode_vless_target};
use crate::outbound::{
    packet::{PacketWriter, udp_bridge_timeout, xudp_global_id},
    quic::udp_loopback_pair,
};

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEP_ALIVE: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
// Match Xray's per-worker lifetime. A delayed frame can never hit a reused ID.
const MAX_REQUESTS: u16 = 1024;

pub(super) struct Client {
    pub(super) tcp: Option<Arc<Pool>>,
    udp: Option<Arc<Pool>>,
    udp443: Udp443,
}

enum Udp443 {
    Reject,
    Skip,
    Allow,
}

impl Client {
    pub(super) fn new(value: &Value, vision: bool, at: &str) -> anyhow::Result<Self> {
        let count = |field: &str| -> anyhow::Result<i16> {
            if value[field].is_null() {
                return Ok(0);
            }
            value[field]
                .as_i64()
                .and_then(|n| n.try_into().ok())
                .ok_or_else(|| {
                    anyhow::anyhow!("{at}.multiplex.{field}: expected signed 16-bit concurrency")
                })
        };
        let tcp = match count("max_streams")? {
            n if n < 0 => None,
            _ if vision => anyhow::bail!("{at}: Vision does not support TCP over Mux.Cool"),
            // Xray 26.11.9 applies this floor only to the TCP pool.
            n => Some(Pool::new(n.max(128) as usize)),
        };
        let udp = match count("xudp_concurrency")? {
            n if n < 0 => None,
            0 => tcp.clone(),
            n => Some(Pool::new(n as usize)),
        };
        let udp443 = match value["xudp_proxy_udp443"].as_str().unwrap_or("") {
            "" | "reject" => Udp443::Reject,
            "skip" => Udp443::Skip,
            "allow" => Udp443::Allow,
            _ => anyhow::bail!("{at}: invalid xudp_proxy_udp443"),
        };
        Ok(Self { tcp, udp, udp443 })
    }

    pub(super) fn udp(&self, target: &Target) -> io::Result<Option<&Arc<Pool>>> {
        if target.port() == 443 {
            match self.udp443 {
                Udp443::Reject => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Mux.Cool rejects UDP/443",
                    ));
                }
                Udp443::Skip => return Ok(None),
                Udp443::Allow => {}
            }
        }
        Ok(self.udp.as_ref())
    }
}

pub(super) struct Pool {
    concurrency: usize,
    workers: tokio::sync::Mutex<Vec<Worker>>,
}

type Receivers = Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>>;

struct Worker {
    last_id: u16,
    frames: mpsc::Sender<Vec<u8>>,
    streams: Receivers,
}

struct Channel {
    id: u16,
    frames: mpsc::Sender<Vec<u8>>,
    streams: Receivers,
    incoming: mpsc::Receiver<Vec<u8>>,
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.streams.lock().unwrap().remove(&self.id);
    }
}

/// A reverse portal receives its carriers from an authenticated inbound.
pub struct Portal {
    domain: String,
    pool: Arc<Pool>,
}

impl Portal {
    pub(crate) fn reuse(&mut self, old: &Self) {
        if self.domain == old.domain {
            self.pool = old.pool.clone();
        }
    }

    pub(crate) fn new(domain: String) -> Self {
        Self {
            domain,
            pool: Pool::new(128),
        }
    }

    pub(crate) async fn connect(&self, target: &Target) -> io::Result<AnyStream> {
        if !matches!(target, Target::Domain(name, _) if name == &self.domain) {
            return self.pool.connect(None::<&Vless>, target).await;
        }
        let (local, carrier) = tokio::io::duplex(64 * 1024);
        let mut workers = self.pool.workers.lock().await;
        workers.retain(|w| !w.frames.is_closed());
        workers.push(Worker::new(Box::new(carrier), true));
        Ok(Box::new(local))
    }

    pub(crate) async fn connect_udp(&self, target: &Target) -> io::Result<UdpSocket> {
        self.pool.connect_udp(None::<&Vless>, target).await
    }
}

impl Worker {
    fn new(stream: AnyStream, reverse: bool) -> Self {
        let (frames, receiver) = mpsc::channel(32);
        let streams = Receivers::default();
        let control = reverse.then(|| {
            // Reserve channel 1 for the reverse control stream (UDP reverse:0).
            let mut frame = header(1, NEW, 0);
            frame[1] = 16;
            frame.extend_from_slice(b"\x02\0\0\x02\x07reverse");
            frames.try_send(frame).expect("empty control queue");
            frames.downgrade()
        });
        tokio::spawn(drive(stream, receiver, streams.clone(), control));
        Self {
            last_id: u16::from(reverse),
            frames,
            streams,
        }
    }
}

impl Pool {
    fn new(concurrency: usize) -> Arc<Self> {
        Arc::new(Self {
            concurrency,
            workers: Default::default(),
        })
    }

    async fn allocate(
        &self,
        client: Option<&impl Carrier>,
        target: &Target,
    ) -> io::Result<Channel> {
        let mut workers = self.workers.lock().await;
        let limit = if client.is_some() {
            MAX_REQUESTS
        } else {
            u16::MAX
        };
        workers.retain(|w| !w.frames.is_closed() && w.last_id < limit);
        let worker = match workers
            .iter_mut()
            .find(|w| w.streams.lock().unwrap().len() < self.concurrency)
        {
            Some(worker) => worker,
            None => {
                let Some(client) = client else {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "reverse: no available bridge",
                    ));
                };
                let stream = client.dial_stream(CMD_MUX, target).await?;
                workers.push(Worker::new(stream, false));
                workers.last_mut().unwrap()
            }
        };
        worker.last_id += 1;
        let id = worker.last_id;
        let (downstream, incoming) = mpsc::channel(8);
        worker.streams.lock().unwrap().insert(id, downstream);
        Ok(Channel {
            id,
            frames: worker.frames.clone(),
            streams: worker.streams.clone(),
            incoming,
        })
    }

    pub(super) async fn connect(
        &self,
        client: Option<&impl Carrier>,
        target: &Target,
    ) -> io::Result<AnyStream> {
        let dest = encode_vless_target(target)?;
        let mut channel = self.allocate(client, target).await?;
        let mut frame = header(channel.id, NEW, 0);
        frame[0..2].copy_from_slice(&((5 + dest.len()) as u16).to_be_bytes());
        frame.push(1); // TCP
        frame.extend_from_slice(&dest);
        channel
            .frames
            .send(frame)
            .await
            .map_err(|_| io::Error::other("Mux.Cool closed"))?;
        let (local, peer) = tokio::io::duplex(16 * 1024);
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(peer);
            let upload = async {
                let mut buf = [0; 8192];
                while let Ok(n) = read.read(&mut buf).await {
                    if n == 0
                        || channel
                            .frames
                            .send(data(channel.id, &buf[..n]))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
            };
            let download = async {
                while let Some(payload) = channel.incoming.recv().await {
                    if write.write_all(&payload).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! { _ = upload => {}, _ = download => {} }
            let _ = channel.frames.send(header(channel.id, END, 0)).await;
        });
        Ok(Box::new(local))
    }

    pub(super) async fn connect_udp(
        self: &Arc<Self>,
        client: Option<&impl Carrier>,
        target: &Target,
    ) -> io::Result<UdpSocket> {
        encode_vless_target(target)?;
        let global = xudp_global_id()?;
        let (local, peer) = udp_loopback_pair().await?;
        let mut channel = self.allocate(client, target).await?;
        let (pool, client, target) = (self.clone(), client.cloned(), target.clone());
        let timeout = udp_bridge_timeout();
        tokio::spawn(async move {
            let mut buf = vec![0; u16::MAX as usize];
            let mut writer = PacketWriter::xudp(channel.id, global);
            let mut attached = true;
            'relay: loop {
                tokio::select! {
                    received = peer.recv(&mut buf) => {
                        let Ok(n) = received else { break };
                        // Reconnect only on demand. New+Data carries the same Global ID
                        // on each replacement worker. Never replay a queued packet.
                        for attempt in 0..2 {
                            if let Ok(permit) = channel.frames.reserve().await {
                                let Ok(frame) = writer.frame(&target, &buf[..n]) else { break 'relay };
                                permit.send(frame);
                                break;
                            }
                            if attempt == 1 { break; }
                            let Ok(Ok(next)) = tokio::time::timeout(timeout, pool.allocate(client.as_ref(), &target)).await else { break };
                            channel = next;
                            writer = PacketWriter::xudp(channel.id, global);
                            attached = true;
                        }
                    }
                    packet = channel.incoming.recv(), if attached => {
                        if let Some(packet) = packet {
                            if peer.send(&packet).await.is_err() { break; }
                        } else if channel.frames.is_closed() {
                            attached = false;
                        } else {
                            break; // Explicit stream End, not transport loss.
                        }
                    }
                    _ = tokio::time::sleep(timeout) => break,
                }
            }
            let _ = channel.frames.send(header(channel.id, END, 0)).await;
        });
        Ok(local)
    }
}

fn header(id: u16, status: u8, option: u8) -> Vec<u8> {
    let [hi, lo] = id.to_be_bytes();
    vec![0, 4, hi, lo, status, option]
}

fn data(id: u16, payload: &[u8]) -> Vec<u8> {
    let [hi, lo] = id.to_be_bytes();
    let mut frame = Vec::with_capacity(payload.len() + 8);
    frame.extend_from_slice(&[0, 4, hi, lo, KEEP, DATA]);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

// Serialize whole frames here so cancellation of a stream cannot leave a
// partially written frame on the shared connection.
async fn drive(
    stream: AnyStream,
    mut frames: mpsc::Receiver<Vec<u8>>,
    streams: Receivers,
    control: Option<mpsc::WeakSender<Vec<u8>>>,
) {
    let (reader, mut writer) = tokio::io::split(stream);
    let read = receive(tokio::io::BufReader::new(reader), &streams);
    let write = async {
        while let Some(frame) = frames.recv().await {
            if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
    };
    let idle = async {
        if let Some(control) = control {
            // ACTIVE is protobuf's default state. Field 99 carries random padding.
            let mut heartbeat = [0x9a, 0x06, 8, 0, 0, 0, 0, 0, 0, 0, 0];
            while let Some(tx) = control.upgrade() {
                if getrandom::fill(&mut heartbeat[3..]).is_err()
                    || tx.send(data(1, &heartbeat)).await.is_err()
                {
                    return;
                }
                drop(tx);
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            return;
        }
        loop {
            tokio::time::sleep(Duration::from_secs(16)).await;
            if streams.lock().unwrap().is_empty() {
                break;
            }
        }
    };
    tokio::select! { _ = read => {}, _ = write => {}, _ = idle => {} }
    frames.close();
    streams.lock().unwrap().clear();
}

async fn receive(mut reader: impl AsyncReadExt + Unpin, streams: &Receivers) -> io::Result<()> {
    let mut meta = [0u8; 512];
    loop {
        let len = reader.read_u16().await? as usize;
        if !(4..=meta.len()).contains(&len) {
            return Err(io::Error::other("Mux.Cool metadata length"));
        }
        reader.read_exact(&mut meta[..len]).await?;
        let id = u16::from_be_bytes([meta[0], meta[1]]);
        let mut data = Vec::new();
        if meta[3] & DATA != 0 {
            data.resize(reader.read_u16().await? as usize, 0);
            reader.read_exact(&mut data).await?;
        }
        match meta[2] {
            NEW | KEEP_ALIVE => continue,
            KEEP | END => {}
            _ => return Err(io::Error::other("Mux.Cool frame status")),
        }
        if meta[2] == END || meta[3] & ERROR != 0 {
            streams.lock().unwrap().remove(&id);
        } else if meta[3] & DATA != 0 {
            let sink = streams.lock().unwrap().get(&id).cloned();
            if let Some(sink) = sink {
                // A stuck consumer must not stall every other channel forever.
                if tokio::time::timeout(Duration::from_secs(5), sink.send(data))
                    .await
                    .is_err()
                {
                    streams.lock().unwrap().remove(&id);
                }
            }
        }
    }
}
