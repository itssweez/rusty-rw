//! Preserve the QUIC peer while FinalMask changes the datagrams on the wire.
use super::bind_udp_with;
use crate::finalmask::realm::Registration;
use crate::finalmask::{DatagramMask, FrameSender, Frames, UDP_SIZE, UdpHop};
use crate::outbound::dial::DialOptions;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::sync::{Notify, mpsc};

type Socket = Arc<dyn AsyncUdpSocket>;

fn wrap_socket(
    sock: UdpSocket,
    runtime: &Arc<dyn quinn::Runtime>,
    wire_limit: Option<usize>,
) -> io::Result<Socket> {
    // quinn-udp enables GRO when wrapping the fd. Each masked datagram has its own headers.
    #[cfg(target_os = "linux")]
    let control = wire_limit.map(|_| sock.try_clone()).transpose()?;
    let socket = runtime.wrap_udp_socket(sock)?;
    #[cfg(target_os = "linux")]
    if let Some(control) = control {
        use crate::outbound::dial::set_int;
        use std::os::fd::AsRawFd;
        let fd = control.as_raw_fd();
        if let Err(e) = set_int(fd, libc::SOL_UDP, libc::UDP_GRO, 0)
            && e.raw_os_error() != Some(libc::ENOPROTOOPT)
        {
            return Err(e);
        }
        // Even a minimum-sized QUIC Initial expands beyond a normal link MTU
        // with Sudoku. Undo quinn-udp's DF settings on this socket only.
        if wire_limit.is_some_and(|limit| limit > UDP_SIZE) {
            set_int(
                fd,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_DONT,
            )?;
            if control.local_addr()?.is_ipv6() {
                set_int(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU_DISCOVER,
                    libc::IPV6_PMTUDISC_DONT,
                )?;
                set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0)?;
            }
        }
    }
    Ok(socket)
}

#[derive(Debug)]
enum Path {
    Fixed(Socket),
    Hopping(Box<Hop>),
}

#[derive(Debug)]
struct Hop {
    peer: SocketAddr,
    settings: Arc<UdpHop>,
    dial: DialOptions,
    wire_limit: Option<usize>,
    dual: bool,
    state: Mutex<Active>,
}

#[derive(Debug)]
struct Active {
    socket: Socket,
    previous: Option<Socket>,
    destination: SocketAddr,
    timer: Pin<Box<tokio::time::Sleep>>,
}

fn wire_addr(addr: SocketAddr, dual: bool) -> SocketAddr {
    if dual && let IpAddr::V4(ip) = addr.ip() {
        return SocketAddr::new(ip.to_ipv6_mapped().into(), addr.port());
    }
    addr
}

impl Hop {
    fn advance(&self, state: &mut Active) -> io::Result<()> {
        let target = self.settings.next_target(state.destination);
        if self.settings.local {
            let source = state.socket.local_addr()?.ip();
            let sock =
                HysteriaSocket::bind(target, &self.dial, Some(&self.settings), Some(source))?;
            let runtime =
                quinn::default_runtime().ok_or_else(|| io::Error::other("no quinn runtime"))?;
            let next = wrap_socket(sock, &runtime, self.wire_limit)?;
            state.previous = Some(std::mem::replace(&mut state.socket, next));
        }
        state.destination = target;
        Ok(())
    }
}

impl Path {
    fn current(&self, destination: SocketAddr) -> (Socket, SocketAddr) {
        match self {
            Self::Fixed(sock) => (Arc::clone(sock), destination),
            Self::Hopping(hop) => {
                let state = hop.state.lock().unwrap();
                (
                    Arc::clone(&state.socket),
                    wire_addr(state.destination, hop.dual),
                )
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let hop = match self {
            Self::Fixed(socket) => return socket.poll_recv(cx, bufs, meta),
            Self::Hopping(hop) => hop,
        };
        let mut state = hop.state.lock().unwrap();
        if state.timer.as_mut().poll(cx).is_ready() {
            if let Err(e) = hop.advance(&mut state) {
                crate::logging::warn(format_args!("Hysteria 2 UDP hop failed: {e}"));
            }
            let next = tokio::time::Instant::now() + hop.settings.interval().unwrap();
            state.timer.as_mut().reset(next);
            let _ = state.timer.as_mut().poll(cx);
        }
        // Keep accepting late replies on the previous socket until the next tick.
        if let Some(old) = &state.previous
            && let Poll::Ready(Ok(n)) = old.poll_recv(cx, bufs, meta)
        {
            return Poll::Ready(Ok(n));
        }
        state.socket.poll_recv(cx, bufs, meta)
    }
}

#[derive(Debug)]
pub(crate) struct HysteriaSocket {
    path: Arc<Path>,
    mask: Option<Arc<DatagramMask>>,
    queue: Option<SendQueue>,
    realm: Option<Arc<Registration>>,
}

impl HysteriaSocket {
    pub(crate) fn bind(
        addr: SocketAddr,
        dial: &DialOptions,
        hop: Option<&UdpHop>,
        source: Option<IpAddr>,
    ) -> io::Result<UdpSocket> {
        let dual = hop.is_some_and(UdpHop::mixed_ips);
        bind_udp_with(wire_addr(addr, dual), dial, dual, source)
    }

    pub(crate) fn wrap(
        sock: UdpSocket,
        runtime: &Arc<dyn quinn::Runtime>,
        config: &mut quinn::EndpointConfig,
        mask: Option<Arc<DatagramMask>>,
        hop: Option<(SocketAddr, Arc<UdpHop>, &DialOptions)>,
        realm: Option<Arc<Registration>>,
    ) -> io::Result<Socket> {
        let wire_limit = mask.as_ref().map(|m| m.wire_limit);
        let socket = wrap_socket(sock, runtime, wire_limit)?;
        let mut queued = false;
        if let Some(mask) = &mask {
            let size = mask
                .receive_limit
                .min(config.get_max_udp_payload_size() as usize);
            config
                .max_udp_payload_size(size as u16)
                .map_err(io::Error::other)?;
            queued = !mask.noise.is_empty() || mask.fragmenting;
        }
        let path = if let Some((addr, settings, dial)) = hop
            && let Some(interval) = settings.interval()
        {
            queued |= settings.local;
            Path::Hopping(Box::new(Hop {
                peer: wire_addr(addr, settings.mixed_ips()),
                dual: settings.mixed_ips(),
                settings,
                dial: dial.clone(),
                wire_limit,
                state: Mutex::new(Active {
                    socket,
                    previous: None,
                    destination: addr,
                    timer: Box::pin(tokio::time::sleep(interval)),
                }),
            }))
        } else if mask.is_some() {
            Path::Fixed(socket)
        } else {
            return Ok(socket);
        };
        let path = Arc::new(path);
        let queue = queued.then(|| SendQueue::new(Arc::clone(&path), mask.clone()));
        Ok(Arc::new(Self {
            path,
            mask,
            queue,
            realm,
        }))
    }
}

impl AsyncUdpSocket for HysteriaSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        if let Some(q) = &self.queue {
            return Box::pin(QueuePoller::new(q.tx.clone(), Arc::clone(&q.ready)));
        }
        match &*self.path {
            Path::Fixed(sock) => sock.clone().create_io_poller(),
            Path::Hopping(hop) => hop.state.lock().unwrap().socket.clone().create_io_poller(),
        }
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if let Some(q) = &self.queue {
            return q.push(transmit);
        }
        let (socket, destination) = self.path.current(transmit.destination);
        let mut sealed = Vec::new();
        let contents = if let Some(mask) = &self.mask {
            mask.seal(transmit.contents, &mut sealed)?;
            &sealed[..]
        } else {
            transmit.contents
        };
        socket.try_send(&Transmit {
            destination,
            contents,
            ..*transmit
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let res = std::task::ready!(self.path.poll_recv(cx, bufs, meta))?;
            if res == 0 {
                return Poll::Ready(Ok(0));
            }
            let mut out_count = 0;
            let realm = self.realm.as_ref().map(|r| r.server.lock().unwrap());
            for i in 0..res {
                let source = meta[i].addr;
                if realm
                    .as_deref()
                    .and_then(Option::as_ref)
                    .is_some_and(|r| r.input(&bufs[i][..meta[i].len], source))
                {
                    continue;
                }
                if let Path::Hopping(hop) = &*self.path {
                    if !hop.settings.accepts(source.ip(), hop.peer.ip()) {
                        continue;
                    }
                    meta[i].addr = hop.peer;
                }
                let len = meta[i].len;
                let range = if let Some(mask) = &self.mask {
                    if len > mask.wire_limit || meta[i].stride < len {
                        continue;
                    }
                    let Some(packet) = mask.open(&mut bufs[i][..len], source) else {
                        continue;
                    };
                    let len = packet.range.len();
                    if len > bufs[out_count].len() {
                        continue;
                    }
                    meta[i].len = len;
                    meta[i].stride = len;
                    if let Some(joined) = packet.joined {
                        bufs[out_count][..len].copy_from_slice(&joined[packet.range]);
                        meta[out_count] = meta[i];
                        out_count += 1;
                        continue;
                    }
                    packet.range
                } else {
                    0..len
                };
                if out_count != i {
                    let (dst, src) = bufs.split_at_mut(i);
                    dst[out_count][..range.len()].copy_from_slice(&src[0][range]);
                    meta[out_count] = meta[i];
                } else if range.start != 0 {
                    bufs[i].copy_within(range, 0);
                }
                out_count += 1;
            }
            if out_count > 0 {
                return Poll::Ready(Ok(out_count));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match &*self.path {
            Path::Fixed(sock) => sock.local_addr(),
            Path::Hopping(hop) => hop.state.lock().unwrap().socket.local_addr(),
        }
    }

    fn may_fragment(&self) -> bool {
        // Skip MTU probes for expanding masks and peers with small receive buffers.
        self.mask
            .as_ref()
            .is_some_and(|mask| mask.wire_limit > UDP_SIZE || mask.send_limit < 1452)
    }

    fn max_receive_segments(&self) -> usize {
        // Quinn sizes receive slots in units of at least 1200 bytes.
        if let Some(mask) = &self.mask {
            mask.wire_limit.div_ceil(1200)
        } else {
            match &*self.path {
                Path::Fixed(sock) => sock.max_receive_segments(),
                Path::Hopping(hop) => hop.state.lock().unwrap().socket.max_receive_segments(),
            }
        }
    }
}

// A delayed preamble or a fragmented write must finish before the next
// transmit. Quinn retries the entire transmit on WouldBlock, not a single frame.
#[derive(Debug)]
struct SendQueue {
    tx: mpsc::Sender<Packet>,
    ready: Arc<Notify>,
    worker: tokio::task::JoinHandle<()>,
}

#[derive(Debug)]
struct Packet {
    destination: SocketAddr,
    ecn: Option<quinn::udp::EcnCodepoint>,
    src_ip: Option<IpAddr>,
    data: Vec<u8>,
}

impl Packet {
    async fn send(&self, socket: &Socket, destination: SocketAddr, frame: &[u8]) -> io::Result<()> {
        let transmit = Transmit {
            destination,
            ecn: self.ecn,
            src_ip: self.src_ip,
            segment_size: None,
            contents: frame,
        };
        loop {
            match socket.try_send(&transmit) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let mut poller = socket.clone().create_io_poller();
                    poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
                }
                result => return result,
            }
        }
    }
}

impl FrameSender for (&Packet, &Path) {
    async fn send(&self, frames: Frames<'_>) -> io::Result<()> {
        let (packet, path) = *self;
        // A port change halfway through Gecko would split one message across peers.
        let (socket, destination) = path.current(packet.destination);
        for frame in frames.iter_for(destination) {
            packet.send(&socket, destination, frame).await?;
        }
        Ok(())
    }
}

impl SendQueue {
    fn new(path: Arc<Path>, mask: Option<Arc<DatagramMask>>) -> Self {
        let (tx, mut rx) = mpsc::channel::<Packet>(512);
        let ready = Arc::new(Notify::new());
        let writable = Arc::clone(&ready);
        let worker = tokio::spawn(async move {
            let counters = mask
                .as_deref()
                .map(DatagramMask::noise_counters)
                .unwrap_or_default();
            let mut deadlines = mask
                .as_ref()
                .filter(|m| !m.noise.is_empty())
                .map(|_| lru::LruCache::new(4096.try_into().unwrap()));
            let mut scratch = Vec::new();
            while let Some(packet) = rx.recv().await {
                writable.notify_waiters();
                let result = if let Some(mask) = mask.as_deref() {
                    let times = match &mut deadlines {
                        Some(cache) => cache
                            .get_or_insert_mut(packet.destination, || vec![None; mask.noise.len()])
                            .as_mut_slice(),
                        None => &mut [][..],
                    };
                    mask.send(
                        &packet.data,
                        &mut scratch,
                        times,
                        &counters,
                        (&packet, path.as_ref()),
                    )
                    .await
                } else {
                    let (socket, destination) = path.current(packet.destination);
                    packet.send(&socket, destination, &packet.data).await
                };
                if let Err(e) = result {
                    crate::logging::debug(format_args!("Hysteria 2 datagram send failed: {e}"));
                }
            }
        });
        Self { tx, ready, worker }
    }

    fn push(&self, tx: &Transmit) -> io::Result<()> {
        let slot = self.tx.try_reserve().map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock,
            mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe,
        })?;
        slot.send(Packet {
            destination: tx.destination,
            ecn: tx.ecn,
            src_ip: tx.src_ip,
            data: tx.contents.to_vec(),
        });
        Ok(())
    }
}

impl Drop for SendQueue {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

#[derive(Debug)]
struct QueuePoller {
    tx: mpsc::Sender<Packet>,
    ready: Arc<Notify>,
    wait: Option<Pin<Box<tokio::sync::futures::OwnedNotified>>>,
}

impl QueuePoller {
    fn new(tx: mpsc::Sender<Packet>, ready: Arc<Notify>) -> Self {
        Self {
            tx,
            ready,
            wait: None,
        }
    }
}

impl UdpPoller for QueuePoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.tx.is_closed() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if self.tx.capacity() != 0 {
                self.wait = None;
                return Poll::Ready(Ok(()));
            }
            // Subscribe before checking capacity again so a dequeue cannot race registration.
            if self.wait.is_none() {
                self.wait = Some(Box::pin(self.ready.clone().notified_owned()));
                continue;
            }
            std::task::ready!(self.wait.as_mut().unwrap().as_mut().poll(cx));
            self.wait = None;
        }
    }
}
