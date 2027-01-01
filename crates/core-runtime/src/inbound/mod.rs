use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, ready};

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::clash_state::{self, policy::Limits};
use crate::logging;
use crate::outbound::shadowsocks::stream::{SsReader, SsWriter};
use crate::route::{ConnContext, Decision, DialInfo, Router, RouterInner, hijack_dns};

pub mod direct;
pub mod hysteria2;
pub mod mixed;
pub mod mux;
pub mod proxy;
mod proxy_protocol;
pub mod shadowsocks;
pub mod tls;
pub(crate) mod transport;
pub mod tun;
pub(crate) mod udp;
pub(crate) mod unix;
pub mod vmess;
pub(crate) mod wireguard;
pub(crate) mod xudp;

#[cfg(target_os = "linux")]
mod relay;

fn handshake_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + clash_state::policy::handshake()
}

async fn before<T>(
    deadline: tokio::time::Instant,
    request: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    if deadline <= tokio::time::Instant::now() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    tokio::time::timeout_at(deadline, request)
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
}

/// A TCP listener on `addr`, with `SO_REUSEADDR`.
///
/// The reference's Go runtime sets it on every listener, and without it a
/// rebind right after a reload loses to a TIME_WAIT socket the previous
/// instance left behind — one half of issue #5's `Address in use`. Off
/// Windows, where `SO_REUSEADDR` means "let two sockets own the port".
fn listen_tcp(
    addr: SocketAddr,
    options: &serde_json::Map<String, Value>,
) -> io::Result<tokio::net::TcpListener> {
    let socket = listen_socket(addr, options, false)?;
    socket.listen(128)?;
    tokio::net::TcpListener::from_std(socket.into())
}

fn listen_udp(
    addr: SocketAddr,
    options: &serde_json::Map<String, Value>,
) -> io::Result<tokio::net::UdpSocket> {
    tokio::net::UdpSocket::from_std(listen_socket(addr, options, true)?.into())
}

type SocketPair = (Option<Arc<TcpListener>>, Option<Arc<UdpSocket>>);

// A staged listener can borrow a running socket without starting a second
// accept loop. Weak handles never extend the lifetime of a stopped listener.
#[derive(Default)]
pub(crate) struct Sockets {
    pub tcp: Weak<TcpListener>,
    pub unix: Weak<tokio::net::UnixListener>,
    pub udp: Weak<UdpSocket>,
    pub realm: Weak<crate::finalmask::realm::Registration>,
    #[cfg(target_os = "linux")]
    pub tun: Weak<tun::TunFd>,
    pub sessions: Sessions,
    pub settings: Option<tokio::sync::watch::Sender<proxy::Settings>>,
    pub udp_state: Option<Arc<dyn std::any::Any + Send + Sync>>,
    pub drain: Option<tokio::sync::oneshot::Sender<udp::Drain>>,
}

pub(crate) type Connections = Arc<tokio::sync::Mutex<tokio::task::JoinSet<()>>>;

// Sessions follow the logical inbound even when its socket changes. The accept
// loop locks its task set once for its entire lifetime, never per connection.
#[derive(Clone, Default)]
pub(crate) struct Sessions {
    pub tcp: Weak<tokio::sync::Mutex<tokio::task::JoinSet<()>>>,
    replay: Option<Arc<vmess::Replay>>,
    pub uot: Option<tokio::sync::watch::Sender<bool>>,
    pub hy2_timeout: Option<Arc<portable_atomic::AtomicU64>>,
    users: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

impl Sessions {
    // Ports of one inbound use the same credentials, but each accept loop
    // owns its own task set for its entire lifetime.
    pub(crate) fn sibling(&self) -> Self {
        Self {
            tcp: Weak::new(),
            ..self.clone()
        }
    }

    fn connections(&mut self) -> Connections {
        let tasks = self.tcp.upgrade().unwrap_or_default();
        self.tcp = Arc::downgrade(&tasks);
        tasks
    }

    // Different protocols have different account keys. Retain the same watch
    // channel so revocations still reach streams accepted on earlier ports.
    fn users<T: Send + Sync + 'static>(
        &mut self,
        parse: impl FnOnce() -> anyhow::Result<T>,
    ) -> anyhow::Result<tokio::sync::watch::Sender<T>> {
        use tokio::sync::watch::Sender;
        if let Some(users) = &self.users {
            return users
                .downcast_ref::<Sender<T>>()
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("incompatible listener accounts"));
        }
        let users = Sender::new(parse()?);
        self.users = Some(Arc::new(users.clone()));
        Ok(users)
    }
}

impl Sockets {
    pub(crate) fn set_realm_accepting(&self, accepting: bool) {
        if let Some(realm) = self.realm.upgrade() {
            realm.set_accepting(accepting);
        }
    }

    fn settings(
        &mut self,
        obj: &Value,
        at: &str,
    ) -> anyhow::Result<tokio::sync::watch::Sender<proxy::Settings>> {
        match self.settings.take() {
            Some(settings) => Ok(settings),
            None => Ok(tokio::sync::watch::Sender::new(proxy::Settings::build(
                obj, at, None,
            )?)),
        }
    }

    // UDP tables belong to a particular bound socket, not to the current port of the tag.
    pub(crate) fn udp_state<T: Send + Sync + 'static>(
        &mut self,
        create: impl FnOnce() -> T,
    ) -> Arc<T> {
        if let Some(state) = &self.udp_state {
            return state.clone().downcast().expect("matching UDP protocol");
        }
        let state = Arc::new(create());
        self.udp_state = Some(state.clone());
        state
    }

    pub(crate) fn drain_request(&mut self) -> tokio::sync::oneshot::Receiver<udp::Drain> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self.udp.strong_count() > 0 {
            self.drain = Some(tx);
        }
        rx
    }

    fn tcp(
        &mut self,
        addr: SocketAddr,
        options: &serde_json::Map<String, Value>,
    ) -> io::Result<Arc<TcpListener>> {
        if let Some(socket) = self.tcp.upgrade() {
            return Ok(socket);
        }
        let socket = Arc::new(listen_tcp(addr, options)?);
        self.tcp = Arc::downgrade(&socket);
        Ok(socket)
    }

    fn udp(
        &mut self,
        addr: SocketAddr,
        options: &serde_json::Map<String, Value>,
    ) -> io::Result<Arc<UdpSocket>> {
        if let Some(socket) = self.udp.upgrade() {
            return Ok(socket);
        }
        let socket = Arc::new(listen_udp(addr, options)?);
        self.udp_state = None;
        self.udp = Arc::downgrade(&socket);
        Ok(socket)
    }

    fn pair(
        &mut self,
        addr: SocketAddr,
        obj: &serde_json::Map<String, Value>,
    ) -> io::Result<SocketPair> {
        let tcp = network_includes_tcp(obj);
        let udp = network_includes_udp(obj);
        if !tcp && !udp {
            return Err(io::Error::other("network excludes both tcp and udp"));
        }
        let mut addr = addr;
        if tcp && udp && addr.port() == 0 {
            if let Some(listener) = self.tcp.upgrade() {
                addr = listener.local_addr()?;
            } else if let Some(socket) = self.udp.upgrade() {
                addr = socket.local_addr()?;
            } else {
                // Pick UDP first. Windows can exclude a TCP ephemeral port
                // from the UDP range, and the two protocols must share a port.
                let mut error = io::Error::other("no shared tcp/udp port");
                for _ in 0..32 {
                    let sock = Arc::new(listen_udp(addr, obj)?);
                    match self.tcp(sock.local_addr()?, obj) {
                        Ok(listener) => {
                            self.udp = Arc::downgrade(&sock);
                            return Ok((Some(listener), Some(sock)));
                        }
                        Err(e) => error = e,
                    }
                }
                return Err(error);
            }
        }
        let listener = tcp.then(|| self.tcp(addr, obj)).transpose()?;
        let socket = udp.then(|| self.udp(addr, obj)).transpose()?;
        Ok((listener, socket))
    }
}

fn listen_socket(
    addr: SocketAddr,
    options: &serde_json::Map<String, Value>,
    udp: bool,
) -> io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let (kind, protocol) = if udp {
        (Type::DGRAM, Protocol::UDP)
    } else {
        (Type::STREAM, Protocol::TCP)
    };
    let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    #[cfg(unix)]
    if !udp
        || !matches!(
            options.get("type").and_then(Value::as_str),
            Some("hysteria2" | "trojan" | "vless")
        )
    {
        socket.set_reuse_address(true)?;
    }
    if let Some(only) = options.get("ipv6_only").and_then(Value::as_bool) {
        if addr.is_ipv6() {
            socket.set_only_v6(only)?;
        } else if only {
            return Err(io::Error::other("ipv6_only requires an IPv6 listener"));
        }
    }
    #[cfg(unix)]
    if !options.is_empty() {
        use std::os::fd::AsRawFd;
        let settings =
            crate::outbound::dial::DialOptions::parse(options).map_err(io::Error::other)?;
        if !settings.is_empty() {
            settings.apply(socket.as_raw_fd(), &addr, udp)?;
            if !udp && let Some(queue) = settings.tcp_fast_open {
                crate::outbound::dial::set_int(
                    socket.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_FASTOPEN,
                    queue,
                )?;
            }
        }
    }
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// An error from a serving loop: log it loudly and pause, never end the loop.
///
/// Every inbound used to `return` on the first `accept` failure, which drops
/// the socket — the process stays `running` while the port goes dark, which
/// is how issue #5 reported it. For `direct` the TCP
/// and UDP halves are `select!`ed, so one transient error took both down.
/// We own this socket, so nothing that fails on it is permanent; `EMFILE` and
/// friends clear up, and a socket that really is gone is worth shouting about
/// once a second rather than dying silently.
pub async fn serve_stalled(scope: &str, err: &io::Error) {
    logging::error(format_args!("{scope}: {err}; keeping the listener up"));
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
}

/// Object-safe stream for dial results (TCP, TLS, future transports).
///
/// `Any` is here so the relay can recognise a bare `TcpStream` behind the box
/// and hand both ends to the kernel (`splice`) instead of copying.
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any {
    fn as_any(&self) -> &dyn std::any::Any;
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any> ProxyStream for T {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}
pub type AnyStream = Box<dyn ProxyStream>;
pub type AnyRead = Box<dyn AsyncRead + Send + Unpin>;
pub type AnyWrite = Box<dyn AsyncWrite + Send + Unpin>;

/// Only our server record layer can stop sealing after the final Vision frame.
pub(crate) fn vision_direct_write(stream: &mut AnyStream, enable: bool) -> bool {
    let stream = (**stream).as_any_mut();
    if let Some(inner) = stream.downcast_mut::<AnyStream>() {
        return vision_direct_write(inner, enable);
    }
    if let Some(prefix) = stream.downcast_mut::<mux::PrefixedStream>() {
        return vision_direct_write(&mut prefix.inner, enable);
    }
    if let Some(tls) = stream.downcast_mut::<tls::TlsStream<TcpStream>>() {
        return tls.direct_write(enable);
    }
    stream
        .downcast_mut::<tls::TlsStream<AnyStream>>()
        .is_some_and(|tls| tls.direct_write(enable))
}

/// Vision's peer can stop outer TLS encryption independently of our writes.
/// Switch only the read side, preserving bytes already buffered by TLS.
pub(crate) fn enable_vision_direct_read(stream: &mut AnyStream) -> bool {
    let stream = (**stream).as_any_mut();
    if let Some(inner) = stream.downcast_mut::<AnyStream>() {
        return enable_vision_direct_read(inner);
    }
    if let Some(prefix) = stream.downcast_mut::<mux::PrefixedStream>() {
        return enable_vision_direct_read(&mut prefix.inner);
    }
    if let Some(tls) = stream.downcast_mut::<tls::TlsStream<TcpStream>>() {
        return tls.enable_direct_read();
    }
    if let Some(tls) = stream.downcast_mut::<tls::TlsStream<AnyStream>>() {
        return tls.enable_direct_read();
    }
    if let Some(alpn) = stream.downcast_mut::<AlpnStream>() {
        return enable_vision_direct_read(&mut alpn.inner);
    }
    if let Some(vless) = stream.downcast_mut::<crate::outbound::secure::VlessStream>() {
        return vless.enable_vision_direct_read();
    }
    if let Some(tls) = stream.downcast_mut::<crate::tls_utls::FingerprintStream<AnyStream>>() {
        tls.enable_direct_read();
        return true;
    }
    if let Some(tls) = stream.downcast_mut::<crate::tls_utls::FingerprintStream<TcpStream>>() {
        tls.enable_direct_read();
        return true;
    }
    false
}

/// A stream carrying its negotiated ALPN protocol from the TLS handshake.
pub struct AlpnStream {
    inner: AnyStream,
    alpn: Option<Vec<u8>>,
}

impl AlpnStream {
    pub fn new(inner: AnyStream, alpn: Option<Vec<u8>>) -> Self {
        Self { inner, alpn }
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
}

impl AsyncRead for AlpnStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for AlpnStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Retrieve the negotiated ALPN protocol, if this stream carried a TLS handshake.
pub fn stream_alpn(stream: &AnyStream) -> Option<&[u8]> {
    if let Some(a) = (**stream).as_any().downcast_ref::<AlpnStream>() {
        return a.alpn();
    }
    inbound_tls(stream)?.1
}

// Unix and masked sockets enter the protocol handler as boxed streams.
fn inbound_tls(stream: &AnyStream) -> Option<(&str, Option<&[u8]>)> {
    let any = (**stream).as_any();
    if let Some(t) = any.downcast_ref::<tls::TlsStream<TcpStream>>() {
        return Some((&t.server_name, t.alpn.as_deref()));
    }
    if let Some(t) = any.downcast_ref::<tls::TlsStream<AnyStream>>() {
        return Some((&t.server_name, t.alpn.as_deref()));
    }
    inbound_tls(any.downcast_ref::<AnyStream>()?)
}

/// An established upstream connection: raw streams or a shadowsocks codec.
pub enum Conn {
    Plain(AnyStream),
    Shadowsocks(Box<SsReader<AnyRead>>, SsWriter<AnyWrite>),
}

// A `Conn` is a finished upstream stream; the runtime fetches (rule-sets,
// provider updates) read and write one directly.
impl Conn {
    /// A nested proxy or probe needs a duplex stream. Keep the specialized
    /// Shadowsocks chunk relay on the normal client path.
    pub fn into_plain(self) -> io::Result<AnyStream> {
        self.into_plain_with(None)
    }

    fn into_plain_with(self, tasks: Option<&mut crate::TaskGuard>) -> io::Result<AnyStream> {
        match self {
            Conn::Plain(stream) => Ok(stream),
            Conn::Shadowsocks(..) => {
                let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
                let (stream, peer) = tokio::io::duplex(SMALL_RELAY_BUF);
                let task = runtime.spawn(async move {
                    let _ = pump_conn_tracked(peer, self, &[], None).await;
                });
                if let Some(tasks) = tasks {
                    tasks.push(task);
                }
                Ok(Box::new(stream))
            }
        }
    }
}

/// SOCKS reply state on the client side of a mixed inbound connection.
enum LazyReply {
    /// HTTP CONNECT path: no SOCKS reply is due.
    None,
    /// SOCKS success reply waiting to be flushed on first payload I/O.
    Pending(Vec<u8>),
    /// Success reply flushed.
    Sent,
    /// Terminal: success flushed, or failure written, or never applicable.
    Done,
}

/// Client stream that flushes the SOCKS success reply as soon as the upstream
/// connection is up (reference `ConnHandshakeSuccess`, called by the router the
/// moment the dial returns), and defensively on the first read/write as well
/// (reference `LazyConn`) for a path that establishes the upstream silently.
pub struct ClientConn {
    inner: AnyStream,
    reply: LazyReply,
    /// the socket's address, kept here because a boxed stream has none to ask:
    /// `direct` needs it to work out its destination, and only ever holds a
    /// real socket there
    local: Option<SocketAddr>,
    vless_route: Option<u16>,
}

impl ClientConn {
    /// SOCKS path: success `reply` bytes flush on first payload I/O.
    pub fn socks(inner: TcpStream, reply: Vec<u8>) -> Self {
        let local = inner.local_addr().ok();
        Self {
            inner: Box::new(inner),
            vless_route: None,
            reply: LazyReply::Pending(reply),
            local,
        }
    }

    /// HTTP CONNECT path: the 200 response is written by the caller.
    pub fn http(inner: TcpStream) -> Self {
        let local = inner.local_addr().ok();
        Self {
            inner: Box::new(inner),
            vless_route: None,
            reply: LazyReply::None,
            local,
        }
    }

    /// A stream that carries a protocol frame of its own -- what the server
    /// inbounds hand over once they have unwrapped the request.
    pub fn framed(inner: AnyStream, local: SocketAddr) -> Self {
        Self {
            inner,
            vless_route: None,
            reply: LazyReply::None,
            local: Some(local),
        }
    }

    /// The upstream is up: flush the success reply now (reference
    /// `ConnHandshakeSuccess`, called by the router right after the dial).
    ///
    /// The lazy first-payload flush stays as a second chance, for a path that
    /// establishes the upstream without saying so -- but a client that waits for
    /// this reply cannot be the one to trigger it.
    pub async fn established(&mut self) -> io::Result<()> {
        match std::mem::replace(&mut self.reply, LazyReply::Done) {
            LazyReply::Pending(bytes) => match self.inner.write_all(&bytes).await {
                Ok(()) => {
                    self.reply = LazyReply::Sent;
                    Ok(())
                }
                Err(e) => {
                    self.reply = LazyReply::Done;
                    Err(e)
                }
            },
            other => {
                self.reply = other;
                Ok(())
            }
        }
    }

    /// Write a SOCKS failure reply if the success reply is still pending
    /// (reference `HandshakeFailure`).
    pub async fn fail(&mut self, err: &io::Error) -> io::Result<()> {
        if matches!(self.reply, LazyReply::Pending(_)) {
            let code = reply_code_for_error(err);
            self.reply = LazyReply::Done;
            self.inner.write_all(&socks_failure_reply(code)).await?;
        }
        Ok(())
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local
            .ok_or_else(|| io::Error::other("this stream has no socket address"))
    }

    /// The bare client socket, when nothing sits between us and it and no SOCKS
    /// reply is still owed: only then may the kernel move its bytes directly.
    #[cfg(target_os = "linux")]
    fn raw_tcp(&self) -> Option<&TcpStream> {
        if matches!(self.reply, LazyReply::Pending(_)) {
            return None;
        }
        (&*self.inner as &dyn std::any::Any).downcast_ref::<TcpStream>()
    }

    fn poll_flush_reply(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut bytes = match std::mem::replace(&mut self.reply, LazyReply::Done) {
                LazyReply::Pending(bytes) => bytes,
                other => {
                    self.reply = other;
                    return Poll::Ready(Ok(()));
                }
            };
            match Pin::new(&mut self.inner).poll_write(cx, &bytes) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::other("socks reply write stalled")));
                }
                Poll::Ready(Ok(n)) => {
                    bytes.drain(..n);
                    if bytes.is_empty() {
                        self.reply = LazyReply::Sent;
                        return Poll::Ready(Ok(()));
                    }
                    self.reply = LazyReply::Pending(bytes);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.reply = LazyReply::Pending(bytes);
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncRead for ClientConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_reply(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_read(cx, buf),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ClientConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_flush_reply(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_write(cx, buf),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// SOCKS5 success reply bound to the proxy-side local address
/// (reference `LazyConn` success reply).
pub fn socks_success_reply(local: SocketAddr) -> Vec<u8> {
    let mut out = vec![0x05, 0x00, 0x00];
    match local {
        SocketAddr::V4(a) => {
            out.push(0x01);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        SocketAddr::V6(a) => {
            out.push(0x04);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
    }
    out
}

pub fn socks_failure_reply(code: u8) -> Vec<u8> {
    vec![0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

/// Reference `ReplyCodeForError`: map OS errnos only (raw_os_error), so
/// synthetic errors like block/reject stay0x01 (general failure).
fn reply_code_for_error(err: &io::Error) -> u8 {
    match err.raw_os_error() {
        // ENETUNREACH / WSAENETUNREACH
        Some(101) | Some(10051) => 0x03,
        // EHOSTUNREACH / WSAEHOSTUNREACH
        Some(113) | Some(10065) => 0x04,
        // ECONNREFUSED / WSAECONNREFUSED
        Some(111) | Some(10061) => 0x05,
        // EPERM / WSAEACCES
        Some(1) | Some(10013) => 0x02,
        _ => 0x01,
    }
}

/// Keep routing inputs for rechecks, accounting and session revocation.
pub fn clash_meta(
    ctx: &ConnContext,
    inner: &RouterInner,
    decision: Decision,
    member: Option<usize>,
) -> clash_state::ConnMeta {
    let mut chains = Vec::new();
    let mut index = match decision {
        Decision::Outbound(index) => Some(index),
        Decision::HijackDns => {
            if let Some(tag) = &ctx.dns_outbound {
                chains.push(tag.to_string());
            }
            None
        }
    };
    let freedom_redirect = member
        .or(index)
        .and_then(|i| inner.freedom_redirect(i, &ctx.destination));
    // Include balancer members and detours so a tag can close the full chain.
    for _ in 0..64 {
        let Some(current) = index else { break };
        let Some(outbound) = inner.outbounds.get(current) else {
            break;
        };
        chains.push(inner.tag_of(current).unwrap_or_default().to_string());
        index = match outbound {
            crate::route::Outbound::Urltest(urltest) => {
                member.or_else(|| inner.index_of(urltest.now()))
            }
            _ => inner.detour_index(outbound),
        };
    }
    clash_state::ConnMeta {
        balanced: member.is_some(),
        peer: None,
        context: Some(Arc::new(ConnContext {
            inbound: ctx.inbound.clone(),
            source: ctx.source,
            local: ctx.local,
            vless_route: ctx.vless_route,
            http_attrs: ctx.http_attrs.clone(),
            destination: ctx.destination.clone(),
            origin_destination: ctx.origin_destination.clone(),
            network: ctx.network,
            protocol: ctx.protocol.clone(),
            domain: ctx.domain.clone(),
            auth_user: ctx.auth_user.clone(),
            client: ctx.client.clone(),
            destination_addresses: ctx.destination_addresses.clone(),
            fakeip: ctx.fakeip,
            dns_outbound: ctx.dns_outbound.clone(),
            watched: ctx.watched,
            ip_version: ctx.ip_version,
            route_original_destination: ctx.route_original_destination.clone(),
            freedom_redirect,
            source_mac: ctx.source_mac,
            source_hostname: ctx.source_hostname.clone(),
            process: ctx.process.clone(),
            ..Default::default()
        })),
        chains,
    }
}

/// The bare TCP socket behind a relay client, if there is one: a socket that
/// was accepted as is, or a `ClientConn` with nothing
/// between it and the socket and no SOCKS reply still owed.
#[cfg(target_os = "linux")]
fn client_raw_tcp(client: &dyn std::any::Any) -> Option<&TcpStream> {
    if let Some(tcp) = client.downcast_ref::<TcpStream>() {
        return Some(tcp);
    }
    client.downcast_ref::<ClientConn>()?.raw_tcp()
}

/// Relay the client stream into an established upstream connection, replaying
/// any sniff-read `prefix` upstream first. The tracker accounts for traffic
/// and lets the node close the connection.
///
/// Socket to socket on Linux goes through `splice(2)` (see `relay`); every other
/// shape of stream takes the userspace loops below.
pub async fn pump_conn_tracked<S>(
    mut client: S,
    conn: Conn,
    prefix: &[u8],
    tracker: Option<&clash_state::ConnHandle>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any,
{
    if tracker.is_some_and(clash_state::ConnHandle::is_closed) {
        return Err(closed_by_api());
    }
    match conn {
        Conn::Plain(mut upstream) => {
            // A tracker is not a precondition here: the kernel path is what
            // the plain relay exists for, and in a bench (or a build with the
            // connection view off) it used to be skipped entirely because
            // nothing to count meant no splice at all.
            #[cfg(target_os = "linux")]
            if let Some(client_tcp) = client_raw_tcp(&client) {
                let up = &*upstream as &dyn std::any::Any;
                if let Some(upstream_tcp) = up.downcast_ref::<TcpStream>() {
                    return relay::relay(client_tcp, upstream_tcp, prefix, tracker, false).await;
                }
                // a plain vless client: the kernel moves the bytes once the
                // relay has eaten the two-byte answer head
                if let Some(upstream_tcp) = up
                    .downcast_ref::<crate::outbound::secure::VlessStream>()
                    .and_then(|v| v.raw_pending())
                {
                    return relay::relay(client_tcp, upstream_tcp, prefix, tracker, true).await;
                }
            }

            if !prefix.is_empty() {
                upstream.write_all(prefix).await?;
                if let Some(tracker) = tracker {
                    tracker.add_upload(prefix.len() as u64);
                }
            }
            match tracker {
                Some(tracker) => {
                    relay_tracked(&mut client, &mut upstream, tracker).await?;
                }
                None => {
                    copy_bidirectional_pooled(&mut client, &mut upstream, Limits::default())
                        .await?;
                }
            }
            Ok(())
        }
        Conn::Shadowsocks(mut reader, mut writer) => {
            if !prefix.is_empty() {
                writer.write_chunk(prefix).await?;
                if let Some(tracker) = tracker {
                    tracker.add_upload(prefix.len() as u64);
                }
            }
            let limit = tracker.map_or_else(relay_buf, |t| t.limits.chunk(relay_buf()));
            let chunk = usize::from(writer.max_chunk());
            let size = match limit.checked_div(chunk) {
                Some(whole) if whole > 0 => whole * chunk,
                _ => limit,
            };
            let mut up_buf = take_buf(size);
            let mut down_buf = take_buf(size);
            let (mut client_read, mut client_write) = tokio::io::split(client);
            let up = async {
                loop {
                    let n = client_read.read(&mut up_buf).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    writer.write_chunk(&up_buf[..n]).await?;
                    if let Some(tracker) = tracker {
                        tracker.add_upload(n as u64);
                    }
                }
            };
            let down = async {
                loop {
                    match reader.read(&mut down_buf).await {
                        Ok(0) => return Ok(()),
                        Ok(n) => {
                            client_write.write_all(&down_buf[..n]).await?;
                            if let Some(tracker) = tracker {
                                tracker.add_download(n as u64);
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                            return Ok(());
                        }
                        Err(err) => return Err(err),
                    }
                }
            };
            let result = relay_pair(up, down, tracker).await;
            give_buf(up_buf);
            give_buf(down_buf);
            result
        }
    }
}

// A FIN switches to the idle interval for the direction that remains open.
async fn relay_pair(
    up: impl Future<Output = io::Result<()>>,
    down: impl Future<Output = io::Result<()>>,
    tracker: Option<&clash_state::ConnHandle>,
) -> io::Result<()> {
    async fn finish(
        tracker: Option<&clash_state::ConnHandle>,
        remaining: impl Future<Output = io::Result<()>>,
        seconds: u32,
    ) -> io::Result<()> {
        if seconds == 0 {
            return Ok(());
        }
        let Some(tracker) = tracker else {
            return tokio::time::timeout(std::time::Duration::from_secs(15), remaining)
                .await
                .unwrap_or(Ok(()));
        };
        tokio::select! {
            result = remaining => result,
            _ = tracker.inactive(seconds) => Ok(()),
        }
    }

    let limits = tracker.map(|t| t.limits).unwrap_or_default();
    if limits.idle == 0 {
        return Ok(());
    }
    tokio::pin!(up, down);
    let relay = async {
        tokio::select! {
            result = &mut up => {
                result?;
                finish(tracker, down, limits.downlink).await
            }
            result = &mut down => {
                result?;
                finish(tracker, up, limits.uplink).await
            }
            _ = async { tracker.unwrap().inactive(limits.idle).await }, if tracker.is_some() => Ok(()),
        }
    };
    let Some(tracker) = tracker else {
        return relay.await;
    };
    tokio::select! {
        biased;
        _ = tracker.wait_closed() => Err(closed_by_api()),
        result = relay => result,
    }
}

fn closed_by_api() -> io::Error {
    io::Error::other("connection closed by node")
}

/// Each direction of a userspace relay moves up to this much per read.
/// Scaled automatically by `HardwareProfile` (16 KiB on Constrained up to
/// 128 KiB on DesktopServer), with `TACHYON_RELAY_BUF` as manual override.
fn relay_buf() -> usize {
    crate::hardware::HardwareProfile::detect().relay_buf_size
}

const SMALL_RELAY_BUF: usize = 8 * 1024;
const BULK_PROMOTE_BYTES: u64 = 32 * 1024;

static BUF_POOL: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

thread_local! {
    static LOCAL_BUF_POOL: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
}
const LOCAL_CAP: usize = 4;

pub(crate) fn clear_global_buf_pool() {
    let mut pool = BUF_POOL.lock().unwrap_or_else(|e| e.into_inner());
    pool.clear();
    pool.shrink_to_fit();
}

fn try_take_pooled_buf(size: usize) -> Option<Vec<u8>> {
    if size < relay_buf() / 2 {
        return None;
    }
    if let Ok(Some(mut buf)) = LOCAL_BUF_POOL.try_with(|p| p.borrow_mut().pop()) {
        buf.resize(size, 0);
        return Some(buf);
    }
    let mut pool = BUF_POOL.lock().unwrap_or_else(|e| e.into_inner());
    pool.pop().map(|mut buf| {
        buf.resize(size, 0);
        buf
    })
}

fn take_buf(size: usize) -> Vec<u8> {
    try_take_pooled_buf(size).unwrap_or_else(|| vec![0u8; size])
}

fn give_buf(buf: Vec<u8>) {
    if crate::hardware::is_memory_pressured() {
        return;
    }
    let target = relay_buf();
    if buf.capacity() < target / 2 || buf.capacity() > target * 2 {
        return;
    }
    // Retain initialized length: reusing a drained buffer does not need another
    // zero-fill. Only the bytes actually filled by AsyncRead are forwarded.
    let buf = match LOCAL_BUF_POOL.try_with(|p| {
        let mut local = p.borrow_mut();
        if local.len() < LOCAL_CAP {
            local.push(buf);
            None
        } else {
            Some(buf)
        }
    }) {
        Ok(None) => return,
        Ok(Some(buf)) => buf,
        Err(_) => return,
    };
    let cap = crate::hardware::HardwareProfile::detect().buf_pool_capacity;
    let mut pool = BUF_POOL.lock().unwrap_or_else(|e| e.into_inner());
    if pool.len() < cap {
        pool.push(buf);
    }
}

/// The client side of a relay, counting what crosses it for the connection
/// view: bytes read from it are upload, bytes written to it are download.
struct Counted<'a, S> {
    inner: &'a mut S,
    tracker: &'a clash_state::ConnHandle,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &poll {
            self.tracker
                .add_upload((buf.filled().len() - before) as u64);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<'_, S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let poll = std::pin::Pin::new(&mut *self.inner).poll_write(cx, data);
        if let std::task::Poll::Ready(Ok(n)) = &poll {
            self.tracker.add_download(*n as u64);
        }
        poll
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

struct PooledBuffer {
    limit: usize,
    buf: Option<Vec<u8>>,
    read_done: bool,
    need_flush: bool,
    pos: usize,
    cap: usize,
    amt: u64,
}

impl PooledBuffer {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            buf: None,
            read_done: false,
            need_flush: false,
            pos: 0,
            cap: 0,
            amt: 0,
        }
    }

    #[inline]
    fn buffer(&mut self) -> &mut [u8] {
        let amt = self.amt;
        self.buf.get_or_insert_with(|| {
            if amt >= BULK_PROMOTE_BYTES {
                take_buf(self.limit)
            } else if let Some(pooled) = try_take_pooled_buf(self.limit) {
                pooled
            } else {
                vec![0u8; SMALL_RELAY_BUF.min(self.limit)]
            }
        })
    }

    fn maybe_promote_buffer(&mut self) {
        if self.pos == self.cap
            && self.amt >= BULK_PROMOTE_BYTES
            && let Some(cur) = &self.buf
            && cur.len() < self.limit
        {
            self.buf = Some(take_buf(self.limit));
        }
    }

    fn release_buffer(&mut self) {
        if let Some(buf) = self.buf.take() {
            give_buf(buf);
        }
    }

    fn poll_fill_buf<R>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + ?Sized,
    {
        self.maybe_promote_buffer();
        let cap = self.cap;
        let mut read_buf = ReadBuf::new(self.buffer());
        read_buf.set_filled(cap);

        let res = reader.as_mut().poll_read(cx, &mut read_buf);
        if let Poll::Ready(Ok(())) = res {
            let filled_len = read_buf.filled().len();
            self.read_done = self.cap == filled_len;
            self.cap = filled_len;
        }
        res
    }

    fn poll_write_buf<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<io::Result<usize>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        let (pos, cap) = (self.pos, self.cap);
        let buf_len = self.buffer().len();
        match writer.as_mut().poll_write(cx, &self.buffer()[pos..cap]) {
            Poll::Pending => {
                if !self.read_done && cap < buf_len {
                    ready!(self.poll_fill_buf(cx, reader.as_mut()))?;
                }
                Poll::Pending
            }
            res => res,
        }
    }

    pub fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        loop {
            let buf_len = self.buf.as_ref().map_or(SMALL_RELAY_BUF, Vec::len);
            if self.cap < buf_len && !self.read_done {
                match self.poll_fill_buf(cx, reader.as_mut()) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        if self.pos == self.cap {
                            // No unread bytes remain. A keep-alive or half-closed
                            // connection must not pin a relay-sized allocation
                            // merely because its next read (or flush) is pending.
                            self.release_buffer();
                            if self.need_flush {
                                ready!(writer.as_mut().poll_flush(cx))?;
                                self.need_flush = false;
                            }
                            return Poll::Pending;
                        }
                    }
                }
            }

            while self.pos < self.cap {
                let i = ready!(self.poll_write_buf(cx, reader.as_mut(), writer.as_mut()))?;
                if i == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                } else {
                    self.pos += i;
                    self.amt += i as u64;
                    self.need_flush = true;
                }
            }

            self.pos = 0;
            self.cap = 0;

            if self.read_done {
                self.release_buffer();
                ready!(writer.as_mut().poll_flush(cx))?;
                return Poll::Ready(Ok(self.amt));
            }
        }
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        self.release_buffer();
    }
}

enum TransferState {
    Running(PooledBuffer),
    ShuttingDown(u64),
    Done(u64),
}

fn transfer_one_direction<A, B>(
    cx: &mut Context<'_>,
    state: &mut TransferState,
    r: &mut A,
    w: &mut B,
) -> Poll<io::Result<u64>>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut r = Pin::new(r);
    let mut w = Pin::new(w);

    loop {
        match state {
            TransferState::Running(buf) => {
                let count = ready!(buf.poll_copy(cx, r.as_mut(), w.as_mut()))?;
                *state = TransferState::ShuttingDown(count);
            }
            TransferState::ShuttingDown(count) => {
                ready!(w.as_mut().poll_shutdown(cx))?;
                *state = TransferState::Done(*count);
            }
            TransferState::Done(count) => return Poll::Ready(Ok(*count)),
        }
    }
}

async fn copy_bidirectional_pooled<A, B>(a: &mut A, b: &mut B, limits: Limits) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    use std::time::Duration;
    use tokio::time::{Instant, sleep};

    if limits.idle == 0 {
        return Ok(());
    }
    let size = limits.chunk(relay_buf());
    let mut a_to_b = TransferState::Running(PooledBuffer::new(size));
    let mut b_to_a = TransferState::Running(PooledBuffer::new(size));
    let mut half_closed = false;
    let mut interval = Duration::from_secs(limits.idle.into());
    let mut deadline = std::pin::pin!(sleep(interval));
    let mut previous = 0;
    std::future::poll_fn(|cx| {
        let up = transfer_one_direction(cx, &mut a_to_b, a, b)?;
        let down = transfer_one_direction(cx, &mut b_to_a, b, a)?;
        if up.is_ready() && down.is_ready() {
            return Poll::Ready(Ok(()));
        }
        if !half_closed && (up.is_ready() || down.is_ready()) {
            let seconds = if up.is_ready() {
                limits.downlink
            } else {
                limits.uplink
            };
            if seconds == 0 {
                return Poll::Ready(Ok(()));
            }
            half_closed = true;
            interval = Duration::from_secs(seconds.into());
            previous = a_to_b.bytes() + b_to_a.bytes();
            deadline.as_mut().reset(Instant::now() + interval);
        }
        // Like Xray's ActivityTimer, sample only once per interval.
        if deadline.as_mut().poll(cx).is_ready() {
            let current = a_to_b.bytes() + b_to_a.bytes();
            if current == previous {
                return Poll::Ready(Ok(()));
            }
            previous = current;
            deadline.as_mut().reset(Instant::now() + interval);
            let _ = deadline.as_mut().poll(cx);
        }
        Poll::Pending
    })
    .await
}

impl TransferState {
    fn bytes(&self) -> u64 {
        match self {
            Self::Running(buf) => buf.amt,
            Self::ShuttingDown(n) | Self::Done(n) => *n,
        }
    }
}

/// Counted bidirectional relay that aborts when the API closes the entry.
///
/// Both directions are driven by one poll-based copy, so a write that cannot
/// finish yet never holds up the other direction.
async fn relay_tracked<S, U>(
    client: &mut S,
    upstream: &mut U,
    tracker: &clash_state::ConnHandle,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let signal = tracker.close_signal();
    let mut counted = Counted {
        inner: client,
        tracker,
    };
    tokio::select! {
        biased;
        result = copy_bidirectional_pooled(
            &mut counted,
            upstream,
            tracker.limits,
        ) => result,
        _ = signal.wait() => Err(closed_by_api()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Target {
    pub fn port(&self) -> u16 {
        match self {
            Target::Ip(addr) => addr.port(),
            Target::Domain(_, port) => *port,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Ip(addr) => write!(f, "{addr}"),
            Target::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

pub fn require_u16(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    at: &str,
) -> anyhow::Result<u16> {
    obj.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .ok_or_else(|| anyhow::anyhow!("{at}: missing or invalid {key}"))
}

/// Common `listen` / `listen_port` parsing for inbound listeners.
pub(crate) fn parse_listen(
    obj: &serde_json::Map<String, Value>,
    at: &str,
) -> anyhow::Result<(std::net::IpAddr, u16)> {
    let port = require_u16(obj, "listen_port", at)?;
    let host = obj
        .get("listen")
        .and_then(Value::as_str)
        .unwrap_or("127.0.0.1");
    let ip: std::net::IpAddr = host
        .parse()
        .map_err(|_| anyhow::anyhow!("{at}: invalid listen address {host:?}"))?;
    Ok((ip, port))
}

/// True when `network` includes `tcp` (absent = tcp+udp default → true).
pub(crate) fn network_includes_tcp(obj: &serde_json::Map<String, Value>) -> bool {
    match obj.get("network").and_then(Value::as_str) {
        None | Some("") => true,
        Some(n) => n
            .split(',')
            .map(str::trim)
            .any(|part| part.eq_ignore_ascii_case("tcp")),
    }
}

pub(crate) fn network_includes_udp(obj: &serde_json::Map<String, Value>) -> bool {
    match obj.get("network").and_then(Value::as_str) {
        None | Some("") => true,
        Some(n) => n
            .split(',')
            .map(str::trim)
            .any(|part| part.eq_ignore_ascii_case("udp")),
    }
}

/// Route one accepted transparent connection:
/// no SOCKS reply, destination already resolved by the inbound.
pub(crate) async fn drive_transparent(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    destination: Target,
    tag: &str,
    router: &Arc<Router>,
) -> io::Result<()> {
    drive_framed(ClientConn::http(stream), peer, destination, tag, router).await
}

/// The same routing decision for a stream that already carries its own frame.
pub(crate) async fn drive_framed(
    client: ClientConn,
    peer: SocketAddr,
    destination: Target,
    tag: &str,
    router: &Arc<Router>,
) -> io::Result<()> {
    drive_authenticated(client, peer, destination, tag, router, None).await
}

pub(crate) async fn drive_authenticated(
    mut client: ClientConn,
    peer: SocketAddr,
    destination: Target,
    tag: &str,
    router: &Arc<Router>,
    auth_user: Option<String>,
) -> io::Result<()> {
    let mut ctx = ConnContext::new(tag, peer, destination, "tcp");
    ctx.auth_user = auth_user;
    ctx.local = client.local;
    ctx.vless_route = client.vless_route;
    let inner = router.inner();
    let decision = match inner.route_walk(Some(&mut client), &mut ctx).await {
        Ok(decision) => decision,
        Err(err) => {
            let _ = client.fail(&err).await;
            return Err(err);
        }
    };
    match decision {
        Decision::HijackDns => serve_dns(client, &ctx, router, inner).await,
        Decision::Outbound(idx) => {
            let (conn, tracker) = match dial_tracked(router, inner, &ctx, idx).await {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = client.fail(&err).await;
                    return Err(err);
                }
            };
            client.established().await?;
            logging::info(format_args!(
                "inbound {tag} {peer} CONNECT {}",
                ctx.destination
            ));
            pump_conn_tracked(client, conn, &ctx.sniff_prefix, Some(&tracker)).await
        }
    }
}

pub(crate) async fn dial_tracked(
    router: &Router,
    inner: Arc<RouterInner>,
    ctx: &ConnContext,
    index: usize,
) -> io::Result<(Conn, clash_state::ConnHandle)> {
    router.check_route(&inner)?;
    let (outbound, member) = inner.resolve_peer(index)?;
    // A silent block chosen by a balancer never reaches the session tracker.
    if ctx.watched
        && let Some(exit) = member
        && matches!(
            outbound,
            crate::route::Outbound::Block(crate::outbound::block::Block::Silent)
        )
        && let Some(tag) = inner.tag_of(exit)
    {
        clash_state::record_blocked(ctx, tag);
    }
    let mut info = DialInfo::default();
    let conn = Box::pin(outbound.connect_peer(&ctx.destination, Some((ctx, &mut info)))).await?;
    let tracker = track_route(router, inner, ctx, Decision::Outbound(index), member, info)?;
    Ok((conn, tracker))
}

fn track_route(
    router: &Router,
    inner: Arc<RouterInner>,
    ctx: &ConnContext,
    decision: Decision,
    member: Option<usize>,
    info: DialInfo,
) -> io::Result<clash_state::ConnHandle> {
    let mut meta = clash_meta(ctx, &inner, decision, member);
    meta.peer = info.peer;
    let tracker = clash_state::ConnHandle::open_with_cleanup(meta, None, info.blocked);
    // Register first: a concurrent reload must either see this session or fail this check.
    router.check_route(&inner)?;
    Ok(tracker)
}

async fn serve_dns(
    mut client: ClientConn,
    ctx: &ConnContext,
    router: &Router,
    inner: Arc<RouterInner>,
) -> io::Result<()> {
    let tracker = track_route(
        router,
        inner,
        ctx,
        Decision::HijackDns,
        None,
        DialInfo::default(),
    )?;
    client.established().await?;
    tracker.add_upload(ctx.sniff_prefix.len() as u64);
    let mut counted = Counted {
        inner: &mut client,
        tracker: &tracker,
    };
    tokio::select! {
        biased;
        _ = tracker.wait_closed() => Err(closed_by_api()),
        _ = tracker.inactive(tracker.limits.idle) => Ok(()),
        result = hijack_dns(&mut counted, ctx) => result,
    }
}

/// Copy both directions until one side closes.
pub async fn pump<A, B>(mut a: A, mut b: B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(&mut a, &mut b).await
}

/// Dial the proxy target through the router's default outbound.
pub async fn dial(router: &Arc<Router>, target: &Target) -> io::Result<Conn> {
    router.connect(target).await
}
