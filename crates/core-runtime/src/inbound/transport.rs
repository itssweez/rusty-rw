//! Server-side transports.
//!
//! A transport takes the request off the front of the stream and leaves the
//! protocol bytes where the protocol expects to find them: after a websocket
//! handshake the rest of the connection is frames, after an httpupgrade `101`
//! it is raw, after gRPC it is the request body of one `POST` stream, and
//! XHTTP is the one that is not one connection at all -- a download `GET`, the
//! sequenced upload `POST`s, and one bidirectional `POST` for `stream-one`,
//! all stitched into one byte stream through a session table. Nothing above
//! this module knows a transport exists -- `handle` gets an
//! `AsyncRead + AsyncWrite` either way.
//!
//! XHTTP uses the same request routing for HTTP/1.1, HTTP/2 and HTTP/3.

mod tcp_http;
mod xhttp_h3;
pub(super) use xhttp_h3::H3Listener;

use crate::outbound::transport::xhttp::{
    Meta, Mode, PadMethod, Placement, Range, UplinkPlacement, XPlacement, huffman_len,
};
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

use super::AnyStream;
use crate::outbound::transport::WsStream;

/// Enough for any request line plus headers, and no more: a handshake is a few
/// hundred bytes, and a peer that sends more than this is not one.
const MAX_HEAD: usize = 8 * 1024;

/// What a listener wraps the connection in before the protocol reads it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    TcpHttp,
    Ws,
    HttpUpgrade,
    Http,
    Grpc,
    Xhttp,
}

impl Kind {
    fn parse(at: &str, ty: &str) -> anyhow::Result<Self> {
        Ok(match ty {
            "tcp_http" => Kind::TcpHttp,
            "ws" => Kind::Ws,
            "httpupgrade" => Kind::HttpUpgrade,
            "http" | "h2" => Kind::Http,
            "grpc" => Kind::Grpc,
            "xhttp" => Kind::Xhttp,
            other => anyhow::bail!(
                "{at}: server transport {other} is not implemented yet (ws, \
                 httpupgrade, http, grpc and xhttp are; quic is not)"
            ),
        })
    }
}

/// Every live XHTTP session of this listener, keyed by session id. One
/// session spans several connections, so it cannot live on any of them.
type SessionTable = Arc<Mutex<HashMap<String, SplitSession>>>;
type PendingChannels = (mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>);

#[derive(Debug)]
struct SplitSession {
    session: Arc<XhttpSession>,
    pending: Option<PendingChannels>,
}

#[derive(Debug)]
pub(crate) struct Transport {
    kind: Kind,
    tcp_http: Option<Box<tcp_http::Header>>,
    max_early_data: usize,
    heartbeat_period: u64,
    trusted_xff: Vec<String>,
    early_data_header: String,
    /// Path the request line must carry. `/` when the config gave none, which is
    /// also what the reference treats an absent path as.
    path: String,
    /// `service_name` for gRPC, empty for the transports that have none.
    service: String,
    xhttp: Option<Arc<Xhttp>>,
}

impl Transport {
    /// Read `transport` off a server inbound. `None` when it has none, which is
    /// the plain-TCP case every protocol has always used.
    pub(crate) fn from_inbound(obj: &Value, at: &str) -> anyhow::Result<Option<Self>> {
        let Some(transport) = obj.get("transport").filter(|t| !t.is_null()) else {
            return Ok(None);
        };
        let transport = transport
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}.transport: must be an object"))?;
        let ty = transport
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{at}.transport: missing type"))?;
        let kind = Kind::parse(at, ty)?;
        let path = match transport.get("path").and_then(Value::as_str) {
            None => "/".to_string(),
            Some(p) if kind == Kind::Xhttp => {
                let base = p.split('?').next().unwrap().trim_matches('/');
                format!("/{base}")
            }
            Some(p) => {
                if !p.starts_with('/') {
                    anyhow::bail!("{at}.transport.path: must start with a slash, got {p:?}");
                }
                p.to_string()
            }
        };
        let service = transport
            .get("service_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut trusted_xff: Vec<String> = transport
            .get("trusted_x_forwarded_for")
            .map(serde::Deserialize::deserialize)
            .transpose()?
            .unwrap_or_default();
        // Go's HTTP server removes these fields from Request.Header before Xray sees it.
        trusted_xff.retain(|name| {
            !name.eq_ignore_ascii_case("host") && !name.eq_ignore_ascii_case("transfer-encoding")
        });
        let xhttp = if kind == Kind::Xhttp {
            let mut config = Xhttp::new(transport, &path)?;
            config.trusted_xff = std::mem::take(&mut trusted_xff);
            Some(Arc::new(config))
        } else {
            None
        };
        Ok(Some(Self {
            kind,
            tcp_http: (kind == Kind::TcpHttp)
                .then(|| tcp_http::Header::parse(&obj["transport"]["header"], at).map(Box::new))
                .transpose()?,
            heartbeat_period: transport
                .get("heartbeat_period")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            trusted_xff,
            max_early_data: transport
                .get("max_early_data")
                .and_then(Value::as_u64)
                .unwrap_or_default() as usize,
            early_data_header: transport
                .get("early_data_header_name")
                .and_then(Value::as_str)
                .unwrap_or("Sec-WebSocket-Protocol")
                .to_owned(),
            path,
            service,
            xhttp,
        }))
    }

    /// Unwrap the request off `stream`, leaving protocol bytes behind.
    pub(crate) async fn accept(&self, stream: AnyStream) -> anyhow::Result<Accepted> {
        if let Some(header) = &self.tcp_http {
            return Ok(Accepted::Once(header.accept(stream).await?, None));
        }
        // gRPC does not read an HTTP/1.1 request head at all: the stream
        // already IS the HTTP/2 request, preface and all, so everything
        // happens inside the h2 handshake.
        if self.kind == Kind::Grpc {
            return Accepted::grpc(stream, &self.service).await;
        }
        if let Some(xhttp) = &self.xhttp {
            if crate::inbound::stream_alpn(&stream) == Some(b"h2") {
                return Accepted::xhttp_h2(stream, xhttp).await;
            }
            let mut stream = stream;
            let (raw, pending) = read_head_split(&mut stream, xhttp.max_head).await?;
            if raw.starts_with(b"PRI * HTTP/2.0\r\n") {
                let mut combined = raw;
                combined.extend_from_slice(&pending);
                let pref_stream: AnyStream = Box::new(PrefixStream::new(combined, stream));
                return Accepted::xhttp_h2(pref_stream, xhttp).await;
            }
            return xhttp.xhttp_accept(stream, raw, pending).await;
        }
        if self.kind == Kind::Http {
            if crate::inbound::stream_alpn(&stream) == Some(b"h2") {
                return Accepted::http_h2(stream, &self.path).await;
            }
            let mut stream = stream;
            let (head, leftover) = read_head_split(&mut stream, MAX_HEAD).await?;
            if head.starts_with(b"PRI * HTTP/2.0\r\n") {
                let mut combined = head;
                combined.extend_from_slice(&leftover);
                let pref_stream: AnyStream = Box::new(PrefixStream::new(combined, stream));
                return Accepted::http_h2(pref_stream, &self.path).await;
            }
            let (_method, target, _headers) = parse_head(&head)?;
            if !path_matches(&target, &self.path) {
                anyhow::bail!("http: path {target:?} does not match {:?}", self.path);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n")
                .await?;
            stream.flush().await?;
            let body_stream: AnyStream = if leftover.is_empty() {
                stream
            } else {
                Box::new(PrefixStream::new(leftover, stream))
            };
            return Ok(Accepted::Once(body_stream, None));
        }
        let mut stream = stream;
        let (head, leftover) = read_head_split(&mut stream, MAX_HEAD).await?;
        let (method, target, headers) = parse_head(&head)?;
        let forwarded = forwarded_peer(&headers, &self.trusted_xff);
        if !path_matches(&target, &self.path) {
            anyhow::bail!("ws: path {target:?} does not match {:?}", self.path);
        }
        let mut stream: AnyStream = if leftover.is_empty() {
            stream
        } else {
            Box::new(PrefixStream::new(leftover, stream))
        };
        match self.kind {
            Kind::Ws => {
                let key = match crate::ws::validate(&headers) {
                    Ok(key) => key,
                    Err(rejection) => {
                        // The status the reference answers with, so a browser or a
                        // scanner sees the same thing it would from sing-box.
                        use tokio::io::AsyncWriteExt as _;
                        stream.write_all(rejection.response().as_bytes()).await?;
                        stream.flush().await?;
                        anyhow::bail!("ws: {}", rejection.reason());
                    }
                };
                let _ = method;
                let early = if self.max_early_data > 0
                    && let Some(data) = lookup_header(&headers, &self.early_data_header)
                {
                    use base64::Engine as _;
                    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
                    let bytes = URL_SAFE_NO_PAD
                        .decode(&data)
                        .or_else(|_| STANDARD.decode(&data))?;
                    anyhow::ensure!(
                        bytes.len() <= self.max_early_data,
                        "ws: early data exceeds configured limit"
                    );
                    Some(bytes)
                } else {
                    None
                };
                crate::ws::accept(&mut stream, &key).await?;
                let frames: AnyStream = Box::new(WsStream::server(stream, self.heartbeat_period));
                // Early data contains the beginning of the protocol stream, not WS frames.
                Ok(Accepted::Once(
                    match early {
                        Some(prefix) => Box::new(PrefixStream::new(prefix, frames)),
                        None => frames,
                    },
                    forwarded,
                ))
            }
            Kind::HttpUpgrade => {
                use tokio::io::AsyncWriteExt as _;
                // httpupgrade is the same 101 with no frames after it: the rest of
                // the connection is the protocol, byte for byte.
                stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\n\
                          Connection: Upgrade\r\n\
                          Upgrade: websocket\r\n\r\n",
                    )
                    .await?;
                stream.flush().await?;
                Ok(Accepted::Once(stream, forwarded))
            }
            // returned before the request head above
            Kind::TcpHttp => unreachable!("tcp_http returns before the upgrade"),
            Kind::Http => unreachable!("http returns before the request head"),
            Kind::Grpc => unreachable!("grpc returns before the request head"),
            Kind::Xhttp => unreachable!("xhttp returns before the request head"),
        }
    }
}

/// Read up to the end of the request head, inclusive of the blank line,
/// and return unconsumed bytes that arrived in the same chunk.
async fn read_head_split<S: AsyncRead + Unpin>(
    stream: &mut S,
    limit: usize,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            anyhow::bail!("http: connection closed inside the request head");
        }
        buf.extend_from_slice(&chunk[..n]);
        let start = buf.len().saturating_sub(n + 3);
        let end = head_end(&buf[start..]).map(|end| start + end);
        if end.unwrap_or(buf.len()) > limit {
            anyhow::bail!("http: request head over {limit} bytes");
        }
        if let Some(pos) = end {
            let leftover = buf.split_off(pos);
            return Ok((buf, leftover));
        }
    }
}

/// The method, the request target and the headers. Header names are kept as they
/// arrived; [`crate::ws::validate`] compares them case-insensitively.
type RequestHead = (String, String, Vec<(String, String)>);

fn parse_head(bytes: &[u8]) -> anyhow::Result<RequestHead> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split("\r\n").flat_map(|l| l.split('\n'));
    let request = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("http: empty request"))?;
    let mut parts = request.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("http: no method in {request:?}"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("http: no target in {request:?}"))?
        .to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok((method, target, headers))
}

/// The request target against the configured path, query and all. A config path
/// may or may not carry a query itself; when it does, the incoming query has to
/// match too, which is what sing-box does.
fn path_matches(target: &str, configured: &str) -> bool {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    match configured.split_once('?') {
        Some((p, q)) => path == p && query == Some(q),
        None => path == configured && query.is_none(),
    }
}

/// What [`Transport::accept`] hands to the protocol: one session, or a
/// connection that hands out a session per stream.
pub(crate) enum Accepted {
    /// The single session this connection carries -- every transport except
    /// gRPC. When the session ends, so does the connection.
    Once(AnyStream, Option<SocketAddr>),
    /// A gRPC connection: one session per stream, the connection outliving
    /// them. Clients pool these -- sing-box reuses the TCP a finished session
    /// ran on for the next one -- so closing the connection together with the
    /// first session breaks every later session: the client writes into the
    /// pooled corpse and fails with a closed pipe before it ever reaches us.
    /// Boxed: an h2 `Connection` is far bigger than the pipe it wraps.
    Grpc(Box<GrpcAccept>),
    /// A v2ray HTTP/2 connection: one session per request stream.
    HttpH2(Box<HttpH2Accept>),
    /// An XHTTP HTTP/2 connection: one session per stream (stream-one), or multiplexed.
    XhttpH2(Box<XhttpH2Accept>),
}

impl Accepted {
    /// The gRPC half: the h2 handshake, preface and all, once per connection.
    async fn grpc(stream: AnyStream, service: &str) -> anyhow::Result<Self> {
        let conn = crate::outbound::transport::h2io::server_builder()
            .handshake(stream)
            .await
            .map_err(|e| anyhow::anyhow!("grpc: h2 handshake: {e}"))?;
        Ok(Self::Grpc(Box::new(GrpcAccept {
            conn: Some(conn),
            service: service.to_string(),
            first: true,
        })))
    }

    /// The v2ray HTTP/2 transport half: handshake, and accept streams on the path.
    async fn http_h2(stream: AnyStream, path: &str) -> anyhow::Result<Self> {
        let conn = crate::outbound::transport::h2io::server_builder()
            .handshake(stream)
            .await
            .map_err(|e| anyhow::anyhow!("http: h2 handshake: {e}"))?;
        Ok(Self::HttpH2(Box::new(HttpH2Accept {
            conn: Some(conn),
            path: path.to_string(),
            first: true,
        })))
    }

    /// The XHTTP HTTP/2 half: handshake, and accept streams on the path.
    async fn xhttp_h2(stream: AnyStream, transport: &Arc<Xhttp>) -> anyhow::Result<Self> {
        let conn = crate::outbound::transport::h2io::server_builder()
            .max_header_list_size(transport.max_head as u32)
            .handshake(stream)
            .await
            .map_err(|e| anyhow::anyhow!("xhttp h2: handshake: {e}"))?;
        Ok(Self::XhttpH2(Box::new(XhttpH2Accept {
            conn,
            config: Arc::clone(transport),
            first: true,
        })))
    }
}

/// The accept half of a gRPC connection: one stream at a time, each on the
/// reference's wire -- `transport/v2raygrpclite/server.go` (and, when
/// `force_lite` is off, its grpc-go server): same checks, same status, same
/// framing, and like grpc-go every stream is a session of the one connection.
pub(crate) struct GrpcAccept {
    conn: Option<h2::server::Connection<AnyStream, Bytes>>,
    service: String,
    /// No stream handed out yet. The failures that can still happen before
    /// the first one belong to the connection itself and to the caller's log;
    /// after the first stream a dead connection just ends the loop, and the
    /// sessions already running go down with their own stream.
    first: bool,
}

impl GrpcAccept {
    /// The next stream, as protocol bytes. `None` means the connection is
    /// over.
    async fn next(&mut self) -> anyhow::Result<Option<AnyStream>> {
        loop {
            let Some(conn) = self.conn.as_mut() else {
                return Ok(None);
            };
            let (request, mut responder) = match conn.accept().await {
                Some(Ok(pair)) => pair,
                Some(Err(err)) if self.first => anyhow::bail!("grpc: h2 accept: {err}"),
                Some(Err(_)) => return Ok(None),
                None if self.first => {
                    anyhow::bail!("grpc: the connection ended before a request")
                }
                None => return Ok(None),
            };
            let first = std::mem::replace(&mut self.first, false);
            let path = request.uri().path().to_string();
            let method = request.method().as_str().to_string();
            let content_type = request
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string();
            if let Some(reason) = grpc_rejection(&path, &method, &content_type, &self.service) {
                // The status the reference answers a bad request with, so a scanner
                // sees the same thing it would from sing-box.
                let _ = responder.send_response(grpc_rejection_response(), true);
                if first {
                    // The status is queued on the connection and only a driver
                    // flushes it, and the reference lets the client hang up on a
                    // rejection: drive the connection until it does, 404ing
                    // anything else that gets asked in the meantime.
                    let conn = self
                        .conn
                        .take()
                        .expect("grpc: the connection is there before the first stream");
                    let _ = grpc_drive(conn).await;
                    anyhow::bail!("grpc: {reason} (path {path:?}, method {method})");
                }
                // Past the first stream a bad request is one 404'd stream, not
                // the end of the connection: the next one may still be good.
                continue;
            }
            // The 200 goes out before the protocol reads a byte of the body, the same
            // way `ServeHTTP` writes its header before it hands the connection over:
            // the far end waits for initial metadata before it will deliver messages.
            let send = responder
                .send_response(grpc_accept_response(), false)
                .map_err(|e| anyhow::anyhow!("grpc: response: {e}"))?;
            let recv = request.into_body();
            return Ok(Some(crate::outbound::transport::grpc::server(recv, send)));
        }
    }
}

pub(crate) struct HttpH2Accept {
    conn: Option<h2::server::Connection<AnyStream, Bytes>>,
    path: String,
    first: bool,
}

impl HttpH2Accept {
    async fn next(&mut self) -> anyhow::Result<Option<AnyStream>> {
        loop {
            let Some(conn) = self.conn.as_mut() else {
                return Ok(None);
            };
            let (request, mut responder) = match conn.accept().await {
                Some(Ok(pair)) => pair,
                Some(Err(err)) if self.first => anyhow::bail!("http: h2 accept: {err}"),
                Some(Err(_)) => return Ok(None),
                None if self.first => {
                    anyhow::bail!("http: the connection ended before a request")
                }
                None => return Ok(None),
            };
            let first = std::mem::replace(&mut self.first, false);
            let path = request.uri().path().to_string();
            if !path_matches(&path, &self.path) {
                let response = http::Response::builder()
                    .status(http::StatusCode::NOT_FOUND)
                    .body(())
                    .unwrap();
                let _ = responder.send_response(response, true);
                if first {
                    anyhow::bail!("http: path {path:?} does not match {:?}", self.path);
                }
                continue;
            }
            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .header("content-type", "application/octet-stream")
                .body(())
                .map_err(|e| anyhow::anyhow!("http: response: {e}"))?;
            let send = responder
                .send_response(response, false)
                .map_err(|e| anyhow::anyhow!("http: send response: {e}"))?;
            let recv = request.into_body();
            let h2_stream = crate::outbound::transport::h2io::H2Stream::server(recv, send);
            let stream: AnyStream =
                Box::new(crate::outbound::transport::h2io::H2Io { h2: h2_stream });
            return Ok(Some(stream));
        }
    }
}

struct PrefixStream {
    prefix: Bytes,
    response: Bytes,
    inner: AnyStream,
}

impl PrefixStream {
    fn new(prefix: Vec<u8>, inner: AnyStream) -> Self {
        Self {
            prefix: prefix.into(),
            response: Bytes::new(),
            inner,
        }
    }
}

impl AsyncRead for PrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.prefix.is_empty() {
            let take = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix[..take]);
            bytes::Buf::advance(&mut this.prefix, take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while !this.response.is_empty() {
            let sent = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &this.response))?;
            if sent == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            bytes::Buf::advance(&mut this.response, sent);
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Run the sessions [`Transport::accept`] gave out. Everything but gRPC
/// carries one session and awaits it right here; a gRPC connection is driven
/// by `accept` itself -- flow control, window updates and everything already
/// queued go out under it -- so its sessions run as tasks while the loop keeps
/// taking the next stream off the connection.
pub(crate) async fn serve_sessions<F, Fut>(accepted: Accepted, make: F) -> io::Result<()>
where
    F: Fn(AnyStream, Option<SocketAddr>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    match accepted {
        Accepted::Once(stream, forwarded) => {
            make(stream, forwarded).await;
            Ok(())
        }
        Accepted::Grpc(mut grpc) => {
            let mut sessions = Vec::new();
            while let Some(stream) = grpc.next().await.map_err(io::Error::other)? {
                sessions.push(tokio::spawn(make(stream, None)));
            }
            for session in sessions {
                let _ = session.await;
            }
            Ok(())
        }
        Accepted::HttpH2(mut http) => {
            let mut sessions = Vec::new();
            while let Some(stream) = http.next().await.map_err(io::Error::other)? {
                sessions.push(tokio::spawn(make(stream, None)));
            }
            for session in sessions {
                let _ = session.await;
            }
            Ok(())
        }
        Accepted::XhttpH2(mut xhttp) => {
            let mut sessions = Vec::new();
            while let Some((stream, forwarded)) = xhttp.next().await.map_err(io::Error::other)? {
                sessions.push(tokio::spawn(make(stream, forwarded)));
            }
            for session in sessions {
                let _ = session.await;
            }
            Ok(())
        }
    }
}

pub(crate) struct XhttpH2Accept {
    conn: h2::server::Connection<AnyStream, Bytes>,
    config: Arc<Xhttp>,
    first: bool,
}

impl XhttpH2Accept {
    async fn next(&mut self) -> anyhow::Result<Option<(AnyStream, Option<SocketAddr>)>> {
        loop {
            let conn = &mut self.conn;
            let (request, mut responder) = match conn.accept().await {
                Some(Ok(pair)) => pair,
                Some(Err(err)) if self.first => anyhow::bail!("xhttp h2: accept: {err}"),
                Some(Err(_)) => return Ok(None),
                None if self.first => {
                    anyhow::bail!("xhttp h2: the connection ended before a request")
                }
                None => return Ok(None),
            };
            self.first = false;
            let config = &self.config;
            let Ok((route, forwarded)) = config.request_route(&request) else {
                let _ =
                    responder.send_response(http::Response::builder().status(404).body(())?, true);
                continue;
            };
            let (session, stream) = match route {
                Route::One => {
                    let send = responder.send_response(config.response(true), false)?;
                    let h2 = crate::outbound::transport::h2io::H2Stream::server(
                        request.into_body(),
                        send,
                    );
                    return Ok(Some((
                        Box::new(crate::outbound::transport::h2io::H2Io { h2 }),
                        forwarded,
                    )));
                }
                Route::Down(ref sid) => config.attach(sid, true),
                Route::Up(ref sid, _) => config.attach(sid, false),
            };
            match route {
                Route::Down(_) => {
                    if stream.is_some()
                        && let Some(rx) = session.take_down()
                    {
                        let send = responder.send_response(config.response(true), false)?;
                        spawn_h2_download_pump(send, session, rx);
                    } else {
                        let _ = responder
                            .send_response(http::Response::builder().status(409).body(())?, true);
                    }
                }
                Route::Up(_, packet) => {
                    let config = Arc::clone(config);
                    tokio::spawn(async move {
                        let mut recv = request.into_body();
                        if let Some(mut packet) = packet {
                            let result = async {
                                while let Some(chunk) = recv.data().await {
                                    let data = chunk?;
                                    packet.extend(&data)?;
                                    recv.flow_control().release_capacity(data.len())?;
                                }
                                session.enqueue(packet, config.buffered).await?;
                                anyhow::Ok(())
                            }
                            .await;
                            let mut response = config.response(false);
                            if result.is_err() {
                                *response.status_mut() = http::StatusCode::BAD_REQUEST;
                            }
                            let _ = responder.send_response(response, true);
                        } else {
                            let Ok(mut send) =
                                responder.send_response(config.response(false), false)
                            else {
                                return;
                            };
                            let mut timer = config.timer();
                            loop {
                                tokio::select! {
                                    data = recv.data() => {
                                        let Some(Ok(bytes)) = data else {break};
                                        let len = bytes.len();
                                        if session.push(bytes.to_vec()).await.is_err() {break;}
                                        let _ = recv.flow_control().release_capacity(len);
                                    }
                                    _ = timer.tick() => {
                                        if send.send_data(config.keepalive(), false).is_err() {break;}
                                    }
                                }
                            }
                            let _ = send.send_data(Bytes::new(), true);
                            session.close_up();
                        }
                    });
                }
                Route::One => unreachable!(),
            }
            if let Some(stream) = stream {
                return Ok(Some((stream, forwarded)));
            }
        }
    }
}

fn spawn_h2_download_pump(
    mut send: h2::SendStream<Bytes>,
    session: Arc<XhttpSession>,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    tokio::spawn(async move {
        let pump = async {
            loop {
                let chunk = tokio::select! {
                    _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => return,
                    chunk = rx.recv() => match chunk { Some(chunk) => chunk, None => break },
                };
                let mut data = Bytes::from(chunk);
                while !data.is_empty() {
                    let to_send = data.len();
                    send.reserve_capacity(to_send);
                    let avail = match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                        Some(Ok(n)) => n,
                        _ => return,
                    };
                    let take = to_send.min(avail);
                    let part = data.split_to(take);
                    if send.send_data(part, false).is_err() {
                        return;
                    }
                }
            }
            let _ = send.send_data(Bytes::new(), true);
        };
        pump.await;
        session.close_up();
    });
}

/// Keep a rejected connection running until the far end gives up on it.
/// `accept` drives the whole state machine while it waits -- flow control,
/// window updates and everything already queued go out under it -- so the
/// queued 404 leaves under this loop, and anything else asked for on the way
/// gets the same answer.
fn grpc_drive(mut conn: h2::server::Connection<AnyStream, Bytes>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(next) = conn.accept().await {
            match next {
                Ok((request, mut responder)) => {
                    crate::logging::debug(format_args!(
                        "grpc: rejected connection, {} -> 404",
                        request.uri().path()
                    ));
                    let _ = responder.send_response(grpc_rejection_response(), true);
                }
                Err(_) => return,
            }
        }
    })
}

/// What the reference answers a bad request with: a bare 404 and the end of
/// the stream (`invalidRequest`).
fn grpc_rejection_response() -> http::Response<()> {
    http::Response::builder()
        .status(404)
        .body(())
        .expect("a 404 builds")
}

/// The headers `ServeHTTP` writes before it hands the connection over.
fn grpc_accept_response() -> http::Response<()> {
    http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .expect("a 200 builds")
}

/// The three checks `ServeHTTP` makes, first failure named. `None` means serve.
fn grpc_rejection(
    path: &str,
    method: &str,
    content_type: &str,
    service: &str,
) -> Option<&'static str> {
    // the reference compares the decoded `:path` against `grpcname.Path`, and
    // the client may send the escaped form (the plain-form wire escapes the
    // service segment, `a%2Fb`)
    let decoded = path_unescape(path).unwrap_or_else(|| path.to_string());
    if decoded != grpc_service_path(service) {
        return Some("path does not match the service name");
    }
    if method != "POST" {
        return Some("not a POST");
    }
    if !content_type.starts_with("application/grpc") {
        return Some("content type is not application/grpc");
    }
    None
}

/// The decoded `:path` a gRPC request must carry for `service` -- the
/// reference's `grpcname.Path`: the plain form is `/service/Tun`, and a
/// leading `/` in `service_name` is Xray's custom path where everything up to
/// the last `/` is the service and the tail is the stream name minus a
/// `|multi` suffix (SPEC 093).
fn grpc_service_path(service: &str) -> String {
    if !service.starts_with('/') {
        return format!("/{service}/Tun");
    }
    // Go clamps the split index to 1 but takes the stream from the original
    // last slash, so `/` is `//` and `/Tun` is `//Tun`.
    let last = service.rfind('/').unwrap_or(0);
    let body_last = last.max(1);
    let body = &service[1..body_last];
    let ending = &service[(last + 1).min(service.len())..];
    let stream = ending.split('|').next().unwrap_or(ending);
    format!("/{body}/{stream}")
}

/// Go's `url.PathUnescape`: `None` when a `%` is not followed by two hex
/// digits, which is where the reference falls back to the raw string too.
fn path_unescape(path: &str) -> Option<String> {
    if !path.contains('%') {
        return Some(path.to_string());
    }
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex(*bytes.get(i + 1)?)?;
            let lo = hex(*bytes.get(i + 2)?)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug)]
struct Xhttp {
    trusted_xff: Vec<String>,
    path: String,
    host: String,
    mode: Mode,
    meta: Meta,
    auto_data: bool,
    max_head: usize,
    buffered: usize,
    padding: Range,
    check_padding: bool,
    stream_secs: Range,
    sse: bool,
    sessions: SessionTable,
}

#[derive(Default, Debug)]
struct PacketQueue {
    next: u64,
    waiting: BTreeMap<u64, Vec<u8>>,
}

enum Route {
    One,
    Down(String),
    Up(String, Option<Packet>),
}

struct Packet {
    seq: u64,
    data: Vec<u8>,
    limit: usize,
}

impl Packet {
    fn extend(&mut self, data: &[u8]) -> io::Result<()> {
        if self.data.len() + data.len() > self.limit {
            return Err(io::Error::other("XHTTP packet too large"));
        }
        self.data.extend_from_slice(data);
        Ok(())
    }
}

impl Xhttp {
    fn new(t: &serde_json::Map<String, Value>, path: &str) -> anyhow::Result<Self> {
        let mode = Mode::parse(t)?;
        let meta = Meta::resolve(t, mode)?;
        let number = |name: &str, default| {
            t.get(name)
                .and_then(Value::as_u64)
                .filter(|n| *n > 0)
                .map(|n| n as usize)
                .unwrap_or(default)
        };
        let max_head = number("server_max_header_bytes", MAX_HEAD);
        let padding = Range::field(t, "x_padding_bytes", Range(100, 1000))?;
        anyhow::ensure!(
            padding.1 <= max_head as u64,
            "x_padding_bytes exceeds server_max_header_bytes"
        );
        if meta.x_obfs {
            http::HeaderName::try_from(meta.x_header.as_str())?;
            http::HeaderValue::try_from(meta.x_key.as_str())?;
        }
        Ok(Self {
            trusted_xff: Vec::new(),
            path: path.trim_end_matches('/').to_owned(),
            host: t
                .get("host")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            mode,
            check_padding: meta.x_obfs || t.contains_key("x_padding_bytes"),
            meta,
            auto_data: matches!(
                t.get("uplink_data_placement").and_then(Value::as_str),
                None | Some("" | "auto")
            ),
            max_head,
            buffered: number("sc_max_buffered_posts", 30),
            padding,
            stream_secs: Range::field(t, "sc_stream_up_server_secs", Range(20, 80))?,
            sse: t.get("no_sse_header").and_then(Value::as_bool) != Some(true),
            sessions: Default::default(),
        })
    }

    fn session_id(
        &self,
        segments: &[&str],
        query: Option<&str>,
        headers: &[(String, String)],
    ) -> Option<String> {
        match self.meta.session_placement {
            Placement::Path => segments.first().map(|id| id.to_string()),
            Placement::Query => query.and_then(|q| lookup_param(q, &self.meta.session_key)),
            Placement::Header => lookup_header(headers, &self.meta.session_key),
            Placement::Cookie => lookup_cookie(headers, &self.meta.session_key),
        }
    }

    fn sequence(
        &self,
        segments: &[&str],
        query: Option<&str>,
        headers: &[(String, String)],
    ) -> Option<String> {
        match self.meta.seq_placement {
            Placement::Path => segments
                .get(usize::from(self.meta.session_placement == Placement::Path))
                .map(|id| id.to_string()),
            Placement::Query => query.and_then(|q| lookup_param(q, &self.meta.seq_key)),
            Placement::Header => lookup_header(headers, &self.meta.seq_key),
            Placement::Cookie => lookup_cookie(headers, &self.meta.seq_key),
        }
    }

    fn request_route<B>(
        &self,
        request: &http::Request<B>,
    ) -> anyhow::Result<(Route, Option<SocketAddr>)> {
        let target = request.uri().path_and_query().map_or("/", |pq| pq.as_str());
        let mut headers: Vec<_> = request
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        if let Some(host) = request.uri().authority() {
            headers.insert(0, ("host".to_owned(), host.to_string()));
        }
        let route = self.route(request.method().as_str(), target, &headers)?;
        Ok((route, forwarded_peer(&headers, &self.trusted_xff)))
    }

    fn route(
        &self,
        method: &str,
        target: &str,
        headers: &[(String, String)],
    ) -> anyhow::Result<Route> {
        use anyhow::ensure;
        if !self.host.is_empty() {
            let host = lookup_header(headers, "host").unwrap_or_default();
            ensure!(
                host.eq_ignore_ascii_case(&self.host)
                    || host
                        .parse::<http::uri::Authority>()
                        .is_ok_and(|a| a.host().eq_ignore_ascii_case(&self.host)),
                "wrong host"
            );
        }
        let (path, query) = target
            .split_once('?')
            .map_or((target, None), |(p, q)| (p, Some(q)));
        let rest = path
            .strip_prefix(&self.path)
            .filter(|s| s.is_empty() || s.starts_with('/'))
            .ok_or_else(|| anyhow::anyhow!("wrong path"))?;
        let segments: Vec<_> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if self.check_padding {
            let m = &self.meta;
            let in_header = |header: &str, key: &str| {
                lookup_header(headers, header).and_then(|v| lookup_param(v.split_once('?')?.1, key))
            };
            let pad = if m.x_obfs {
                match m.x_placement {
                    XPlacement::Header => lookup_header(headers, &m.x_header),
                    XPlacement::Cookie => lookup_cookie(headers, &m.x_key),
                    XPlacement::Query => query.and_then(|q| lookup_param(q, &m.x_key)),
                    XPlacement::QueryInHeader => in_header(&m.x_header, &m.x_key),
                }
            } else {
                in_header("referer", "x_padding")
                    .or_else(|| query.and_then(|q| lookup_param(q, "x_padding")))
            }
            .unwrap_or_default();
            let (n, tolerance) = if m.x_obfs && m.x_method == PadMethod::Tokenish {
                (huffman_len(&pad) as u64, 2)
            } else {
                (pad.len() as u64, 0)
            };
            ensure!(
                n + tolerance >= self.padding.0 && n <= self.padding.1 + tolerance,
                "wrong XHTTP padding"
            );
        }
        let seq = self.sequence(&segments, query, headers);
        let Some(sid) = self.session_id(&segments, query, headers) else {
            ensure!(
                segments.is_empty()
                    && seq.is_none()
                    && method == self.meta.uplink_method
                    && matches!(self.mode, Mode::Auto | Mode::StreamOne),
                "stream-one not allowed"
            );
            return Ok(Route::One);
        };
        ensure!(self.mode != Mode::StreamOne, "session not allowed");
        if method == "GET" && seq.is_none() {
            return Ok(Route::Down(sid));
        }
        ensure!(method == self.meta.uplink_method, "unexpected XHTTP method");
        let Some(seq) = seq else {
            ensure!(self.mode != Mode::PacketUp, "stream-up not allowed");
            return Ok(Route::Up(sid, None));
        };
        ensure!(self.mode != Mode::StreamUp, "packet-up not allowed");
        let mut packet = Packet {
            seq: seq.parse()?,
            data: Vec::new(),
            limit: self.meta.sc_max_each_post.1 as usize,
        };
        if self.auto_data || self.meta.uplink_data == UplinkPlacement::Header {
            decode_chunks(&mut packet, headers, &self.meta.uplink_key, false)?;
        }
        if self.auto_data || self.meta.uplink_data == UplinkPlacement::Cookie {
            decode_chunks(&mut packet, headers, &self.meta.uplink_key, true)?;
        }
        if self.meta.uplink_data != UplinkPlacement::Body {
            ensure!(!packet.data.is_empty(), "missing XHTTP payload");
            packet.limit = packet.data.len();
        }
        Ok(Route::Up(sid, Some(packet)))
    }

    fn response(&self, download: bool) -> http::Response<()> {
        let mut response = http::Response::builder()
            .header("cache-control", "no-store")
            .header("x-accel-buffering", "no");
        if download && self.sse {
            response = response.header("content-type", "text/event-stream");
        }
        let m = &self.meta;
        let size = self.padding.rand() as usize;
        let pad = if m.x_obfs && m.x_method == PadMethod::Tokenish {
            crate::outbound::transport::xhttp::tokenish(size)
        } else {
            "X".repeat(size)
        };
        response = if !m.x_obfs {
            response.header("x-padding", pad)
        } else {
            match m.x_placement {
                XPlacement::Header => response.header(&m.x_header, pad),
                XPlacement::QueryInHeader => {
                    response.header(&m.x_header, format!("?{}={pad}", m.x_key))
                }
                XPlacement::Cookie => response.header("set-cookie", format!("{}={pad}", m.x_key)),
                XPlacement::Query => response,
            }
        };
        response.body(()).expect("validated XHTTP headers")
    }

    fn h1_response(&self, download: bool, packet: bool) -> Vec<u8> {
        let response = self.response(download);
        let mut head = b"HTTP/1.1 200 OK\r\n".to_vec();
        for (key, value) in response.headers() {
            head.extend_from_slice(key.as_str().as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(value.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        if packet {
            head.extend_from_slice(b"Content-Length: 0\r\n");
        } else {
            head.extend_from_slice(b"Connection: close\r\n");
        }
        head.extend_from_slice(b"\r\n");
        head
    }

    fn timer(&self) -> tokio::time::Interval {
        let secs = if self.stream_secs.1 == 0 {
            Range(20, 80)
        } else {
            self.stream_secs
        };
        let period = std::time::Duration::from_secs(secs.rand().max(1));
        tokio::time::interval_at(tokio::time::Instant::now() + period, period)
    }

    fn keepalive(&self) -> Bytes {
        Bytes::from(vec![b'X'; self.padding.rand() as usize])
    }
}

/// Collect chunks in one pass. HTTP/2 proxies may split Cookie over several fields.
fn decode_chunks(
    packet: &mut Packet,
    headers: &[(String, String)],
    key: &str,
    cookie: bool,
) -> anyhow::Result<()> {
    use base64::Engine;
    let mut parts = BTreeMap::new();
    let mut add = |name: &str, value: _| -> anyhow::Result<()> {
        if let Some((prefix, index)) = name.rsplit_once(if cookie { '_' } else { '-' })
            && (if cookie {
                prefix == key
            } else {
                prefix.eq_ignore_ascii_case(key)
            })
            && let Ok(i) = index.parse::<usize>()
        {
            anyhow::ensure!(
                parts.insert(i, value).is_none(),
                "duplicate XHTTP data chunk"
            );
        }
        Ok(())
    };
    for (name, value) in headers {
        if !cookie {
            add(name, value.as_str())?;
        } else if name.eq_ignore_ascii_case("cookie") {
            for pair in value.split(';') {
                if let Some((k, v)) = pair.trim().split_once('=') {
                    add(k, v)?;
                }
            }
        }
    }
    if !parts.is_empty() {
        let mut encoded = String::new();
        for (i, (index, value)) in parts.into_iter().enumerate() {
            anyhow::ensure!(index == i, "missing XHTTP data chunk");
            encoded.push_str(value);
        }
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode_vec(encoded, &mut packet.data)?;
        anyhow::ensure!(packet.data.len() <= packet.limit, "XHTTP packet too large");
    }
    Ok(())
}

/// How many messages each direction of a session may hold. Backpressure, not
/// a buffer: a stalled download stops the protocol writing instead of eating
/// memory, and a stalled protocol stops the uploads instead of queueing them.
const XHTTP_QUEUE: usize = 64;

/// One XHTTP session. It outlives the connections that carry it -- that is
/// the whole point of the transport: the download is one connection, each
/// upload packet is a request on another, and the protocol above sees one
/// byte stream.
#[derive(Debug)]
struct XhttpSession {
    packets: tokio::sync::Mutex<PacketQueue>,
    /// `None` once the session is over: that is what ends the protocol's read
    /// side, and what an upload has to find before it attaches.
    up: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    /// handed to the download (or stream-one) connection when it takes the
    /// session; a second one finds it already taken.
    down: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
}

impl XhttpSession {
    /// The session plus the two ends: the receiver for [`XhttpStream`]'s read
    /// half, the sender for its write half.
    fn new() -> (Arc<Self>, mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>) {
        let (up_tx, up_rx) = mpsc::channel(XHTTP_QUEUE);
        let (down_tx, down_rx) = mpsc::channel(XHTTP_QUEUE);
        (
            Arc::new(Self {
                packets: Default::default(),
                up: Mutex::new(Some(up_tx)),
                down: Mutex::new(Some(down_rx)),
            }),
            up_rx,
            down_tx,
        )
    }

    /// One upload chunk towards the protocol. The lock is held only to clone
    /// the sender; the await must not sit on it.
    async fn push(&self, chunk: Vec<u8>) -> io::Result<()> {
        let sender = self.up.lock().expect("xhttp session poisoned").clone();
        match sender {
            Some(tx) => tx
                .send(chunk)
                .await
                .map_err(|_| io::Error::other("xhttp: the session is over")),
            None => Err(io::Error::other("xhttp: the session is over")),
        }
    }

    // Independent connections and H2 streams can finish in any order.
    // Serialize only this session's completed packets, never network reads.
    async fn enqueue(&self, packet: Packet, limit: usize) -> io::Result<()> {
        let mut queue = self.packets.lock().await;
        let mut data = packet.data;
        if packet.seq < queue.next || queue.waiting.contains_key(&packet.seq) {
            return Err(io::Error::other("duplicate XHTTP packet"));
        }
        if packet.seq != queue.next {
            if queue.waiting.len() >= limit {
                return Err(io::Error::other("XHTTP packet queue full"));
            }
            queue.waiting.insert(packet.seq, data);
            return Ok(());
        }
        loop {
            self.push(data).await?;
            queue.next += 1;
            let next = queue.next;
            let Some(bytes) = queue.waiting.remove(&next) else {
                return Ok(());
            };
            data = bytes;
        }
    }

    fn close_up(&self) {
        *self.up.lock().expect("xhttp session poisoned") = None;
    }

    fn take_down(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.down.lock().expect("xhttp session poisoned").take()
    }
}

/// The byte stream the protocol sees. One in-memory pipe: the read half is
/// everything the upload connections delivered, the write half is handed to
/// the download connection through the bridge task.
struct XhttpStream {
    inner: tokio::io::DuplexStream,
    /// the table entry to drop when this ends. `None` for a session nothing
    /// can attach to (stream-one), which never enters the table.
    listed: Option<(SessionTable, String)>,
}

impl AsyncRead for XhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl AsyncWrite for XhttpStream {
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

impl Drop for XhttpStream {
    fn drop(&mut self) {
        if let Some((table, sid)) = &self.listed
            && let Ok(mut table) = table.lock()
        {
            table.remove(sid);
        }
    }
}

impl Xhttp {
    // The download GET determines the peer, even if an upload reached us first.
    fn attach(&self, sid: &str, download: bool) -> (Arc<XhttpSession>, Option<AnyStream>) {
        let mut table = self.sessions.lock().expect("xhttp table poisoned");
        let entry = if let Some(entry) = table.get_mut(sid) {
            entry
        } else {
            let (session, up, down) = XhttpSession::new();
            if !download {
                let table = Arc::downgrade(&self.sessions);
                let first = Arc::downgrade(&session);
                let key = sid.to_owned();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    if let (Some(table), Some(first)) = (table.upgrade(), first.upgrade()) {
                        let mut table = table.lock().expect("xhttp table poisoned");
                        if table
                            .get(&key)
                            .is_some_and(|s| s.pending.is_some() && Arc::ptr_eq(&s.session, &first))
                        {
                            table.remove(&key);
                        }
                    }
                });
            }
            table.entry(sid.to_owned()).or_insert(SplitSession {
                session,
                pending: Some((up, down)),
            })
        };
        let session = Arc::clone(&entry.session);
        let Some((up_rx, down_tx)) = download.then(|| entry.pending.take()).flatten() else {
            return (session, None);
        };
        drop(table);
        let stream = XhttpStream {
            inner: xhttp_bridge(up_rx, down_tx),
            listed: Some((Arc::clone(&self.sessions), sid.to_owned())),
        };
        (session, Some(Box::new(stream)))
    }

    async fn xhttp_accept(
        self: &Arc<Self>,
        conn: AnyStream,
        raw: Vec<u8>,
        pending: Vec<u8>,
    ) -> anyhow::Result<Accepted> {
        let (method, target, headers) = parse_head(&raw)?;
        let forwarded = forwarded_peer(&headers, &self.trusted_xff);
        let route = match self.route(&method, &target, &headers) {
            Ok(route) => route,
            Err(error) => return xhttp_reject(conn, error.to_string()).await,
        };
        let (session, stream) = match &route {
            Route::One => {
                let (session, up_rx, down_tx) = XhttpSession::new();
                tokio::spawn(xhttp_stream_one_task(
                    conn,
                    self.h1_response(true, false),
                    pending,
                    headers,
                    session,
                ));
                return Ok(Accepted::Once(
                    Box::new(XhttpStream {
                        inner: xhttp_bridge(up_rx, down_tx),
                        listed: None,
                    }),
                    forwarded,
                ));
            }
            Route::Down(sid) => self.attach(sid, true),
            Route::Up(sid, _) => self.attach(sid, false),
        };
        match route {
            Route::Down(_) => {
                tokio::spawn(xhttp_download_task(
                    conn,
                    stream.is_some(),
                    session,
                    self.h1_response(true, false),
                ));
            }
            Route::Up(_, packet) => {
                let config = Arc::clone(self);
                tokio::spawn(async move {
                    if let Err(err) = config.upload(conn, pending, headers, session, packet).await {
                        crate::logging::debug(format_args!("xhttp upload: {err}"));
                    }
                });
            }
            Route::One => unreachable!(),
        }
        stream
            .map(|s| Accepted::Once(s, forwarded))
            .ok_or_else(|| anyhow::anyhow!("xhttp: request attached to an existing session"))
    }

    async fn upload(
        &self,
        mut conn: AnyStream,
        mut pending: Vec<u8>,
        mut headers: Vec<(String, String)>,
        mut session: Arc<XhttpSession>,
        mut packet: Option<Packet>,
    ) -> anyhow::Result<()> {
        loop {
            let framing = request_framing(&headers)?;
            if let Some(mut item) = packet.take() {
                let result = async {
                    pump_request_body(&mut conn, &mut pending, framing, &session, Some(&mut item))
                        .await?;
                    session.enqueue(item, self.buffered).await
                }
                .await;
                if let Err(err) = result {
                    conn.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                        .await?;
                    conn.flush().await?;
                    return Err(err.into());
                }
                conn.write_all(&self.h1_response(false, true)).await?;
                conn.flush().await?;
            } else {
                conn.write_all(&self.h1_response(false, false)).await?;
                conn.flush().await?;
                let (mut rd, mut wr) = tokio::io::split(conn);
                let mut timer = self.timer();
                tokio::select! {
                    _ = pump_request_body(&mut rd,&mut pending,framing,&session,None) => {}
                    _ = async {
                        loop {
                            timer.tick().await;
                            if wr.write_all(&self.keepalive()).await.is_err() || wr.flush().await.is_err() {break;}
                        }
                    } => {}
                }
                session.close_up();
                return Ok(());
            }
            let Some(head) = next_request(&mut conn, &mut pending, self.max_head).await? else {
                return Ok(());
            };
            // Reused connections can carry packets for a different session.
            let (method, target, parsed) = parse_head(&head)?;
            let Route::Up(sid, next) = self.route(&method, &target, &parsed)? else {
                anyhow::bail!("expected XHTTP upload")
            };
            session = self
                .sessions
                .lock()
                .expect("xhttp table poisoned")
                .get(&sid)
                .map(|entry| Arc::clone(&entry.session))
                .ok_or_else(|| anyhow::anyhow!("unknown XHTTP session"))?;
            headers = parsed;
            packet = next;
        }
    }
}

/// The in-memory pipe one session runs on: enough for a few writes in each
/// direction without waiting for the far end of the room.
const XHTTP_PIPE: usize = 64 * 1024;

/// The session's moving parts: one end of a pipe for the protocol, and two
/// tasks -- this bridge between the pipe and the session channels, and the
/// connection task that was spawned with it.
fn xhttp_bridge(
    up_rx: mpsc::Receiver<Vec<u8>>,
    down_tx: mpsc::Sender<Vec<u8>>,
) -> tokio::io::DuplexStream {
    let (protocol_end, bridge_end) = tokio::io::duplex(XHTTP_PIPE);
    tokio::spawn(async move {
        let (mut rd, mut wr) = tokio::io::split(bridge_end);
        let up = async {
            let mut up_rx = up_rx;
            while let Some(chunk) = up_rx.recv().await
                && wr.write_all(&chunk).await.is_ok()
            {}
            // no more uploads: half-close the half the protocol reads, which
            // is its EOF. The write half stays open for the download.
            let _ = wr.shutdown().await;
        };
        let down = async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        if down_tx.send(buf[..n].to_vec()).await.is_err() {
                            return;
                        }
                    }
                }
            }
        };
        // Either direction ending ends the bridge and drops the other half of
        // it: a closed download must stop the uploads feeding it, and a
        // closed upload side must end the download task's read.
        tokio::select! {
            _ = up => {}
            _ = down => {}
        }
    });
    protocol_end
}

/// The 404 a request nothing serves gets, so a scanner sees the status before
/// the connection ends.
async fn xhttp_reject(mut conn: AnyStream, reason: String) -> anyhow::Result<Accepted> {
    let _ = conn
        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        .await;
    let _ = conn.flush().await;
    anyhow::bail!("xhttp: {reason}")
}

/// The download connection: the 200, then everything the protocol writes, in
/// order, until the session or the connection ends. The connection is also
/// read: a client that vanished sends nothing but a FIN, and writing is how a
/// server learns about that only when it happens to have data.
async fn xhttp_download_task(
    conn: AnyStream,
    first: bool,
    session: Arc<XhttpSession>,
    response: Vec<u8>,
) {
    let Some(mut down) = first.then(|| session.take_down()).flatten() else {
        // the session already has a download; the first one owns the response
        let mut conn = conn;
        let _ = conn
            .write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n")
            .await;
        let _ = conn.flush().await;
        return;
    };
    let (mut rd, mut wr) = tokio::io::split(conn);
    if wr.write_all(&response).await.is_err() {
        session.close_up();
        return;
    }
    if wr.flush().await.is_err() {
        session.close_up();
        return;
    }
    tokio::select! {
        _ = async {
            while let Some(chunk) = down.recv().await {
                if wr.write_all(&chunk).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        } => {}
        _ = async {
            // the client should send nothing on a download connection; what
            // it does send is stray, and the EOF at the end is the session's
            // lifeline ending
            let mut scratch = [0u8; 1];
            while let Ok(n) = rd.read(&mut scratch).await && n > 0 {}
        } => {}
    }
    drop(down);
    session.close_up();
    let _ = wr.shutdown().await;
}

/// The stream-one connection: the 200 goes out before the body is read (the
/// response IS the download, so waiting for the upload to end first would
/// deadlock both halves against each other), then the body feeds the
/// protocol's read side while its writes go back down the response.
async fn xhttp_stream_one_task(
    conn: AnyStream,
    response: Vec<u8>,
    mut pending: Vec<u8>,
    headers: Vec<(String, String)>,
    session: Arc<XhttpSession>,
) {
    let framing = match request_framing(&headers) {
        Ok(framing) => framing,
        Err(err) => {
            crate::logging::debug(format_args!("xhttp stream-one: {err}"));
            return;
        }
    };
    let mut down = match session.take_down() {
        Some(down) => down,
        None => return,
    };
    let (mut rd, mut wr) = tokio::io::split(conn);
    if wr.write_all(&response).await.is_err() {
        session.close_up();
        return;
    }
    if wr.flush().await.is_err() {
        session.close_up();
        return;
    }
    tokio::select! {
        _ = async {
            if let Err(err) = pump_request_body(&mut rd, &mut pending, framing, &session, None).await {
                crate::logging::debug(format_args!("xhttp stream-one: {err}"));
            }
            // the client is done sending: that is its half-close, and the
            // protocol above is what has to see it
            session.close_up();
        } => {}
        _ = async {
            while let Some(chunk) = down.recv().await {
                if wr.write_all(&chunk).await.is_err() {
                    break;
                }
                if wr.flush().await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        } => {}
    }
    session.close_up();
    let _ = wr.shutdown().await;
}

/// The body of one request, delivered to the session as it arrives. Reads
/// stop exactly at the body's end: whatever came after it -- the next
/// request on a pooled connection -- stays in `pending` for
/// [`next_request`].
async fn pump_request_body<R: AsyncRead + Unpin>(
    conn: &mut R,
    pending: &mut Vec<u8>,
    mut state: ReqBody,
    session: &XhttpSession,
    mut packet: Option<&mut Packet>,
) -> io::Result<()> {
    loop {
        match state {
            ReqBody::Done => return Ok(()),
            ReqBody::Length(0) => state = ReqBody::Done,
            ReqBody::Length(remaining) | ReqBody::ChunkData(remaining) => {
                let chunked = matches!(state, ReqBody::ChunkData(_));
                if let Some(item) = &packet
                    && remaining > (item.limit - item.data.len()) as u64
                {
                    return Err(io::Error::other("XHTTP packet too large"));
                }
                pull(conn, pending, 1).await?;
                let take = remaining.min(pending.len() as u64) as usize;
                if let Some(item) = &mut packet {
                    item.extend(&pending[..take])?;
                    pending.drain(..take);
                } else {
                    session.push(pending.drain(..take).collect()).await?;
                }
                state = match (chunked, remaining - take as u64) {
                    (true, 0) => ReqBody::ChunkCrlf,
                    (true, n) => ReqBody::ChunkData(n),
                    (false, n) => ReqBody::Length(n),
                };
            }
            ReqBody::ChunkSize => {
                let line = read_line(conn, pending).await?;
                let text = String::from_utf8_lossy(&line);
                let size = text.split(';').next().unwrap_or("").trim();
                let size = u64::from_str_radix(size, 16)
                    .map_err(|_| io::Error::other(format!("xhttp: bad chunk size {text:?}")))?;
                state = if size == 0 {
                    ReqBody::ChunkTrailer
                } else {
                    ReqBody::ChunkData(size)
                };
            }
            ReqBody::ChunkCrlf => {
                let line = read_line(conn, pending).await?;
                if !line.is_empty() {
                    return Err(io::Error::other("xhttp: junk between a chunk and its CRLF"));
                }
                state = ReqBody::ChunkSize;
            }
            ReqBody::ChunkTrailer => {
                // the trailer has to be consumed even though nobody reads it:
                // on a keep-alive connection it sits in front of the next
                // request
                loop {
                    let line = read_line(conn, pending).await?;
                    if line.is_empty() {
                        state = ReqBody::Done;
                        break;
                    }
                }
            }
        }
    }
}

/// How the request body is delimited on the way in: RFC 9112 §6, the three
/// framings, decided off the headers the way the reference's client writes
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReqBody {
    Done,
    Length(u64),
    /// chunked: reading a size line
    ChunkSize,
    /// chunked: reading `n` more bytes of the current chunk
    ChunkData(u64),
    /// chunked: reading the CRLF that closes a chunk
    ChunkCrlf,
    /// chunked: past the zero chunk, reading the trailer fields
    ChunkTrailer,
}

fn request_framing(headers: &[(String, String)]) -> io::Result<ReqBody> {
    if let Some(te) = lookup_header(headers, "transfer-encoding")
        && te
            .to_ascii_lowercase()
            .split(',')
            .any(|token| token.trim() == "chunked")
    {
        return Ok(ReqBody::ChunkSize);
    }
    match lookup_header(headers, "content-length") {
        Some(cl) => {
            let n: u64 = cl
                .parse()
                .map_err(|_| io::Error::other(format!("xhttp: bad content-length {cl:?}")))?;
            Ok(if n == 0 {
                ReqBody::Done
            } else {
                ReqBody::Length(n)
            })
        }
        None => Ok(ReqBody::Done),
    }
}

/// Make sure `pending` holds at least `want` bytes, reading from the socket
/// for the rest. More than `want` may arrive -- the overread is the next
/// request's bytes and stays in `pending`.
async fn pull<R: AsyncRead + Unpin>(
    conn: &mut R,
    pending: &mut Vec<u8>,
    want: usize,
) -> io::Result<()> {
    let mut buf = [0u8; 8 * 1024];
    while pending.len() < want {
        let n = conn.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::other("xhttp: connection closed inside a body"));
        }
        pending.extend_from_slice(&buf[..n]);
    }
    Ok(())
}

/// One CRLF-delimited line, without the CRLF.
async fn read_line<R: AsyncRead + Unpin>(
    conn: &mut R,
    pending: &mut Vec<u8>,
) -> io::Result<Vec<u8>> {
    let mut buf = [0u8; 1];
    loop {
        if let Some(end) = pending.windows(2).position(|w| w == b"\r\n") {
            let line: Vec<u8> = pending.drain(..end).collect();
            let _ = pending.drain(..2);
            return Ok(line);
        }
        if pending.len() > MAX_HEAD {
            return Err(io::Error::other("xhttp: line too long"));
        }
        let n = conn.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::other("xhttp: connection closed inside a line"));
        }
        pending.push(buf[0]);
    }
}

/// The next request head: from what the previous body left behind first, then
/// from the socket. `Ok(None)` is the clean close of a pooled connection.
async fn next_request(
    conn: &mut AnyStream,
    pending: &mut Vec<u8>,
    limit: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut buf = [0u8; 1024];
    loop {
        let end = head_end(pending);
        if end.unwrap_or(pending.len()) > limit {
            return Err(io::Error::other("XHTTP head too large"));
        }
        if let Some(end) = end {
            let rest = pending.split_off(end);
            let head = std::mem::take(pending);
            *pending = rest;
            return Ok(Some(head));
        }
        if pending.len() > MAX_HEAD {
            return Err(io::Error::other("http: request head over {MAX_HEAD} bytes"));
        }
        let n = conn.read(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        pending.extend_from_slice(&buf[..n]);
    }
}

/// Where the request head ends, blank line inclusive.
fn head_end(buf: &[u8]) -> Option<usize> {
    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(end + 4);
    }
    buf.windows(2).position(|w| w == b"\n\n").map(|end| end + 2)
}

/// A query parameter: `key=value`, raw, because the reference's own client
/// writes it without escaping.
fn lookup_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key && !value.is_empty()).then(|| value.to_string())
    })
}

// Xray treats configured headers as presence markers, even when their value is empty.
fn forwarded_peer(headers: &[(String, String)], trusted: &[String]) -> Option<SocketAddr> {
    if trusted.is_empty()
        || !headers
            .iter()
            .any(|(name, _)| trusted.iter().any(|t| t.eq_ignore_ascii_case(name)))
    {
        return None;
    }
    let (_, value) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))?;
    let first = value.split(',').next()?.trim();
    let ip = first
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(first);
    Some(SocketAddr::new(
        ip.parse::<IpAddr>().ok()?.to_canonical(),
        0,
    ))
}

fn lookup_header(headers: &[(String, String)], key: &str) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .and_then(|(_, value)| (!value.is_empty()).then(|| value.clone()))
}

/// One `name=value` inside a `cookie` header.
fn lookup_cookie(headers: &[(String, String)], key: &str) -> Option<String> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .find_map(|pair| {
            let pair = pair.trim();
            let (name, value) = pair.split_once('=')?;
            (name.trim() == key && !value.is_empty()).then(|| value.trim().to_string())
        })
}
