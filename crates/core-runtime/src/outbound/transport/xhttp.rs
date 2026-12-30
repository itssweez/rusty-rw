//! XHTTP (Xray "splithttp") client transport over HTTP/1.1, HTTP/2 and HTTP/3.
//!
//! Wire semantics ported from the reference client (sing-box-lx
//! `transport/v2rayxhttp`, SPEC 002 / PARAM_MAP): a per-dial session id
//! targets `<path>/<sessionId>` (download GET) and packet-up uploads POST to
//! `<path>/<sessionId>/<seq>`; placement/keys move session/seq/payload into
//! query/header/cookie; every request carries X-Padding (Referer legacy or
//! the configurable obfs placements, `repeat-x`/`tokenish`).
//!
//! Modes: packet-up (GET download + sequential POST packets), stream-up
//! (streamed POST upload + GET download), stream-one (one bidirectional
//! stream). Auto streams with REALITY and uses packet-up otherwise.

mod h3;
mod mux;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use portable_atomic::AtomicU64;
use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use self::mux::{Checkout, Lease, Sender};
use super::h1io;
use crate::inbound::AnyStream;
use crate::outbound::dial::DialOptions;
use crate::tls_client::TlsOptions;

/// Opens one more connection to the same server, with the same TCP options, the
/// same TLS and the same ALPN as the first.
pub(crate) type Dialer =
    dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<AnyStream>> + Send>> + Send + Sync;

/// Hop-by-hop headers: connection-scoped in HTTP/2 and HTTP/1.1 alike, so none
/// of them may be copied from the config onto the wire.
const HOP_BY_HOP: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Placement {
    Path,
    Query,
    Header,
    Cookie,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XPlacement {
    Cookie,
    Header,
    Query,
    QueryInHeader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PadMethod {
    RepeatX,
    Tokenish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Range(pub u64, pub u64);

impl Range {
    pub(crate) fn field(t: &Map<String, Value>, key: &str, default: Range) -> anyhow::Result<Self> {
        match t.get(key) {
            Some(Value::Number(n)) => Self::parse(&n.to_string(), default),
            Some(Value::String(s)) => Self::parse(s, default),
            _ => Ok(default),
        }
    }

    fn parse(s: &str, def: Range) -> anyhow::Result<Self> {
        if s.is_empty() {
            return Ok(def);
        }
        let parts: Vec<&str> = s.split('-').collect();
        let (lo, hi) = match parts.as_slice() {
            [a] => (*a, *a),
            [a, b] => (*a, *b),
            _ => anyhow::bail!("invalid range {s:?}"),
        };
        let lo: u64 = lo
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid range {s:?}"))?;
        let hi: u64 = hi
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid range {s:?}"))?;
        if hi < lo || hi > i32::MAX as u64 {
            anyhow::bail!("invalid range {s:?}");
        }
        Ok(Range(lo, hi))
    }

    pub(crate) fn rand(&self) -> u64 {
        if self.0 == self.1 {
            return self.0;
        }
        let mut b = [0u8; 8];
        let _ = crate::outbound::shadowsocks::crypto::random_bytes(&mut b);
        self.0 + u64::from_le_bytes(b) % (self.1 - self.0 + 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UplinkPlacement {
    Body,
    Header,
    Cookie,
}

/// Normalized placement/key/method selection (reference `metaConfig`).
#[derive(Debug, Clone)]
pub(crate) struct Meta {
    pub(crate) session_placement: Placement,
    pub(crate) session_key: String,
    pub(crate) seq_placement: Placement,
    pub(crate) seq_key: String,
    session_table: String,
    session_len: Range,
    pub(crate) uplink_data: UplinkPlacement,
    pub(crate) uplink_key: String,
    uplink_chunk: Range,
    pub(crate) uplink_method: String,
    pub(crate) x_obfs: bool,
    pub(crate) x_key: String,
    pub(crate) x_header: String,
    pub(crate) x_placement: XPlacement,
    pub(crate) x_method: PadMethod,
    pub(crate) sc_max_each_post: Range,
    sc_min_interval_ms: Range,
}

impl Mode {
    pub(crate) fn parse(t: &Map<String, Value>) -> anyhow::Result<Self> {
        Ok(match t.get("mode").and_then(Value::as_str).unwrap_or("") {
            "" | "auto" => Mode::Auto,
            "packet-up" => Mode::PacketUp,
            "stream-up" => Mode::StreamUp,
            "stream-one" => Mode::StreamOne,
            other => anyhow::bail!("v2ray-xhttp: unknown mode: {other}"),
        })
    }
}

impl Meta {
    pub(crate) fn resolve(t: &Map<String, Value>, mode: Mode) -> anyhow::Result<Self> {
        let s = |k: &str| match t.get(k) {
            Some(Value::String(value)) => value.trim().to_string(),
            Some(Value::Number(value)) => value.to_string(),
            _ => String::new(),
        };
        let placement = |k: &str, what: &str| -> anyhow::Result<Placement> {
            match s(k).as_str() {
                "" | "path" => Ok(Placement::Path),
                "query" => Ok(Placement::Query),
                "header" => Ok(Placement::Header),
                "cookie" => Ok(Placement::Cookie),
                other => anyhow::bail!("v2ray-xhttp: unsupported {what}: {other}"),
            }
        };
        let session_placement = placement("session_placement", "session placement")?;
        let seq_placement = placement("seq_placement", "seq placement")?;
        let uplink_raw = s("uplink_data_placement");
        let uplink_data = match uplink_raw.as_str() {
            "" | "auto" | "body" => UplinkPlacement::Body,
            "header" => UplinkPlacement::Header,
            "cookie" => UplinkPlacement::Cookie,
            other => anyhow::bail!("v2ray-xhttp: unsupported uplink data placement: {other}"),
        };
        // header/cookie payload is a packet-up-only shape (hard gate).
        if !matches!(uplink_data, UplinkPlacement::Body) && mode != Mode::PacketUp {
            anyhow::bail!(
                "v2ray-xhttp: uplink_data_placement can be {uplink_raw} only in packet-up mode"
            );
        }
        let x_placement = match s("x_padding_placement").as_str() {
            "" | "queryInHeader" => XPlacement::QueryInHeader,
            "cookie" => XPlacement::Cookie,
            "header" => XPlacement::Header,
            "query" => XPlacement::Query,
            other => anyhow::bail!("v2ray-xhttp: unsupported x padding placement: {other}"),
        };
        let x_method = match s("x_padding_method").as_str() {
            "" | "repeat-x" => PadMethod::RepeatX,
            "tokenish" => PadMethod::Tokenish,
            other => anyhow::bail!("v2ray-xhttp: unsupported x padding method: {other}"),
        };
        // Key defaults are placement-asymmetric: canonical `X-*` for headers,
        // lowercase `x_*` for query/cookie (PARAM_MAP §2).
        let session_key = match s("session_key") {
            v if !v.is_empty() => v,
            _ => match session_placement {
                Placement::Header => "X-Session".to_string(),
                _ => "x_session".to_string(),
            },
        };
        let seq_key = match s("seq_key") {
            v if !v.is_empty() => v,
            _ => match seq_placement {
                Placement::Header => "X-Seq".to_string(),
                _ => "x_seq".to_string(),
            },
        };
        let uplink_key = match s("uplink_data_key") {
            v if !v.is_empty() => v,
            _ => match uplink_data {
                UplinkPlacement::Cookie => "x_data".to_string(),
                _ => "X-Data".to_string(),
            },
        };
        let sc_max_each_post = match Range::parse(&s("sc_max_each_post_bytes"), Range(0, 0))? {
            Range(0, 0) => Range(1_000_000, 1_000_000),
            range => range,
        };
        let uplink_chunk = match s("uplink_chunk_size") {
            v if !v.is_empty() && v != "0" && v != "0-0" => Range::parse(&v, Range(3000, 4000))?,
            _ => match uplink_data {
                UplinkPlacement::Cookie => Range(2048, 3072),
                UplinkPlacement::Header => Range(3000, 4000),
                UplinkPlacement::Body => sc_max_each_post,
            },
        };
        let mut uplink_method = s("uplink_http_method").to_uppercase();
        if uplink_method.is_empty() {
            uplink_method = "POST".to_string();
        }
        http::Method::from_bytes(uplink_method.as_bytes())?;
        if uplink_method == "GET" && mode != Mode::PacketUp {
            anyhow::bail!("v2ray-xhttp: uplink_http_method GET requires packet-up mode");
        }
        Ok(Self {
            session_placement,
            session_key,
            seq_placement,
            seq_key,
            session_table: if t.contains_key("session_table") {
                s("session_table")
            } else {
                s("session_id_table")
            },
            session_len: Range::parse(
                &if t.contains_key("session_length") {
                    s("session_length")
                } else {
                    s("session_id_length")
                },
                Range(0, 0),
            )?,
            uplink_data,
            uplink_key,
            uplink_chunk,
            uplink_method,
            x_obfs: t.get("x_padding_obfs_mode").and_then(Value::as_bool) == Some(true),
            x_key: match s("x_padding_key") {
                v if !v.is_empty() => v,
                _ => "x_padding".to_string(),
            },
            x_header: match s("x_padding_header") {
                v if !v.is_empty() => v,
                _ => "X-Padding".to_string(),
            },
            x_placement,
            x_method,
            sc_max_each_post,
            sc_min_interval_ms: Range::parse(&s("sc_min_posts_interval_ms"), Range(30, 30))?,
        })
    }
}

struct TrackedStream {
    inner: AnyStream,
    _lease: Arc<Lease>,
}

impl tokio::io::AsyncRead for TrackedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Endpoint<'a> {
    tls: &'a TlsOptions,
    server: &'a str,
    port: u16,
    dial: &'a DialOptions,
}

impl Endpoint<'_> {
    async fn tcp(&self) -> io::Result<AnyStream> {
        let mut filtered;
        let mut tls = self.tls;
        if tls.alpn().iter().any(|a| a == b"h3") {
            filtered = tls.clone();
            let protocols: Vec<_> = tls
                .alpn()
                .iter()
                .filter(|a| *a != b"h3")
                .map(Vec::as_slice)
                .collect();
            filtered.set_alpn(&protocols);
            tls = &filtered;
        }
        let alpn: &[&[u8]] = &[b"h2", b"http/1.1"];
        self.dial
            .connect_stream(self.server, self.port, Some(tls), alpn)
            .await
    }
}

struct MuxUpload {
    lease: Arc<Lease>,
    reserved: bool,
    endpoint: Option<(TlsOptions, String, u16, DialOptions)>,
}

impl MuxUpload {
    async fn next(
        &mut self,
        cfg: &XhttpConfig,
        ep: Option<&Endpoint<'_>>,
    ) -> io::Result<&Arc<Lease>> {
        if !std::mem::take(&mut self.reserved) && !self.lease.take_request() {
            let owned = self
                .endpoint
                .as_ref()
                .map(|(tls, server, port, dial)| Endpoint {
                    tls,
                    server,
                    port: *port,
                    dial,
                });
            let ep = ep
                .or(owned.as_ref())
                .ok_or_else(|| io::Error::other("xhttp: no endpoint for connection renewal"))?;
            let HttpClient::Mux(lease) = cfg.tls_client(ep).await? else {
                return Err(io::Error::other(
                    "xhttp: protocol changed while renewing upload",
                ));
            };
            self.lease = lease;
        }
        Ok(&self.lease)
    }
}

struct Download {
    server: String,
    port: u16,
    tls: Option<TlsOptions>,
    dial: DialOptions,
    cfg: XhttpConfig,
}

enum HttpClient {
    H1(AnyStream),
    Mux(Arc<Lease>),
}

impl Download {
    fn parse(value: &Value) -> anyhow::Result<Self> {
        let at = "xhttp.download_settings";
        let obj = value
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: expected an object"))?;
        let (server, port) = crate::outbound::proxy::server_endpoint(obj, at)?;
        let t = obj
            .get("transport")
            .and_then(Value::as_object)
            .filter(|t| t.get("type").and_then(Value::as_str) == Some("xhttp"))
            .ok_or_else(|| anyhow::anyhow!("{at}: expected xhttp transport"))?;
        if t.contains_key("download_settings") {
            anyhow::bail!("{at}: recursive download_settings");
        }
        let tls = TlsOptions::from_outbound(obj, &server, at)?;
        Ok(Self {
            server,
            port,
            tls,
            dial: DialOptions::parse(obj)?,
            cfg: XhttpConfig::parse(t)?,
        })
    }

    async fn start(&self, conn: &mut SplitConn, upload: Option<&DialOptions>) -> io::Result<()> {
        // A separate GET endpoint must not bypass the outbound's proxy.
        let dial = upload.filter(|d| d.detour.is_some()).unwrap_or(&self.dial);
        let (scheme, host, client) = if let Some(tls) = &self.tls {
            let client = self
                .cfg
                .tls_client(&Endpoint {
                    tls,
                    server: &self.server,
                    port: self.port,
                    dial,
                })
                .await?;
            ("https", tls.server_name(), client)
        } else {
            let tcp = dial
                .connect_stream(&self.server, self.port, None, &[])
                .await?;
            ("http", self.server.as_str(), HttpClient::H1(tcp))
        };
        // Xray's download authority falls back to SNI, then the destination
        // address. The socket port is independent of the HTTP Host field.
        let authority = self.cfg.host.clone().unwrap_or_else(|| {
            if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.to_owned()
            }
        });
        let request = self.cfg.build_request(
            scheme,
            &authority,
            "GET",
            Some(&conn.session_id),
            None,
            false,
        )?;
        match client {
            HttpClient::H1(io) => conn.start_h1_download(io, request, &authority).await,
            HttpClient::Mux(lease) => conn.start_download(lease, request).await,
        }
    }
}

#[derive(Clone)]
pub(crate) struct XhttpConfig {
    host: Option<String>,
    path: String,
    mode: Mode,
    headers: Vec<(String, String)>,
    padding: Range,
    no_grpc_header: bool,
    meta: Meta,
    /// keep-alive connections shared by the upload POSTs of every dial of this
    /// transport
    pool: std::sync::Arc<super::xmux::Pool>,
    mux: Arc<mux::Pool>,
    download: Option<std::sync::Arc<Download>>,
}

impl XhttpConfig {
    pub(crate) fn parse(t: &Map<String, Value>) -> anyhow::Result<Self> {
        let mode = Mode::parse(t)?;
        let download = t
            .get("download_settings")
            .map(Download::parse)
            .transpose()?;
        if download.is_some() && mode == Mode::StreamOne {
            anyhow::bail!("xhttp: download_settings is incompatible with stream-one");
        }
        let mut path = t
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("/")
            .to_string();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        let host = t
            .get("host")
            .and_then(Value::as_str)
            .filter(|h| !h.is_empty())
            .map(str::to_string);
        let mut headers = Vec::new();
        if let Some(Value::Object(map)) = t.get("headers") {
            for (k, v) in map {
                let v = v.as_str().ok_or_else(|| {
                    anyhow::anyhow!("v2ray-xhttp: transport header {k:?} must be a string")
                })?;
                headers.push((k.clone(), v.to_string()));
            }
        }
        let xmux = super::xmux::XmuxConfig::parse(t.get("xmux"), "v2ray-xhttp.xmux")?;
        Ok(Self {
            host,
            path,
            mode,
            headers,
            padding: Range::field(t, "x_padding_bytes", Range(100, 1000))?,
            no_grpc_header: t.get("no_grpc_header").and_then(Value::as_bool) == Some(true),
            meta: Meta::resolve(t, mode)?,
            pool: super::xmux::Pool::new(xmux),
            mux: Arc::new(mux::Pool::new(xmux)),
            download: download.map(std::sync::Arc::new),
        })
    }
}

pub(crate) enum MuxConnect {
    Stream(AnyStream),
    Fallback(AnyStream),
    Skip,
}

impl XhttpConfig {
    fn authority_for(&self, sni: &str, server: &str, port: u16) -> String {
        if let Some(host) = &self.host {
            return host.clone();
        }
        if !sni.is_empty() && sni != server {
            return sni.to_string();
        }
        if server.contains(':') && !server.starts_with('[') {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        }
    }

    async fn open_session(
        &self,
        lease: Arc<Lease>,
        endpoint: Option<&Endpoint<'_>>,
        scheme: &str,
        authority: &str,
        mode: Mode,
    ) -> io::Result<AnyStream> {
        // The common REALITY stream-one path needs no split session or tasks.
        if mode == Mode::StreamOne
            && let Sender::H2(sender) = lease.sender()
        {
            let request = self.build_request(
                scheme,
                authority,
                &self.meta.uplink_method,
                None,
                None,
                true,
            )?;
            let mut client = sender.clone().ready().await.map_err(io::Error::other)?;
            let (response, send) = client
                .send_request(request, false)
                .map_err(io::Error::other)?;
            let inner = Box::new(super::h2io::H2Io {
                h2: super::h2io::H2Stream::shared(response, send),
            });
            return Ok(Box::new(TrackedStream {
                inner,
                _lease: lease,
            }));
        }
        let mut this = SplitConn::new(self);
        if mode != Mode::StreamOne {
            if let Some(download) = &self.download {
                download
                    .start(&mut this, endpoint.map(|ep| ep.dial))
                    .await?;
            } else {
                let request = self.build_request(
                    scheme,
                    authority,
                    "GET",
                    Some(&this.session_id),
                    None,
                    false,
                )?;
                this.start_download(lease.clone(), request).await?;
            }
        }

        // Checkout already reserved the first request. With a shared address
        // the GET consumed it. Subsequent POSTs need their own request slots.
        let mut upload = MuxUpload {
            lease,
            reserved: self.download.is_some() || mode == Mode::StreamOne,
            endpoint: endpoint.filter(|_| mode == Mode::PacketUp).map(|ep| {
                (
                    ep.tls.clone(),
                    ep.server.to_owned(),
                    ep.port,
                    ep.dial.clone(),
                )
            }),
        };
        if mode == Mode::PacketUp {
            this.start_packets(self, scheme, authority, Upload::Mux(Box::new(upload)));
        } else {
            let session = (mode != Mode::StreamOne).then_some(this.session_id.as_str());
            let request = self.build_request(
                scheme,
                authority,
                &self.meta.uplink_method,
                session,
                None,
                true,
            )?;
            let lease = upload.next(self, endpoint).await?;
            let failure = Failure::default();
            let io: Box<dyn AsyncWrite + Send + Unpin> = match lease.sender() {
                Sender::H2(sender) => {
                    let mut client = sender.clone().ready().await.map_err(io::Error::other)?;
                    let (response, send) = client
                        .send_request(request, false)
                        .map_err(io::Error::other)?;
                    this.spawn_h2_upload_ack(response, failure.clone());
                    Box::new(super::h2io::H2Io {
                        h2: super::h2io::H2Stream::upload_only(send),
                    })
                }
                Sender::H3(client) => {
                    let (writer, recv) = client.stream(request).await?;
                    if mode == Mode::StreamOne {
                        this.spawn_h3_download_stream(recv, lease.clone());
                    } else {
                        let error = failure.clone();
                        this.ack_task = Some(tokio::spawn(async move {
                            if let Err(e) = h3::response(recv, None).await {
                                error.set(e);
                            }
                        }));
                    }
                    Box::new(writer)
                }
            };
            this.up = Up::Stream(Box::new(StreamUp {
                io,
                failure,
                _lease: Some(lease.clone()),
            }));
        }
        Ok(Box::new(XhttpConn {
            split: Box::new(this),
        }))
    }

    pub(crate) async fn connect_mux(
        &self,
        tls: Option<&TlsOptions>,
        server: &str,
        port: u16,
        dial: &DialOptions,
    ) -> io::Result<MuxConnect> {
        let Some(tls) = tls else {
            return Ok(MuxConnect::Skip);
        };
        if self.h1_only(Some(tls)) {
            return Ok(MuxConnect::Skip);
        }
        let mode = self.resolved_mode(tls.reality().is_some());
        let authority = self.authority_for(tls.server_name(), server, port);
        let endpoint = Endpoint {
            tls,
            server,
            port,
            dial,
        };
        match self.tls_client(&endpoint).await? {
            HttpClient::H1(stream) => Ok(MuxConnect::Fallback(stream)),
            HttpClient::Mux(lease) => {
                let result = self
                    .open_session(lease.clone(), Some(&endpoint), "https", &authority, mode)
                    .await;
                if result.is_err() {
                    lease.retire();
                }
                result.map(MuxConnect::Stream)
            }
        }
    }

    // Both endpoints negotiate independently, with their own connection pools.
    async fn tls_client(&self, ep: &Endpoint<'_>) -> io::Result<HttpClient> {
        loop {
            let checkout = self.mux.acquire().await;
            let lease = match checkout {
                Checkout::Reuse(lease) => lease,
                Checkout::Dial(_slot) => {
                    let sender = if ep.tls.alpn().len() == 1 && ep.tls.alpn()[0] == b"h3" {
                        Sender::H3(
                            h3::Client::dial(
                                ep.tls,
                                ep.server,
                                ep.port,
                                ep.dial,
                                self.mux.keep_alive(10),
                            )
                            .await?,
                        )
                    } else {
                        let stream = ep.tcp().await?;
                        let negotiated = crate::inbound::stream_alpn(&stream);
                        // Xray's REALITY server can speak H2 without a negotiated ALPN.
                        if negotiated != Some(b"h2")
                            && (ep.tls.reality().is_none() || negotiated == Some(b"http/1.1"))
                        {
                            return Ok(HttpClient::H1(stream));
                        }
                        self.mux.h2(stream).await?
                    };
                    return Ok(HttpClient::Mux(self.mux.insert(sender)));
                }
            };
            if let Sender::H2(sender) = lease.sender()
                && sender.clone().ready().await.is_err()
            {
                lease.retire();
                continue;
            }
            return Ok(HttpClient::Mux(lease));
        }
    }

    fn resolved_mode(&self, has_reality: bool) -> Mode {
        match self.mode {
            Mode::Auto if self.download.is_some() && has_reality => Mode::StreamUp,
            Mode::Auto if has_reality => Mode::StreamOne,
            Mode::Auto => Mode::PacketUp,
            other => other,
        }
    }

    /// True when the transport must run its HTTP/1.1 request paths: plaintext
    /// HTTP, or TLS with `alpn` explicitly pinned to `["http/1.1"]`.
    pub(crate) fn h1_only(&self, tls: Option<&crate::tls_client::TlsOptions>) -> bool {
        let Some(tls) = tls else {
            return true;
        };
        tls.alpn().len() == 1 && tls.alpn()[0].as_slice() == b"http/1.1"
    }
}

/// One xhttp tunnel: a download source and an upload sink. Over HTTP/1.1 those
/// are two connections, not two streams on one.
pub(crate) struct XhttpConn {
    split: Box<SplitConn>,
}

pub(crate) async fn connect(
    stream: AnyStream,
    tls: Option<&TlsOptions>,
    server: &str,
    port: u16,
    cfg: &XhttpConfig,
    dialer: std::sync::Arc<Dialer>,
    dial: &DialOptions,
) -> io::Result<AnyStream> {
    let secure = tls.is_some();
    let has_reality = tls.and_then(TlsOptions::reality).is_some();
    let negotiated = crate::inbound::stream_alpn(&stream);
    let is_h2 = negotiated == Some(b"h2") || (has_reality && negotiated != Some(b"http/1.1"));
    let authority = cfg.authority_for("", server, port);
    let scheme = if secure { "https" } else { "http" };
    let mode = cfg.resolved_mode(has_reality);
    crate::logging::debug(format_args!(
        "xhttp: connect {server}:{port} secure={secure} is_h2={is_h2} mode={mode:?}"
    ));

    if is_h2 {
        let sender = cfg.mux.h2(stream).await?;
        let endpoint = tls.map(|tls| Endpoint {
            tls,
            server,
            port,
            dial,
        });
        return cfg
            .open_session(
                cfg.mux.insert(sender),
                endpoint.as_ref(),
                scheme,
                &authority,
                mode,
            )
            .await;
    }

    let mut this = SplitConn::new(cfg);

    // stream-one is one bidirectional request on one connection: the body goes
    // up and the response comes back down it, so there is no separate download.
    if mode == Mode::StreamOne {
        let request = cfg.build_request(
            scheme,
            &authority,
            &cfg.meta.uplink_method,
            None,
            None,
            true,
        )?;
        let (io, resp) = h1io::Stream::start(stream, &request, &authority).await?;
        let failure = Failure::default();
        this.up = Up::Stream(Box::new(StreamUp {
            io: Box::new(io),
            _lease: None,
            failure: failure.clone(),
        }));
        this.spawn_upload_download(resp, failure);
        return Ok(Box::new(XhttpConn {
            split: Box::new(this),
        }));
    }

    // With a separate GET endpoint the already connected socket belongs to
    // the first upload. Without one it carries the long-lived HTTP/1.1 GET.
    let initial = if let Some(download) = &cfg.download {
        download.start(&mut this, Some(dial)).await?;
        Some(stream)
    } else {
        let request = cfg.build_request(
            scheme,
            &authority,
            "GET",
            Some(&this.session_id),
            None,
            false,
        )?;
        this.start_h1_download(stream, request, &authority).await?;
        None
    };

    match mode {
        Mode::StreamUp => {
            let request = cfg.build_request(
                scheme,
                &authority,
                &cfg.meta.uplink_method,
                Some(&this.session_id),
                None,
                true,
            )?;
            let io = match initial {
                Some(io) => io,
                None => (dialer)().await?,
            };
            let (io, resp) = h1io::Stream::start(io, &request, &authority).await?;
            let failure = Failure::default();
            this.up = Up::Stream(Box::new(StreamUp {
                io: Box::new(io),
                _lease: None,
                failure: failure.clone(),
            }));
            // the upload's own response carries nothing back: it only says
            // whether the server took the request
            this.spawn_upload_ack(resp, failure);
        }
        _ => this.start_packets(cfg, scheme, &authority, Upload::H1 { dialer, initial }),
    }
    Ok(Box::new(XhttpConn {
        split: Box::new(this),
    }))
}

/// What an upload request's response said, once the task behind it has seen it.
///
/// The error lives behind a lock rather than in the write path because it
/// arrives on somebody else's task: a refused upload POST shows up as the next
/// `poll_write` failing, not as the write that was already in flight.
#[derive(Clone, Default)]
struct Failure(std::sync::Arc<std::sync::Mutex<Option<io::Error>>>);

impl Failure {
    fn set(&self, e: io::Error) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(e);
        }
    }

    fn take(&self) -> Option<io::Error> {
        self.0.lock().ok().and_then(|mut slot| slot.take())
    }
}

struct StreamUp {
    io: Box<dyn AsyncWrite + Send + Unpin>,
    failure: Failure,
    _lease: Option<Arc<Lease>>,
}

enum Upload {
    H1 {
        dialer: Arc<Dialer>,
        initial: Option<AnyStream>,
    },
    Mux(Box<MuxUpload>),
}

struct PostWriter {
    cfg: XhttpConfig,
    scheme: String,
    authority: String,
    session_id: String,
    seq: u64,
    upload: Upload,
}

impl PostWriter {
    /// Send one upload chunk as an HTTP/2 request stream over the pooled H2 connection.
    async fn send_packet_h2(
        client: h2::client::SendRequest<Bytes>,
        req: http::Request<()>,
        payload: Bytes,
    ) -> io::Result<()> {
        let mut client = client
            .ready()
            .await
            .map_err(|e| io::Error::other(format!("xhttp: h2 post ready: {e}")))?;
        let end_of_stream = payload.is_empty();
        let (response, mut send) = client
            .send_request(req, end_of_stream)
            .map_err(|e| io::Error::other(format!("xhttp: h2 post send_request: {e}")))?;
        if !end_of_stream {
            let mut data = payload;
            while !data.is_empty() {
                let rem = data.len();
                send.reserve_capacity(rem);
                let cap = std::future::poll_fn(|cx| send.poll_capacity(cx))
                    .await
                    .ok_or_else(|| io::Error::other("xhttp: h2 post stream closed"))?
                    .map_err(|e| io::Error::other(format!("xhttp: h2 post capacity: {e}")))?;
                if cap == 0 {
                    continue;
                }
                let n = cap.min(rem);
                let chunk = data.split_to(n);
                let eos = data.is_empty();
                send.send_data(chunk, eos)
                    .map_err(|e| io::Error::other(format!("xhttp: h2 post send_data: {e}")))?;
            }
        }
        let resp = response
            .await
            .map_err(|e| io::Error::other(format!("xhttp: h2 post response: {e}")))?;
        if resp.status().as_u16() != 200 {
            return Err(io::Error::other(format!(
                "xhttp: h2 post status: {}",
                resp.status()
            )));
        }
        let mut body = resp.into_body();
        while let Some(chunk) = body.data().await {
            let bytes = chunk.map_err(|e| io::Error::other(format!("xhttp: h2 post body: {e}")))?;
            let _ = body.flow_control().release_capacity(bytes.len());
        }
        Ok(())
    }

    /// Send one upload chunk as a single sequenced POST (reference
    /// `packetConn.sendPacket`).
    async fn send_packet(&mut self, chunk: &[u8]) -> io::Result<()> {
        let seq = self.seq;
        self.seq += 1;
        // One line per packet-up POST: which sequence number went out and how much
        // of the caller's stream it carried. XHTTP turns every write into a packet,
        // so this is the only place that can say whether what left matches what was
        // handed in -- and a server that reads one buffer and parses the request out
        // of it is very sensitive to a head arriving twice.
        crate::logging::debug(format_args!(
            "xhttp POST seq={seq} session={} bytes={} placement={:?}",
            self.session_id,
            chunk.len(),
            self.cfg.meta.uplink_data
        ));
        let payload = match self.cfg.meta.uplink_data {
            UplinkPlacement::Body => Some(Bytes::copy_from_slice(chunk)),
            UplinkPlacement::Header | UplinkPlacement::Cookie => None,
        };
        let mut req = self.cfg.build_request(
            &self.scheme,
            &self.authority,
            &self.cfg.meta.uplink_method,
            Some(&self.session_id),
            Some(&seq.to_string()),
            payload.is_some(),
        )?;
        if payload.is_none() {
            let meta = &self.cfg.meta;
            let encoded = base64_url(chunk);
            let mut cookies = String::new();
            let size = meta.uplink_chunk.rand().max(64) as usize;
            for (i, piece) in encoded.as_bytes().chunks(size).enumerate() {
                if meta.uplink_data == UplinkPlacement::Cookie {
                    use std::fmt::Write;
                    if !cookies.is_empty() {
                        cookies.push_str("; ");
                    }
                    write!(
                        cookies,
                        "{}_{i}={}",
                        meta.uplink_key,
                        std::str::from_utf8(piece).unwrap()
                    )
                    .unwrap();
                } else {
                    let name = http::HeaderName::try_from(format!("{}-{i}", meta.uplink_key))
                        .map_err(io::Error::other)?;
                    req.headers_mut()
                        .insert(name, http::HeaderValue::from_bytes(piece).unwrap());
                }
            }
            if !cookies.is_empty() {
                req.headers_mut().append(
                    http::header::COOKIE,
                    cookies.parse().map_err(io::Error::other)?,
                );
            }
        }
        let payload = payload.unwrap_or_default();

        if let Upload::Mux(upload) = &mut self.upload {
            let lease = upload.next(&self.cfg, None).await?;
            return match lease.sender() {
                Sender::H2(client) => Self::send_packet_h2(client.clone(), req, payload).await,
                Sender::H3(client) => client.packet(req, payload).await,
            };
        }

        let Upload::H1 { initial, dialer } = &mut self.upload else {
            unreachable!()
        };
        let pool = &self.cfg.pool;
        let (mut client, reused) = if let Some(io) = initial.take() {
            (pool.fresh(io), false)
        } else if let Some(client) = pool.acquire() {
            (client, true)
        } else {
            (pool.fresh(dialer().await?), false)
        };
        let (head, mut body) = match Self::post(client.io, &req, &self.authority, &payload).await {
            Err(_) if reused => {
                // A server can close an idle HTTP/1.1 connection at any time.
                client = pool.fresh(dialer().await?);
                Self::post(client.io, &req, &self.authority, &payload).await?
            }
            result => result?,
        };
        h1io::expect_ok(&head, "upload")?;
        body.drain().await?;
        if let Some(io) = body.into_inner() {
            client.io = io;
            pool.release(client);
        }
        Ok(())
    }

    /// One `Content-Length` POST plus its response head, over one connection.
    /// The connection comes back inside the body, and only out of it once the
    /// body has been drained.
    async fn post(
        io: AnyStream,
        request: &http::Request<()>,
        authority: &str,
        payload: &[u8],
    ) -> io::Result<(h1io::Head, h1io::Body)> {
        let mut io = io;
        let (head, pending) = h1io::send(&mut io, request, authority, payload, false)
            .await
            .map_err(|e| io::Error::other(format!("xhttp: send packet: {e}")))?;
        let body = h1io::Body::new(io, &head, pending);
        Ok((head, body))
    }
}

struct SplitConn {
    pending: Bytes,
    dl: mpsc::Receiver<io::Result<Bytes>>,
    dl_task: Option<JoinHandle<()>>,
    ack_task: Option<tokio::task::JoinHandle<()>>,
    up: Up,
    session_id: String,
}

/// One packet-up upload stream: pipe into background upload worker.
struct PacketsUp {
    io: tokio::io::DuplexStream,
    failure: Failure,
    bytes_written: std::sync::Arc<AtomicU64>,
    bytes_flushed: std::sync::Arc<AtomicU64>,
    flush_notify: std::sync::Arc<tokio::sync::Notify>,
    flush_wait: Option<Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    task: tokio::task::JoinHandle<()>,
}

enum Up {
    Stream(Box<StreamUp>),
    Packets(Box<PacketsUp>),
    None,
}

impl SplitConn {
    fn new(cfg: &XhttpConfig) -> Self {
        let session_id = new_session_id(&cfg.meta);
        let (_, dl) = mpsc::channel(4);
        Self {
            pending: Bytes::new(),
            dl,
            dl_task: None,
            ack_task: None,
            up: Up::None,
            session_id,
        }
    }

    async fn start_h1_download(
        &mut self,
        mut io: AnyStream,
        request: http::Request<()>,
        authority: &str,
    ) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(256);
        h1io::write_head(&mut bytes, &request, authority, h1io::Framing::None, true);
        io.write_all(&bytes).await?;
        io.flush().await?;
        self.spawn_download_stream(io);
        Ok(())
    }

    async fn start_download(
        &mut self,
        lease: Arc<Lease>,
        request: http::Request<()>,
    ) -> io::Result<()> {
        match lease.sender() {
            Sender::H2(send) => {
                let mut sender = send.clone().ready().await.map_err(io::Error::other)?;
                let (response, _) = sender
                    .send_request(request, true)
                    .map_err(io::Error::other)?;
                self.spawn_h2_download_stream(response, lease);
            }
            Sender::H3(client) => {
                let recv = client.download(request).await?;
                self.spawn_h3_download_stream(recv, lease);
            }
        }
        Ok(())
    }

    fn spawn_h3_download_stream(&mut self, recv: h3::Recv, lease: Arc<Lease>) {
        let (tx, rx) = mpsc::channel(16);
        self.dl = rx;
        self.dl_task = Some(tokio::spawn(async move {
            let _lease = lease;
            if let Err(e) = h3::response(recv, Some(&tx)).await {
                let _ = tx.send(Err(e)).await;
            }
        }));
    }

    fn start_packets(&mut self, cfg: &XhttpConfig, scheme: &str, authority: &str, upload: Upload) {
        let (client_write, worker_read) = tokio::io::duplex(128 * 1024);
        let failure = Failure::default();
        let writer = PostWriter {
            cfg: cfg.clone(),
            scheme: scheme.to_string(),
            authority: authority.to_string(),
            session_id: self.session_id.clone(),
            seq: 0,
            upload,
        };
        let bytes_written = Arc::new(AtomicU64::new(0));
        let bytes_flushed = Arc::new(AtomicU64::new(0));
        let flush_notify = Arc::new(tokio::sync::Notify::new());
        let task = tokio::spawn(packet_upload_worker(
            worker_read,
            writer,
            failure.clone(),
            bytes_flushed.clone(),
            flush_notify.clone(),
        ));
        self.up = Up::Packets(Box::new(PacketsUp {
            io: client_write,
            failure,
            bytes_written,
            bytes_flushed,
            flush_notify,
            flush_wait: None,
            task,
        }));
    }

    /// Feed the download channel from the GET connection without blocking initial dial.
    fn spawn_download_stream(&mut self, mut io: AnyStream) {
        let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(16);
        self.dl = rx;
        self.dl_task = Some(tokio::spawn(async move {
            let (head, pending) = match h1io::read_head(&mut io).await {
                Ok(res) => res,
                Err(e) => {
                    let _ = tx
                        .send(Err(io::Error::other(format!("xhttp: download head: {e}"))))
                        .await;
                    return;
                }
            };
            if let Err(e) = h1io::expect_ok(&head, "download") {
                let _ = tx.send(Err(e)).await;
                return;
            }
            pump(h1io::Body::new(io, &head, pending), tx).await;
        }));
    }

    /// Feed the download channel from an HTTP/2 GET stream without blocking initial dial.
    fn spawn_h2_download_stream(
        &mut self,
        response: h2::client::ResponseFuture,
        guard: Arc<Lease>,
    ) {
        let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(16);
        self.dl = rx;
        self.dl_task = Some(tokio::spawn(async move {
            let _guard = guard;
            let resp = match response.await {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx
                        .send(Err(io::Error::other(format!(
                            "xhttp: h2 download response: {e}"
                        ))))
                        .await;
                    return;
                }
            };
            if resp.status().as_u16() != 200 {
                let _ = tx
                    .send(Err(io::Error::other(format!(
                        "xhttp: h2 download status: {}",
                        resp.status()
                    ))))
                    .await;
                return;
            }
            let mut body = resp.into_body();
            while let Some(chunk) = body.data().await {
                match chunk {
                    Ok(bytes) => {
                        let len = bytes.len();
                        let _ = body.flow_control().release_capacity(len);
                        if !bytes.is_empty() && tx.send(Ok(bytes)).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Err(io::Error::other(format!(
                                "xhttp: h2 download body: {e}"
                            ))))
                            .await;
                        return;
                    }
                }
            }
        }));
    }

    /// The upload request's response when it *is* the download stream, which is
    /// what stream-one does: one request, body up and body down.
    fn spawn_upload_download(
        &mut self,
        task: JoinHandle<io::Result<h1io::Body>>,
        failure: Failure,
    ) {
        let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(4);
        self.dl = rx;
        self.dl_task = Some(tokio::spawn(async move {
            match task.await {
                Ok(Ok(body)) => pump(body, tx).await,
                Ok(Err(e)) => {
                    failure.set(e);
                    let _ = tx.send(Err(failure.take().expect("just set"))).await;
                }
                Err(e) => {
                    let e = io::Error::other(format!("xhttp: upload: {e}"));
                    failure.set(io::Error::other(e.to_string()));
                    let _ = tx.send(Err(e)).await;
                }
            }
        }));
    }

    /// The upload request's response when nothing comes back through it, which
    /// is stream-up: the download has a connection of its own, so this response
    /// only says whether the server took the request. Drain it and keep a
    /// failure for the next write.
    fn spawn_upload_ack(&mut self, task: JoinHandle<io::Result<h1io::Body>>, failure: Failure) {
        if let Some(old) = self.ack_task.take() {
            old.abort();
        }
        self.ack_task = Some(tokio::spawn(async move {
            let mut body = match task.await {
                Ok(Ok(body)) => body,
                Ok(Err(e)) => {
                    failure.set(e);
                    return;
                }
                Err(e) => {
                    failure.set(io::Error::other(format!("xhttp: upload: {e}")));
                    return;
                }
            };
            if let Err(e) = body.drain().await {
                failure.set(e);
            }
        }));
    }

    /// Watch an HTTP/2 `stream-up` upload stream's response status and drain its body.
    fn spawn_h2_upload_ack(&mut self, response: h2::client::ResponseFuture, failure: Failure) {
        if let Some(old) = self.ack_task.take() {
            old.abort();
        }
        self.ack_task = Some(tokio::spawn(async move {
            let resp = match response.await {
                Ok(r) => r,
                Err(e) => {
                    failure.set(io::Error::other(format!("xhttp: h2 upload: {e}")));
                    return;
                }
            };
            if resp.status().as_u16() != 200 {
                failure.set(io::Error::other(format!(
                    "xhttp: h2 upload status: {}",
                    resp.status()
                )));
                return;
            }
            let mut body = resp.into_body();
            while let Some(chunk) = body.data().await {
                match chunk {
                    Ok(bytes) => {
                        let _ = body.flow_control().release_capacity(bytes.len());
                    }
                    Err(e) => {
                        failure.set(io::Error::other(format!("xhttp: h2 upload body: {e}")));
                        return;
                    }
                }
            }
        }));
    }
}

/// Read a response body into the download channel. Channel close is EOF.
async fn pump(mut body: h1io::Body, tx: mpsc::Sender<io::Result<Bytes>>) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match body.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let _ = tx.send(Err(e)).await;
                return;
            }
        };
        if tx
            .send(Ok(Bytes::copy_from_slice(&buf[..n])))
            .await
            .is_err()
        {
            return;
        }
    }
}

impl AsyncRead for XhttpConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let split = &mut *self.split;
        loop {
            if !split.pending.is_empty() {
                let n = out.remaining().min(split.pending.len());
                out.put_slice(&split.pending[..n]);
                let _ = split.pending.split_to(n);
                return Poll::Ready(Ok(()));
            }
            match ready!(split.dl.poll_recv(cx)) {
                Some(Ok(chunk)) => split.pending = chunk,
                Some(Err(e)) => return Poll::Ready(Err(e)),
                None => return Poll::Ready(Ok(())), // EOF
            }
        }
    }
}

impl AsyncWrite for XhttpConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let split = &mut *self.split;
        match &mut split.up {
            Up::Stream(state) => {
                // a refused upload POST is reported here, not on the write that
                // was already in flight when the answer came back
                if let Some(e) = state.failure.take() {
                    return Poll::Ready(Err(e));
                }
                Pin::new(&mut state.io).poll_write(cx, buf)
            }
            Up::Packets(state) => {
                if let Some(e) = state.failure.take() {
                    return Poll::Ready(Err(e));
                }
                let res = Pin::new(&mut state.io).poll_write(cx, buf);
                if let Poll::Ready(Ok(n)) = &res {
                    state
                        .bytes_written
                        .fetch_add(*n as u64, std::sync::atomic::Ordering::Relaxed);
                }
                res
            }
            Up::None => Poll::Ready(Err(io::Error::other("xhttp: no upload stream"))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let split = &mut *self.split;
        match &mut split.up {
            Up::Stream(state) => Pin::new(&mut state.io).poll_flush(cx),
            Up::Packets(state) => {
                if let Some(e) = state.failure.take() {
                    return Poll::Ready(Err(e));
                }
                let written = state
                    .bytes_written
                    .load(std::sync::atomic::Ordering::Relaxed);
                let flushed = state
                    .bytes_flushed
                    .load(std::sync::atomic::Ordering::Relaxed);
                if flushed >= written {
                    state.flush_wait = None;
                    return Pin::new(&mut state.io).poll_flush(cx);
                }
                if state.flush_wait.is_none() {
                    let notify = std::sync::Arc::clone(&state.flush_notify);
                    state.flush_wait = Some(Box::pin(async move {
                        notify.notified().await;
                    }));
                }
                if let Some(fut) = &mut state.flush_wait {
                    match fut.as_mut().poll(cx) {
                        Poll::Ready(()) => {
                            state.flush_wait = None;
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                        Poll::Pending => Poll::Pending,
                    }
                } else {
                    Poll::Pending
                }
            }
            Up::None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.split.up, Up::Packets(_)) {
            ready!(self.as_mut().poll_flush(cx))?;
        }
        let split = &mut *self.split;
        match &mut split.up {
            Up::Stream(state) => {
                ready!(Pin::new(&mut state.io).poll_shutdown(cx))?;
            }
            Up::Packets(state) => {
                ready!(Pin::new(&mut state.io).poll_shutdown(cx))?;
            }
            Up::None => {}
        }
        if let Some(ack) = split.ack_task.take() {
            ack.abort();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for SplitConn {
    fn drop(&mut self) {
        if let Some(download) = self.dl_task.take() {
            download.abort();
        }
        if let Some(ack) = self.ack_task.take() {
            ack.abort();
        }
        if let Up::Packets(state) = &mut self.up {
            state.task.abort();
        }
    }
}

/// Background worker reading from the write pipe and uploading sequential POST packets.
async fn packet_upload_worker(
    mut reader: tokio::io::DuplexStream,
    mut writer: PostWriter,
    failure: Failure,
    bytes_flushed: std::sync::Arc<AtomicU64>,
    flush_notify: std::sync::Arc<tokio::sync::Notify>,
) {
    let max_each = writer.cfg.meta.sc_max_each_post.rand().max(1) as usize;
    let min_interval = std::time::Duration::from_millis(writer.cfg.meta.sc_min_interval_ms.rand());
    // The write pipe holds 128 KiB. Header uploads also need room for
    // base64 expansion, request metadata and padding.
    let max_each = match writer.cfg.meta.uplink_data {
        UplinkPlacement::Body => max_each.min(128 * 1024),
        _ => max_each.min(4096),
    };
    let mut buf = vec![0u8; max_each];
    let mut last_post: Option<std::time::Instant> = None;

    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                failure.set(e);
                break;
            }
        };

        if let Some(last) = last_post
            && min_interval > std::time::Duration::ZERO
        {
            let elapsed = std::time::Instant::now().saturating_duration_since(last);
            if elapsed < min_interval {
                tokio::time::sleep(min_interval - elapsed).await;
            }
        }
        last_post = Some(std::time::Instant::now());

        if let Err(e) = writer.send_packet(&buf[..n]).await {
            crate::logging::debug(format_args!("xhttp packet upload failed: {e}"));
            failure.set(e);
            break;
        }

        bytes_flushed.fetch_add(n as u64, std::sync::atomic::Ordering::Release);
        flush_notify.notify_one();
    }
    flush_notify.notify_one();
}

impl XhttpConfig {
    /// Construct one xhttp request: placement engine (session/seq) first,
    /// then X-Padding (reference `newRequest` → `applyMeta` → `applyXPadding`).
    fn build_request(
        &self,
        scheme: &str,
        authority: &str,
        method: &str,
        session: Option<&str>,
        seq: Option<&str>,
        has_body: bool,
    ) -> io::Result<http::Request<()>> {
        let (base, fixed_query) = self.path.split_once('?').unwrap_or((&self.path, ""));
        let mut path = base.to_owned();
        if !path.ends_with('/') {
            path.push('/');
        }
        let mut query: Vec<(String, String)> = Vec::new();
        let mut extra_headers: Vec<(String, String)> = Vec::new();

        let m = &self.meta;
        // stream-one targets the bare path (no session id segment).
        if let Some(sid) = session {
            match m.session_placement {
                Placement::Path => path.push_str(sid),
                Placement::Query => query.push((m.session_key.clone(), sid.to_string())),
                Placement::Header => extra_headers.push((m.session_key.clone(), sid.to_string())),
                Placement::Cookie => {
                    extra_headers.push(("cookie".to_string(), format!("{}={}", m.session_key, sid)))
                }
            }
        }
        if let Some(seq) = seq {
            match m.seq_placement {
                Placement::Path => {
                    if !path.ends_with('/') {
                        path.push('/');
                    }
                    path.push_str(seq);
                }
                Placement::Query => query.push((m.seq_key.clone(), seq.to_string())),
                Placement::Header => extra_headers.push((m.seq_key.clone(), seq.to_string())),
                Placement::Cookie => {
                    extra_headers.push(("cookie".to_string(), format!("{}={}", m.seq_key, seq)))
                }
            }
        }

        // X-Padding.
        let pad = self.gen_padding();
        if m.x_obfs {
            match m.x_placement {
                XPlacement::Header => extra_headers.push((m.x_header.clone(), pad.clone())),
                XPlacement::Query => query.push((m.x_key.clone(), pad.clone())),
                XPlacement::Cookie => {
                    extra_headers.push(("cookie".to_string(), format!("{}={}", m.x_key, pad)))
                }
                XPlacement::QueryInHeader => extra_headers.push((
                    m.x_header.clone(),
                    format!("{scheme}://{authority}{path}?{}={pad}", m.x_key),
                )),
            }
        } else if !pad.is_empty() {
            // Legacy Xray: padding as ?x_padding= inside a Referer header. The
            // filler is a literal '0' rather than the configured method's
            // characters, because the server validates the *length* and the byte
            // is free -- and the reference is explicit that this exact default is
            // the one that has been live-verified against Xray. A zero length
            // sends no header at all, which is also what the reference does.
            extra_headers.push((
                "referer".to_string(),
                format!(
                    "{scheme}://{authority}{path}?x_padding={}",
                    "0".repeat(pad.len())
                ),
            ));
        }

        let mut uri = format!("{scheme}://{authority}{path}");
        if !fixed_query.is_empty() {
            uri.push('?');
            uri.push_str(fixed_query);
        }
        if !query.is_empty() {
            uri.push(if fixed_query.is_empty() { '?' } else { '&' });
            let parts: Vec<String> = query.iter().map(|(k, v)| format!("{k}={v}")).collect();
            uri.push_str(&parts.join("&"));
        }

        let mut builder = http::Request::builder().method(method).uri(uri);
        for (name, value) in &self.headers {
            if HOP_BY_HOP.contains(&name.to_ascii_lowercase().as_str()) {
                continue;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
        for (name, value) in extra_headers {
            builder = builder.header(name.as_str(), value);
        }
        // A streamed body (stream-one, stream-up) announces itself as gRPC by
        // default — reference `applyGRPCHeader` — and reverse proxies key
        // response streaming on that. A packet-up upload is not a stream: the
        // reference sends a plain `application/octet-stream` there, which is what
        // its HTTP client puts on a body it is given, so that is what goes on the
        // wire. Announcing gRPC on a per-packet upload is a claim nobody made.
        if has_body && !self.no_grpc_header {
            let content_type = if seq.is_some() || self.mode == Mode::PacketUp {
                "application/octet-stream"
            } else {
                "application/grpc"
            };
            builder = builder.header("content-type", content_type);
        }
        builder
            .body(())
            .map_err(|e| io::Error::other(format!("xhttp: build request: {e}")))
    }

    fn gen_padding(&self) -> String {
        let target = self.padding.rand() as usize;
        match self.meta.x_method {
            PadMethod::RepeatX => "X".repeat(target),
            PadMethod::Tokenish => tokenish(target),
        }
    }
}

/// Random dashed-UUID session id (default), or `session_table` /
/// `session_length` drawn characters (reference `newSessionID`).
fn new_session_id(meta: &Meta) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    if meta.session_table.is_empty() || meta.session_len.0 == 0 {
        let mut b = [0u8; 16];
        let _ = crate::outbound::shadowsocks::crypto::random_bytes(&mut b);
        let mut h = String::with_capacity(36);
        for (i, v) in b.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                h.push('-');
            }
            h.push(HEX[(v >> 4) as usize] as char);
            h.push(HEX[(v & 0x0f) as usize] as char);
        }
        return h;
    }
    let table: Vec<char> = core_config::xhttp_session_table(&meta.session_table)
        .chars()
        .collect();
    let len = meta.session_len.rand() as usize;
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 8];
    for _ in 0..len {
        let _ = crate::outbound::shadowsocks::crypto::random_bytes(&mut buf);
        out.push(table[u64::from_le_bytes(buf) as usize % table.len()]);
    }
    out
}

pub(crate) const HUF_BITS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

/// HPACK-Huffman-encoded byte length of `s` (RFC 7541 Appendix B).
pub(crate) fn huffman_len(s: &str) -> usize {
    let bits: usize = s.bytes().map(|b| HUF_BITS[b as usize] as usize).sum();
    bits.div_ceil(8)
}

/// base62 token whose HPACK-Huffman-encoded length lands within ±2 of
/// `target` (reference `GenerateTokenishPaddingBase62`): random base62 of
/// roughly the right raw length, then filler `X`/`Z` (8-bit Huffman codes,
/// stable length) tune the encoded size in, bounded by 150 iterations.
pub(crate) fn tokenish(target: usize) -> String {
    const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let rng_byte = || -> u8 {
        let mut b = [0u8; 1];
        let _ = crate::outbound::shadowsocks::crypto::random_bytes(&mut b);
        b[0]
    };
    // base62 chars are ~0.8 huffman bytes of entropy each on average.
    let len = target.div_ceil(4) * 5;
    let mut out: String = (0..len)
        .map(|_| BASE62[rng_byte() as usize % 62] as char)
        .collect();
    for _ in 0..150 {
        let enc = huffman_len(&out);
        if enc.abs_diff(target) <= 2 {
            return out;
        }
        if enc < target.saturating_sub(2) {
            out.push(if rng_byte() % 2 == 0 { 'X' } else { 'Z' });
        } else if enc > target + 2 && !out.is_empty() {
            out.pop();
        } else {
            // encoded within ±2 of a neighbor slot — keep rotating the body
            let idx = rng_byte() as usize % out.len();
            out.replace_range(
                idx..idx + 1,
                &(BASE62[rng_byte() as usize % 62] as char).to_string(),
            );
        }
    }
    out
}

fn base64_url(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}
