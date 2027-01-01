//! HTTP/1.1 client for remote rule sets and geodata. It dials through the router
//! so a `detour` (or the deprecated `download_detour`) reaches the same
//! outbounds as user traffic.
//!
//! Scope: HTTP/1.1 with `content-length`/chunked bodies and redirect
//! following. HTTP/2 is not negotiated — the reference also falls back to
//! HTTP/1.1 for these fetches unless an `h2` ALPN is forced.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use crate::inbound::AnyStream;
use crate::route::Target;
use crate::tls_client::TlsOptions;

/// Reference `defaultHTTPTimeout` + `rule-set` fetch budget.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REDIRECTS: usize = 10;
const MAX_BODY: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub secure: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn parse(raw: &str) -> io::Result<Self> {
        if raw.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(io::Error::other("invalid URL"));
        }
        let (scheme, rest) = raw
            .split_once("://")
            .ok_or_else(|| io::Error::other(format!("invalid URL {raw:?}")))?;
        let secure = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            other => {
                return Err(io::Error::other(format!(
                    "unsupported URL scheme {other:?}"
                )));
            }
        };
        let (authority, path) = match rest.find(['/', '?', '#']) {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return Err(io::Error::other("URL credentials are not supported"));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => (
                host.to_string(),
                port.parse()
                    .map_err(|_| io::Error::other(format!("invalid port in URL {raw:?}")))?,
            ),
            _ => (authority.to_string(), if secure { 443 } else { 80 }),
        };
        if host.is_empty() {
            return Err(io::Error::other(format!("invalid URL {raw:?}")));
        }
        let path = match path.find('#') {
            Some(at) => &path[..at],
            None => path,
        };
        let path = if path.is_empty() { "/" } else { path };
        Ok(Self {
            secure,
            host: host.trim_matches(['[', ']']).to_string(),
            port,
            path: path.to_string(),
        })
    }

    /// `host[:port]` for the `Host` header (the default port stays implicit).
    pub fn authority(&self) -> String {
        let default = if self.secure { 443 } else { 80 };
        if self.port == default {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Resolve a `Location` header against this URL.
    pub fn join(&self, location: &str) -> io::Result<Url> {
        if location.contains("://") {
            let next = Url::parse(location)?;
            if self.secure && !next.secure {
                return Err(io::Error::other("refusing HTTPS downgrade"));
            }
            return Ok(next);
        }
        let base = if self.secure { "https" } else { "http" };
        if let Some(rest) = location.strip_prefix("//") {
            return Url::parse(&format!("{base}://{rest}"));
        }
        if location.starts_with('/') {
            return Url::parse(&format!("{base}://{}{location}", self.authority()));
        }
        let directory = match self.path.rfind('/') {
            Some(at) => &self.path[..=at],
            None => "/",
        };
        Url::parse(&format!(
            "{base}://{}{directory}{location}",
            self.authority()
        ))
    }
}

/// `option.HTTPClientOptions`, reduced to the fields the fetches honour.
#[derive(Debug, Clone, Default)]
pub struct HttpClient {
    /// Outbound tag the request is dialed through (`None` = router default).
    pub detour: Option<String>,
    pub tls: Option<std::sync::Arc<TlsOptions>>,
    pub headers: Vec<(String, String)>,
}

impl HttpClient {
    pub fn from_config(obj: Option<&Value>, at: &str) -> anyhow::Result<Self> {
        let Some(obj) = obj.and_then(Value::as_object) else {
            return Ok(Self::default());
        };
        let detour = obj
            .get("detour")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty())
            .map(str::to_string);
        let tls = match obj.get("tls").and_then(Value::as_object) {
            Some(tls) => {
                // reuse the outbound TLS parser: only `tls` matters here
                let mut wrapper = serde_json::Map::new();
                wrapper.insert("tls".into(), Value::Object(tls.clone()));
                let server = obj
                    .get("server_name")
                    .and_then(Value::as_str)
                    .unwrap_or("localhost");
                TlsOptions::from_outbound(&wrapper, server, at)?.map(std::sync::Arc::new)
            }
            None => None,
        };
        let headers = obj
            .get("headers")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|entry| {
                        let pair = entry.as_object()?;
                        let key = pair.get("key")?.as_str()?.to_string();
                        let value = pair.get("value")?.as_str()?.to_string();
                        Some((key, value))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            detour,
            tls,
            headers,
        })
    }

    /// `GET url` with redirects followed; the response body is bounded.
    pub async fn get(
        &self,
        router: &crate::route::Router,
        url: &str,
        extra_headers: &[(String, String)],
    ) -> io::Result<Response> {
        self.get_limited(&router.inner(), url, extra_headers, MAX_BODY)
            .await
    }

    // Keep the approved outbound and TLS verifier across redirects and reloads.
    pub(crate) async fn get_limited(
        &self,
        router: &Arc<crate::route::RouterInner>,
        url: &str,
        extra_headers: &[(String, String)],
        limit: usize,
    ) -> io::Result<Response> {
        self.fetch(
            Some(router),
            &router.probe_tls,
            Url::parse(url)?,
            extra_headers,
            limit,
        )
        .await
    }

    /// Archive downloads use the node's CA bundle and never fall back from a
    /// configured outbound to a direct connection.
    pub async fn archive(
        &self,
        router: Option<&crate::route::Router>,
        url: &str,
        limit: usize,
    ) -> io::Result<Response> {
        let current = Url::parse(url)?;
        if !current.secure || self.tls.is_some() {
            return Err(io::Error::other("geodata: verified HTTPS required"));
        }
        if self.headers.len() > 1
            || self.headers.iter().any(|(key, value)| {
                !key.eq_ignore_ascii_case("if-none-match")
                    || !(1..=4096).contains(&value.len())
                    || !value.bytes().all(|b| (32..=126).contains(&b))
            })
        {
            return Err(io::Error::other("geodata: invalid request headers"));
        }
        let inner = router.map(crate::route::Router::inner);
        match (&inner, &self.detour) {
            (None, None) => {}
            (Some(inner), Some(tag))
                if inner.rule_sets().archives.as_ref().is_some_and(|archives| {
                    archives.outbound == *tag && archives.urls.values().any(|source| source == url)
                }) => {}
            _ => return Err(io::Error::other("geodata: unauthorized archive route")),
        }
        core_tls::install_default_provider();
        let path = std::env::var("NODE_EXTRA_CA_CERTS")
            .ok()
            .filter(|s| !s.is_empty());
        let tls = crate::tls_client::probe_connector(&serde_json::json!({
            "certificate": {"certificate_path": path}
        }))
        .map_err(io::Error::other)?;
        let response = self
            .fetch(inner.as_ref(), &tls, current, &[], limit)
            .await?;
        if let (Some(router), Some(inner)) = (router, inner) {
            router.check_route(&inner)?;
        }
        Ok(response)
    }

    async fn fetch(
        &self,
        router: Option<&Arc<crate::route::RouterInner>>,
        probe: &TlsConnector,
        mut current: Url,
        extra_headers: &[(String, String)],
        limit: usize,
    ) -> io::Result<Response> {
        for _ in 0..=MAX_REDIRECTS {
            let response = self
                .request(router, probe, &current, extra_headers, limit)
                .await?;
            match response.status {
                301 | 302 | 303 | 307 | 308 => {
                    let Some(location) = response.header("location") else {
                        return Ok(response);
                    };
                    current = current.join(location)?;
                }
                _ => return Ok(response),
            }
        }
        Err(io::Error::other("too many redirects"))
    }

    async fn request(
        &self,
        router: Option<&Arc<crate::route::RouterInner>>,
        probe: &TlsConnector,
        url: &Url,
        extra_headers: &[(String, String)],
        limit: usize,
    ) -> io::Result<Response> {
        let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, async {
            let conn = match router {
                Some(router) => {
                    self.dial(router, &Target::Domain(url.host.clone(), url.port))
                        .await?
                }
                None => {
                    // Resolver failures may not have a portable ErrorKind. Distinguish
                    // a failed dial from verification errors on the TLS stream.
                    let stream = tokio::net::TcpStream::connect((url.host.as_str(), url.port))
                        .await
                        .map_err(|e| match e.kind() {
                            io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied => e,
                            _ => io::Error::new(io::ErrorKind::NotConnected, e),
                        })?;
                    Box::new(stream) as AnyStream
                }
            };
            if !url.secure {
                return Ok(conn);
            }
            match &self.tls {
                Some(tls) => {
                    Ok(Box::new(tls.connect_stream(conn, &[b"http/1.1"]).await?) as AnyStream)
                }
                None => crate::tls_client::wrap_probe(conn, &url.host, probe).await,
            }
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect to {} timed out", url.authority()),
            )
        })??;

        let mut head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: sing-box {}\r\nAccept: */*\r\n",
            url.path,
            url.authority(),
            env!("CARGO_PKG_VERSION")
        );
        for (key, value) in self.headers.iter().chain(extra_headers) {
            head.push_str(&format!("{key}: {value}\r\n"));
        }
        head.push_str("Connection: close\r\n\r\n");

        tokio::time::timeout(IO_TIMEOUT, async {
            stream.write_all(head.as_bytes()).await?;
            stream.flush().await?;
            read_http(&mut stream, limit, true).await
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("fetching {} timed out", url.path),
            )
        })?
    }

    async fn dial(
        &self,
        router: &Arc<crate::route::RouterInner>,
        target: &Target,
    ) -> io::Result<AnyStream> {
        let index = match &self.detour {
            Some(tag) => router
                .index_of(tag)
                .ok_or_else(|| io::Error::other(format!("http client detour {tag:?} not found")))?,
            None => router.default_index(),
        };
        Arc::clone(router)
            .connect_index(index, target)
            .await?
            .into_plain()
    }
}

// Append directly to the response without carrying an 8 KiB array across each await.
async fn read_more(stream: &mut AnyStream, buffer: &mut Vec<u8>) -> io::Result<usize> {
    use bytes::BufMut;
    stream.read_buf(&mut buffer.limit(8 * 1024)).await
}

pub(crate) async fn read_response(stream: &mut AnyStream, limit: usize) -> io::Result<Response> {
    read_http(stream, limit, false).await
}

async fn read_http(
    stream: &mut AnyStream,
    limit: usize,
    skip_redirect_body: bool,
) -> io::Result<Response> {
    let mut buffer = Vec::with_capacity(8 * 1024);
    // head
    let head_end = loop {
        let read = read_more(stream, &mut buffer).await?;
        if read == 0 {
            return Err(io::Error::other("connection closed before response head"));
        }
        if let Some(at) = find_head_end(&buffer) {
            break at;
        }
        if buffer.len() > 64 * 1024 {
            return Err(io::Error::other("response head too large"));
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| io::Error::other("bad HTTP status line"))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            headers.push((key.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let find = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let encoding = find("transfer-encoding");
    let length = find("content-length")
        .map(|value| {
            value
                .parse::<usize>()
                .map_err(|_| io::Error::other("invalid body length"))
        })
        .transpose()?;
    if encoding.is_some_and(|value| !value.eq_ignore_ascii_case("chunked") || length.is_some()) {
        return Err(io::Error::other("invalid transfer encoding"));
    }

    buffer.drain(..head_end + 4);
    // GET with Connection: close only needs Location. Reused connections
    // must consume the entire response before the next request.
    let body = if matches!(status, 204 | 304)
        || skip_redirect_body && matches!(status, 301 | 302 | 303 | 307 | 308)
    {
        Vec::new()
    } else if encoding.is_some() {
        decode_chunked(buffer, stream, limit).await?
    } else {
        let mut body = buffer;
        if let Some(length) = length {
            if length > limit {
                return Err(io::Error::other("response body too large"));
            }
            while body.len() < length {
                let read = read_more(stream, &mut body).await?;
                if read == 0 {
                    return Err(io::Error::other("truncated HTTP response"));
                }
            }
            body.truncate(length);
        } else {
            while body.len() < limit {
                let read = read_more(stream, &mut body).await?;
                if read == 0 {
                    break;
                }
            }
            // Avoid growing a full archive buffer just to check EOF.
            if body.len() == limit && stream.read(&mut [0]).await? != 0 {
                return Err(io::Error::other("response body too large"));
            }
        }
        body
    };
    if body.len() > limit {
        return Err(io::Error::other("response body too large"));
    }
    Ok(Response {
        status,
        headers,
        body,
    })
}

/// `transfer-encoding: chunked`: size line, data, CRLF, until a zero chunk.
async fn decode_chunked(
    initial: Vec<u8>,
    stream: &mut AnyStream,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut buffer = initial;
    let mut body = Vec::with_capacity(8 * 1024);
    loop {
        let (size, start) = loop {
            let Some(at) = find_crlf(&buffer) else {
                if buffer.len() > 8192 {
                    return Err(io::Error::other("chunk header too large"));
                }
                let read = read_more(stream, &mut buffer).await?;
                if read == 0 {
                    return Err(io::Error::other("truncated chunked body"));
                }
                continue;
            };
            let line = String::from_utf8_lossy(&buffer[..at]);
            let token = line.split(';').next().unwrap_or("").trim();
            let size =
                usize::from_str_radix(token, 16).map_err(|_| io::Error::other("bad chunk size"))?;
            break (size, at + 2);
        };
        if size == 0 {
            // Consume trailers before reusing a persistent connection.
            while find_head_end(&buffer[start - 2..]).is_none() {
                if buffer.len() - start > 8192 {
                    return Err(io::Error::other("chunk trailers too large"));
                }
                let read = read_more(stream, &mut buffer).await?;
                if read == 0 {
                    return Err(io::Error::other("truncated chunk trailers"));
                }
            }
            return Ok(body);
        }
        if size > limit - body.len() {
            return Err(io::Error::other("response body too large"));
        }
        // A server can send the whole archive as a single chunk. Keep only the
        // framing and a small read buffer alongside the decoded body.
        buffer.drain(..start);
        let mut left = size;
        while left > 0 {
            if buffer.is_empty() && read_more(stream, &mut buffer).await? == 0 {
                return Err(io::Error::other("truncated chunked body"));
            }
            let n = left.min(buffer.len());
            body.extend_from_slice(&buffer[..n]);
            buffer.drain(..n);
            left -= n;
        }
        while buffer.len() < 2 {
            if read_more(stream, &mut buffer).await? == 0 {
                return Err(io::Error::other("truncated chunked body"));
            }
        }
        if !buffer.starts_with(b"\r\n") {
            return Err(io::Error::other("invalid chunk terminator"));
        }
        buffer.drain(..2);
    }
}

fn find_crlf(buffer: &[u8]) -> Option<usize> {
    buffer.windows(2).position(|window| window == b"\r\n")
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

/// The top-level `http_clients` registry: the named clients a string
/// `http_client` -- or `route.default_http_client` -- points at. A value
/// that is an object is the client itself; a string is a tag into this
/// map, exactly as `option.HTTPClient.UnmarshalJSON` resolves it.
#[derive(Debug, Default, Clone)]
pub struct Registry {
    clients: std::collections::HashMap<String, Value>,
}

impl Registry {
    pub fn from_config(root: &Value) -> anyhow::Result<Self> {
        let mut clients = std::collections::HashMap::new();
        let empty = Vec::new();
        for (i, entry) in root
            .get("http_clients")
            .and_then(Value::as_array)
            .unwrap_or(&empty)
            .iter()
            .enumerate()
        {
            let at = format!("http_clients[{i}]");
            let object = entry
                .as_object()
                .ok_or_else(|| anyhow::anyhow!("{at}: must be a JSON object"))?;
            let tag = object
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .ok_or_else(|| anyhow::anyhow!("missing http client tag"))?;
            if clients.insert(tag.to_string(), entry.clone()).is_some() {
                anyhow::bail!("duplicate http client tag: {tag}");
            }
        }
        Ok(Self { clients })
    }

    /// The object a `http_client` value stands for.
    pub fn resolve(&self, value: Option<&Value>, at: &str) -> anyhow::Result<Option<Value>> {
        let Some(value) = value.filter(|value| !value.is_null()) else {
            return Ok(None);
        };
        match value {
            Value::String(tag) => self
                .clients
                .get(tag)
                .cloned()
                .map(Some)
                .ok_or_else(|| anyhow::anyhow!("{at}: http client not found: {tag}")),
            other => Ok(Some(other.clone())),
        }
    }

    /// `route.default_http_client`, named once for every download that
    /// carries no client of its own.
    pub fn default_client(
        &self,
        route: &serde_json::Map<String, Value>,
    ) -> anyhow::Result<Option<Value>> {
        let tag = route
            .get("default_http_client")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty());
        match tag {
            None => Ok(None),
            Some(tag) => self
                .clients
                .get(tag)
                .cloned()
                .map(Some)
                .ok_or_else(|| anyhow::anyhow!("route.default_http_client: not found: {tag}")),
        }
    }
}
