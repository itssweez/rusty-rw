//! Realm v1 coordinator. The event stream owns a separate HTTP/1.1 connection.
use crate::inbound::AnyStream;
use crate::outbound::transport::h1io;
use crate::panel::stream;
use crate::tls_client::TlsOptions;
use anyhow::{Context, Result, ensure};
use http::{Method, Request, uri::Authority};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::fmt::Write;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_JSON: usize = 64 * 1024;
const MAX_EVENT: usize = 1024 * 1024;

pub(super) struct Client {
    authority: String,
    path: String,
    token: String,
    tls: Option<TlsOptions>,
}

#[derive(Deserialize)]
struct Session {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    ttl: u32,
}

#[derive(Deserialize)]
struct Peers {
    addresses: Vec<SocketAddr>,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    obfs: String,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Realm response")
}

fn unescape(raw: &str) -> Option<String> {
    let mut bytes = raw.bytes();
    let mut out = Vec::with_capacity(raw.len());
    while let Some(b) = bytes.next() {
        out.push(if b == b'%' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            (hi * 16 + lo) as u8
        } else {
            b
        });
    }
    String::from_utf8(out).ok()
}

fn valid_token(token: &str) -> bool {
    (1..=4096).contains(&token.len()) && !token.contains(char::is_control)
}

impl Client {
    pub(super) fn parse(settings: &Value, at: &str) -> Result<Self> {
        let bad = || format!("{at}.url: invalid Realm URL");
        let url = settings["url"].as_str().with_context(bad)?;
        ensure!(
            url.len() <= 8192 && !url.contains(char::is_control),
            "{}",
            bad()
        );
        let (scheme, rest) = url.split_once("://").with_context(bad)?;
        let secure = scheme.eq_ignore_ascii_case("realm");
        ensure!(
            secure || scheme.eq_ignore_ascii_case("realm+http"),
            "{}",
            bad()
        );
        let (user_host, path) = rest
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .split_once('/')
            .with_context(bad)?;
        let (user, host) = user_host.rsplit_once('@').with_context(bad)?;
        ensure!(!user.contains(char::is_whitespace), "{}", bad());
        let token = unescape(user)
            .filter(|s| valid_token(s))
            .with_context(bad)?;
        let authority = host
            .parse::<Authority>()
            .map_err(|_| anyhow::anyhow!(bad()))?;
        let name = authority.host();
        let port = if host == name {
            if secure { 443 } else { 80 }
        } else {
            authority.port_u16().filter(|p| *p != 0).with_context(bad)?
        };
        let host = if let Some(ip) = name.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            ensure!(ip.parse::<std::net::Ipv6Addr>().is_ok(), "{}", bad());
            ip
        } else {
            ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)),
                "{}",
                bad()
            );
            name
        };
        let id = unescape(path)
            .filter(|s| !matches!(s.as_str(), "" | "." | ".."))
            .with_context(bad)?;
        // Xray puts PathEscape(id) into URL.Path, so '%' is escaped a second time.
        let mut path = String::from("/v1/");
        for b in id.bytes() {
            if b.is_ascii_alphanumeric() || b"-_.~$&+:=@".contains(&b) {
                path.push(char::from(b));
            } else {
                write!(path, "%25{b:02X}")?;
            }
        }

        let config = &settings["tlsConfig"];
        let tls = if secure || !config.is_null() {
            let mut options = serde_json::Map::new();
            let mut tls = json!({"security":"tls"});
            if !config.is_null() {
                ensure!(
                    config["allowInsecure"] != true,
                    "{at}.tlsConfig.allowInsecure"
                );
                tls["tlsSettings"] = config.clone();
            }
            stream::apply(&tls, &mut options, false, at)?;
            if let Some(alpn) = options["tls"]["alpn"].as_array() {
                ensure!(
                    alpn.is_empty() || alpn.iter().any(|a| a == "http/1.1"),
                    "{at}.tlsConfig.alpn"
                );
                options["tls"]["alpn"] = json!(["http/1.1"]);
            }
            let tls = TlsOptions::from_outbound(&options, host, at)
                .ok()
                .flatten()
                .with_context(|| format!("{at}.tlsConfig"))?;
            secure.then_some(tls)
        } else {
            None
        };
        Ok(Self {
            authority: format!("{name}:{port}"),
            path,
            token,
            tls,
        })
    }

    async fn request(
        &self,
        method: Method,
        suffix: &str,
        token: &str,
        body: Option<Value>,
        expected: u16,
    ) -> io::Result<h1io::Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{}{suffix}", self.path))
            .header("authorization", format!("Bearer {token}"));
        let mut bytes = Vec::new();
        let framing = if let Some(body) = body {
            request = request.header("content-type", "application/json");
            bytes = serde_json::to_vec(&body).map_err(|_| invalid())?;
            h1io::Framing::Length(bytes.len() as u64)
        } else {
            h1io::Framing::None
        };
        let request = request.body(()).map_err(|_| invalid())?;
        // Do not log request paths, server-supplied headers or error bodies.
        let mut head = Vec::new();
        h1io::write_head(&mut head, &request, &self.authority, framing, true);
        timeout(TIMEOUT, async {
            let tcp = TcpStream::connect(&self.authority).await?;
            let mut io: AnyStream = match &self.tls {
                Some(tls) => Box::new(tls.connect_with_defaults(tcp, &[b"http/1.1"]).await?),
                None => Box::new(tcp),
            };
            io.write_all(&head).await?;
            io.write_all(&bytes).await?;
            io.flush().await?;
            let (response, pending) = h1io::read_head(&mut io).await.map_err(|_| invalid())?;
            if response.status != expected {
                let kind = match response.status {
                    401 => io::ErrorKind::PermissionDenied,
                    404 => io::ErrorKind::NotFound,
                    _ => io::ErrorKind::Other,
                };
                return Err(io::Error::new(
                    kind,
                    format!("Realm HTTP {}", response.status),
                ));
            }
            Ok(h1io::Body::new(io, &response, pending))
        })
        .await?
    }

    async fn post<T: DeserializeOwned>(
        &self,
        suffix: &str,
        token: &str,
        body: Value,
    ) -> io::Result<T> {
        let reply = self
            .request(Method::POST, suffix, token, Some(body), 200)
            .await?;
        let mut bytes = Vec::new();
        timeout(
            TIMEOUT,
            reply.take(MAX_JSON as u64 + 1).read_to_end(&mut bytes),
        )
        .await?
        .map_err(|_| invalid())?;
        if bytes.len() > MAX_JSON {
            return Err(invalid());
        }
        serde_json::from_slice(&bytes).map_err(|_| invalid())
    }

    pub(super) async fn register(&self, addrs: &[SocketAddr]) -> io::Result<(String, u32)> {
        let session: Session = self
            .post("", &self.token, json!({"addresses":addrs}))
            .await?;
        if !valid_token(&session.session_id) {
            return Err(invalid());
        }
        Ok((session.session_id, session.ttl))
    }

    pub(super) async fn heartbeat(&self, sid: &str, addrs: &[SocketAddr]) -> io::Result<u32> {
        let body = if addrs.is_empty() {
            json!({})
        } else {
            json!({"addresses":addrs})
        };
        Ok(self.post::<Session>("/heartbeat", sid, body).await?.ttl)
    }

    pub(super) async fn deregister(&self, sid: &str) -> io::Result<()> {
        self.request(Method::DELETE, "", sid, None, 204).await?;
        Ok(())
    }

    pub(super) async fn connect(
        &self,
        addrs: &[SocketAddr],
        nonce: &str,
        obfs: &str,
    ) -> io::Result<Vec<SocketAddr>> {
        let body = json!({"addresses":addrs,"nonce":nonce,"obfs":obfs});
        Ok(self
            .post::<Peers>("/connect", &self.token, body)
            .await?
            .addresses)
    }

    pub(super) async fn respond(
        &self,
        sid: &str,
        nonce: &str,
        addrs: &[SocketAddr],
    ) -> io::Result<()> {
        if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let suffix = format!("/connects/{nonce}");
        self.request(
            Method::POST,
            &suffix,
            sid,
            Some(json!({"addresses":addrs})),
            204,
        )
        .await?;
        Ok(())
    }

    pub(super) async fn events(&self, sid: &str) -> io::Result<Events> {
        let body = self.request(Method::GET, "/events", sid, None, 200).await?;
        Ok(Events {
            reader: BufReader::new(body),
            line: Vec::new(),
            punch: false,
            data: Vec::new(),
        })
    }
}

pub(super) struct Events {
    reader: BufReader<h1io::Body>,
    line: Vec<u8>,
    punch: bool,
    data: Vec<u8>,
}

impl Events {
    pub(super) async fn next(&mut self) -> io::Result<(Vec<SocketAddr>, String, String)> {
        loop {
            let allowance = (MAX_EVENT + 1 - self.line.len()) as u64;
            let n = (&mut self.reader)
                .take(allowance)
                .read_until(b'\n', &mut self.line)
                .await
                .map_err(|_| invalid())?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if self.line.len() > MAX_EVENT {
                return Err(invalid());
            }
            let line = self.line.strip_suffix(b"\n").ok_or_else(invalid)?;
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                self.line.clear();
                if std::mem::take(&mut self.punch) {
                    let peers: Peers = serde_json::from_slice(&self.data).map_err(|_| invalid())?;
                    self.data.clear();
                    return Ok((peers.addresses, peers.nonce, peers.obfs));
                }
                self.data.clear();
                continue;
            }
            if let Some(event) = line.strip_prefix(b"event:") {
                self.punch = event.strip_prefix(b" ").unwrap_or(event) == b"punch";
            } else if let Some(data) = line.strip_prefix(b"data:") {
                let data = data.strip_prefix(b" ").unwrap_or(data);
                if !self.data.is_empty() {
                    self.data.push(b'\n');
                }
                if self.data.len() + data.len() > MAX_EVENT {
                    return Err(invalid());
                }
                self.data.extend_from_slice(data);
            }
            self.line.clear();
        }
    }
}
