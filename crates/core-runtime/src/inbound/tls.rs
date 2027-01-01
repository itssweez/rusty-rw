//! Inbound TLS with optional rustls session resumption.
//!
//! The client half is `tls_utls::FingerprintStream`; this is the same shape over
//! the keys the server side derived, so a vless or trojan inbound with a `tls`
//! block costs one handshake at accept time and nothing after that.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;

use core_config::validate::{
    FallbackLimit, FallbackTarget, parse_server_reality, server_certificates,
    validate_tls_resumption,
};
use core_tls::quic::rustls_backend::SharedServerConfig;
use core_tls::record::{ContentType, Opener, Sealer};
use core_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::ReadIter};
use core_tls::rustls::{server, sign::CertifiedKey};
use core_tls::server::{CertificateResolver, Config, Handshake};

/// A chunk big enough to hold a whole record, so the ordinary case is one read
/// from the socket. A compile-time assertion, not a test: a runtime check of a
/// constant is a comment.
const CHUNK: usize = {
    assert!(core_tls::record::MAX_FRAGMENT + 512 <= 18 * 1024);
    18 * 1024
};

/// How long a client has to finish its half of the handshake. It runs inside the
/// accept task, so an endless one is a task that never ends and a socket that
/// never becomes readable again.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// `close_notify`: warning(1) plus description 0.
const CLOSE_NOTIFY: [u8; 2] = [1, 0];

/// What `tls` on an inbound gives us: the chain, the key and the protocols.
pub struct ServerTls {
    certificates: Option<Arc<Certificates>>,
    resumable: Option<Arc<SharedServerConfig>>,
    alpn: Vec<Vec<u8>>,
    cipher_suites: Vec<u16>,
    reality: Option<Arc<core_tls::server::ServerReality>>,
    fallback: Option<RealityFallback>,
}

struct RealityFallback {
    target: FallbackTarget,
    upload: FallbackLimit,
    download: FallbackLimit,
}

struct PemPair {
    certificate: String,
    key: String,
}

impl PemPair {
    fn read(tls: &serde_json::Map<String, Value>) -> anyhow::Result<Self> {
        let read = |field: &str, path: &str| match tls.get(path).and_then(Value::as_str) {
            Some(path) => std::fs::read_to_string(path).with_context(|| format!("read {field}")),
            None => listable(tls, field).with_context(|| format!("missing {field}")),
        };
        Ok(Self {
            certificate: read("certificate", "certificate_path")?,
            key: read("key", "key_path")?,
        })
    }

    fn fingerprint(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(self.certificate.len().to_le_bytes())
            .chain_update(&self.certificate)
            .chain_update(&self.key)
            .finalize()
            .into()
    }

    fn parse(&self, match_sni: bool) -> anyhow::Result<Arc<Identity>> {
        let certs = ReadIter::<_, CertificateDer>::new(self.certificate.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .context("parse certificate")?;
        let leaf = certs
            .first()
            .context("the certificate holds no certificate")?;
        let key = ReadIter::<_, PrivateKeyDer>::new(self.key.as_bytes())
            .next()
            .transpose()
            // Malformed PEM diagnostics can include the offending line.
            .map_err(|_| anyhow::anyhow!("parse private key"))?
            .context("the key file holds no key")?;
        let key = core_crypto::sign::any_supported_type(&key).context("parse private key")?;

        // Our signing keys do not expose SPKI to rustls' keys_match().
        const CHECK: &[u8] = b"tachyon TLS certificate key check";
        let signer = key
            .choose_scheme(&core_crypto::verify::ALGORITHMS.supported_schemes())
            .context("unsupported signing key")?;
        core_tls::verify::verify_leaf_signature(
            CHECK,
            leaf,
            signer.scheme().into(),
            &signer.sign(CHECK)?,
        )
        .context("certificate and key do not match")?;
        let names = if match_sni {
            core_tls::verify::certificate_names(leaf)?
        } else {
            Vec::new()
        };
        Ok(Arc::new(Identity {
            key: Arc::new(CertifiedKey::new(certs, key)),
            names,
        }))
    }
}

// TCP and QUIC both take one complete pair at the start of each handshake.
struct Identity {
    key: Arc<CertifiedKey>,
    names: Vec<String>,
}

enum Certificate {
    Fixed(Arc<Identity>),
    Watched(watch::Receiver<Arc<Identity>>),
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Certificate")
    }
}

impl Certificate {
    fn load(
        tls: &serde_json::Map<String, Value>,
        at: &str,
        match_sni: bool,
        sessions: &SessionRotation,
    ) -> anyhow::Result<Self> {
        let pem = PemPair::read(tls).map_err(|e| anyhow::anyhow!("{at}: tls: {e:#}"))?;
        let key = pem
            .parse(match_sni)
            .map_err(|e| anyhow::anyhow!("{at}: tls: {e:#}"))?;
        if tls.get("one_time_loading") == Some(&Value::Bool(true))
            || !["certificate_path", "key_path"]
                .iter()
                .any(|name| tls.get(*name).is_some_and(Value::is_string))
        {
            return Ok(Self::Fixed(key));
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return Ok(Self::Fixed(key));
        };

        let sessions = sessions.clone();
        let mut current = pem.fingerprint();
        let tls = Arc::new(tls.clone());
        let at = at.to_owned();
        let (tx, rx) = watch::channel(key);
        runtime.spawn(async move {
            let period = Duration::from_secs(30);
            loop {
                tokio::select! {
                    _ = tx.closed() => return,
                    _ = tokio::time::sleep(period) => {}
                }
                let source = tls.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let pem = PemPair::read(&source)?;
                    let next = pem.fingerprint();
                    if next == current {
                        return Ok(None);
                    }
                    pem.parse(match_sni).map(|key| Some((next, key)))
                })
                .await;
                match result {
                    Ok(Ok(Some((next, key)))) => {
                        current = next;
                        // In-flight handshakes can only issue tickets into the old cache.
                        if let Some(config) = sessions.get().and_then(Weak::upgrade) {
                            let mut config = config.write().unwrap();
                            Arc::make_mut(&mut config).session_storage =
                                server::ServerSessionMemoryCache::new(256);
                            tx.send_replace(key);
                        } else {
                            tx.send_replace(key);
                        }
                        crate::logging::info(format_args!("{at}: TLS certificate reloaded"));
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(_)) | Err(_) => {
                        crate::logging::warn(format_args!(
                            "{at}: TLS certificate reload failed, keeping previous pair"
                        ));
                    }
                }
            }
        });
        Ok(Self::Watched(rx))
    }

    fn current(&self) -> Arc<Identity> {
        match self {
            Self::Fixed(key) => key.clone(),
            Self::Watched(rx) => rx.borrow().clone(),
        }
    }
}

// The watcher must not keep its own certificate resolver alive.
type SessionRotation = Arc<OnceLock<Weak<SharedServerConfig>>>;

#[derive(Debug)]
struct Certificates {
    ech_keys: Vec<core_tls::server::EchKey>,
    sessions: SessionRotation,
    pairs: Vec<Certificate>,
    reject_unknown_sni: bool,
}

impl Certificates {
    fn load(tls: &serde_json::Map<String, Value>, at: &str) -> anyhow::Result<Arc<Self>> {
        let sessions = SessionRotation::default();
        let reject_unknown_sni = tls.get("reject_unknown_sni") == Some(&Value::Bool(true));
        let pairs = match server_certificates(tls, at).map_err(anyhow::Error::msg)? {
            Some(entries) => entries
                .iter()
                .enumerate()
                .map(|(i, entry)| {
                    let at = format!("{at}: tls.certificates[{i}]");
                    Certificate::load(
                        entry.as_object().unwrap(),
                        &at,
                        reject_unknown_sni || entries.len() > 1,
                        &sessions,
                    )
                })
                .collect::<anyhow::Result<_>>()?,
            None => vec![Certificate::load(tls, at, reject_unknown_sni, &sessions)?],
        };
        let ech_keys = if let Some(keys) = tls.get("ech_server_keys") {
            use base64::{Engine as _, engine::general_purpose::STANDARD};
            let raw = STANDARD
                .decode(keys.as_str().context("expected ECH server keys")?)
                .context("invalid base64 ECH server keys")?;
            core_tls::server::EchKey::parse_list(&raw)
                .with_context(|| format!("{at}: invalid ECH server keys"))?
        } else {
            Vec::new()
        };
        Ok(Arc::new(Self {
            ech_keys,
            sessions,
            pairs,
            reject_unknown_sni,
        }))
    }
}

impl CertificateResolver for Certificates {
    fn ech_keys(&self) -> &[core_tls::server::EchKey] {
        &self.ech_keys
    }

    fn for_sni(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        let default = || self.pairs[0].current().key.clone();
        if !self.reject_unknown_sni && (self.pairs.len() == 1 || name.is_empty()) {
            return Some(default());
        }
        if core_tls::rustls::pki_types::DnsName::try_from(name).is_ok() {
            let suffix = name.split_once('.').map(|(_, suffix)| suffix);
            for pair in &self.pairs {
                let identity = pair.current();
                if identity.names.iter().any(|san| {
                    san.eq_ignore_ascii_case(name)
                        || san
                            .strip_prefix("*.")
                            .zip(suffix)
                            .is_some_and(|(pattern, domain)| pattern.eq_ignore_ascii_case(domain))
                }) {
                    return Some(identity.key.clone());
                }
            }
        }
        (!self.reject_unknown_sni).then(default)
    }
}

impl server::ResolvesServerCert for Certificates {
    fn resolve(&self, hello: server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.for_sni(hello.server_name().unwrap_or_default())
    }
}

impl ServerTls {
    /// Parse the `tls` block of a server inbound; `None` when it is absent or
    /// says `enabled: false`. The gate lives here rather than in the caller so
    /// that a disabled block is never mistaken for a broken one.
    pub fn from_inbound(obj: &Value, at: &str) -> anyhow::Result<Option<Arc<Self>>> {
        let Some(tls) = obj.get("tls").filter(|tls| !tls.is_null()) else {
            return Ok(None);
        };
        if tls
            .as_object()
            .and_then(|tls| tls.get("enabled"))
            .and_then(Value::as_bool)
            != Some(true)
        {
            return Ok(None);
        }
        Ok(Some(Arc::new(Self::build(tls, obj, at)?)))
    }

    pub fn from_config(tls: &Value, at: &str) -> anyhow::Result<Self> {
        Self::build(tls, &Value::Null, at)
    }

    fn build(tls: &Value, obj: &Value, at: &str) -> anyhow::Result<Self> {
        validate_tls_resumption(tls, at, true).map_err(anyhow::Error::msg)?;
        let mut alpn = Self::alpn(tls, &[], at)?;
        // A dedicated XHTTP h3 listener negotiates its ALPN over QUIC.
        // Never announce HTTP/3 on the TCP listener.
        let ty = obj
            .get("transport")
            .and_then(|t| t.get("type"))
            .and_then(Value::as_str);
        match ty {
            Some("grpc") if !alpn.iter().any(|p| p == b"h2") => {
                alpn.push(b"h2".to_vec());
            }
            Some("http" | "h2") => {
                if !alpn.iter().any(|p| p == b"h2") {
                    alpn.insert(0, b"h2".to_vec());
                }
            }
            Some("xhttp") => {
                alpn.retain(|p| p != b"h3");
                if !alpn.iter().any(|p| p == b"h2") {
                    alpn.insert(0, b"h2".to_vec());
                }
                if !alpn.iter().any(|p| p == b"http/1.1") {
                    alpn.push(b"http/1.1".to_vec());
                }
            }
            _ => {}
        }
        let object = tls
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: tls: must be a JSON object"))?;
        if let Some(provider) = object.get("certificate_provider") {
            let ty = provider
                .as_object()
                .and_then(|p| p.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("?");
            anyhow::bail!(
                "{at}: tls: certificate_provider {ty:?} is not supported by this \
                 server yet (check accepts it, start does not)"
            );
        }
        if object.get("acme").is_some_and(|acme| !acme.is_null()) {
            anyhow::bail!("{at}: tls: acme is not supported by this server yet");
        }
        if object
            .get("insecure")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && !object.contains_key("certificates")
            && !has_material(object, "certificate", "certificate_path")
        {
            // `check` lets this through: the reference answers it with a
            // throwaway key pair it builds out of the ClientHello. We have no
            // way to sign a certificate yet, and a server with no certificate
            // would have nothing to answer with, so it is refused by name.
            anyhow::bail!(
                "{at}: tls: insecure without a certificate needs an ephemeral \
                 key pair, which this server cannot generate"
            );
        }

        let mut fallback = None;
        let (certificates, reality) = if tls["reality"]["enabled"] == true {
            server_certificates(object, at).map_err(anyhow::Error::msg)?;
            let options = parse_server_reality(tls, at).map_err(anyhow::Error::msg)?;
            fallback = options.handshake.map(|target| RealityFallback {
                target,
                upload: options.limit_fallback_upload,
                download: options.limit_fallback_download,
            });
            (
                None,
                Some(Arc::new(core_tls::server::ServerReality {
                    mldsa65_signer: options
                        .mldsa65_seed
                        .map(|seed| core_tls::reality::MlDsa65Signer::from_seed(&seed.into())),
                    private_key: options.private_key,
                    short_ids: options.short_ids,
                    server_names: options.server_names,
                    min_client_version: options.min_client_version,
                    max_client_version: options.max_client_version,
                    max_time_difference: options.max_time_difference,
                })),
            )
        } else {
            (Some(Certificates::load(object, at)?), None)
        };

        let resumable = if tls["enable_session_resumption"] == true {
            let certs = certificates
                .as_ref()
                .context("REALITY cannot resume TLS sessions")?;
            Some(Self::rustls_config(tls, certs, alpn.clone(), at)?)
        } else {
            None
        };

        let cipher_suites = match object.get("cipher_suites") {
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(Value::as_str)
                .filter_map(core_crypto::resolve_cipher_suite_id)
                .collect(),
            _ => Vec::new(),
        };

        Ok(ServerTls {
            certificates,
            resumable,
            alpn,
            cipher_suites,
            reality,
            fallback,
        })
    }

    fn alpn(tls: &Value, default_alpn: &[&[u8]], at: &str) -> anyhow::Result<Vec<Vec<u8>>> {
        Ok(match tls.get("alpn") {
            None => default_alpn.iter().map(|p| p.to_vec()).collect(),
            Some(Value::String(one)) => vec![one.as_bytes().to_vec()],
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(Value::as_str)
                .map(|name| name.as_bytes().to_vec())
                .collect(),
            Some(_) => anyhow::bail!("{at}: tls: alpn: must be a string or a list"),
        })
    }

    fn rustls_config(
        tls: &Value,
        certificates: &Arc<Certificates>,
        alpn: Vec<Vec<u8>>,
        at: &str,
    ) -> anyhow::Result<Arc<SharedServerConfig>> {
        anyhow::ensure!(
            certificates.ech_keys.is_empty(),
            "{at}: ECH requires TCP without session resumption"
        );
        core_tls::install_default_provider();
        let provider = match tls.get("cipher_suites") {
            Some(Value::Array(list)) => {
                let suites: Vec<_> = list
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(core_crypto::resolve_cipher_suite)
                    .collect();
                if !suites.is_empty() {
                    Arc::new(core_crypto::provider_with_suites(suites))
                } else {
                    core_tls::quic::configured_provider()
                }
            }
            _ => core_tls::quic::configured_provider(),
        };
        let mut cfg = core_tls::rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&core_tls::rustls::version::TLS13])
            .map_err(|e| anyhow::anyhow!("{at}: tls: {e}"))?
            .with_no_client_auth()
            .with_cert_resolver(certificates.clone());

        cfg.alpn_protocols = alpn;
        if tls["enable_session_resumption"] == false {
            cfg.send_tls13_tickets = 0;
        }
        let shared = Arc::new(SharedServerConfig::new(Arc::new(cfg)));
        certificates.sessions.set(Arc::downgrade(&shared)).unwrap();
        Ok(shared)
    }

    /// Build a quinn ServerConfig for QUIC server inbounds.
    pub(crate) fn quic_inbound(entry: &Value, at: &str) -> anyhow::Result<quinn::ServerConfig> {
        let mut server = Self::build_quic_server_config(&entry["tls"], &[b"h3"], at)?;
        if entry.get("quic_params").is_some() {
            let (options, congestion) =
                crate::outbound::hysteria2::quic_options(entry.as_object().unwrap(), at)?;
            let (_, transport) = options.build_configs(congestion, None, true);
            server.transport_config(Arc::new(transport));
        }
        Ok(server)
    }

    pub fn build_quic_server_config(
        tls: &Value,
        default_alpn: &[&[u8]],
        at: &str,
    ) -> anyhow::Result<quinn::ServerConfig> {
        let object = tls
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{at}: tls: must be a JSON object"))?;

        validate_tls_resumption(tls, at, true).map_err(anyhow::Error::msg)?;
        let certs = Certificates::load(object, at)?;
        let cfg = Self::rustls_config(tls, &certs, Self::alpn(tls, default_alpn, at)?, at)?;
        let crypto = core_tls::quic::QuicServerConfig::try_from(cfg)
            .map_err(|e| anyhow::anyhow!("{at}: quic tls: {e:?}"))?;

        let mut server_config = quinn::ServerConfig::new(
            Arc::new(crypto),
            Arc::new(core_tls::quic::HandshakeTokenKeyRustCrypto::new([7u8; 64])),
        );
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(30)).unwrap(),
        ));
        server_config.transport_config(Arc::new(transport));
        Ok(server_config)
    }

    /// Run the handshake over `stream` and hand back a stream that carries
    /// application data.
    pub async fn accept<S>(&self, stream: S) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        self.accept_from(stream, None).await
    }

    pub(super) async fn accept_from<S>(
        &self,
        stream: S,
        addresses: Option<(SocketAddr, SocketAddr)>,
    ) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        self.accept_inner(stream, addresses, false).await
    }

    pub(super) async fn accept_tcp(
        &self,
        stream: tokio::net::TcpStream,
        addresses: (SocketAddr, SocketAddr),
    ) -> io::Result<TlsStream<tokio::net::TcpStream>> {
        // TCP_NODELAY would otherwise send the six-byte CCS on its own.
        self.accept_inner(stream, Some(addresses), self.reality.is_some())
            .await
    }

    async fn accept_inner<S>(
        &self,
        mut stream: S,
        addresses: Option<(SocketAddr, SocketAddr)>,
        batch: bool,
    ) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        if let Some(config) = &self.resumable {
            let acceptor = tokio_rustls::TlsAcceptor::from(config.read().unwrap().clone());
            let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "tls handshake timed out")
                })??;
            let (_, connection) = stream.get_ref();
            return Ok(TlsStream {
                server_name: connection.server_name().unwrap_or_default().to_owned(),
                alpn: connection.alpn_protocol().map(<[u8]>::to_vec),
                wire: Wire::Rustls(Box::new(stream)),
            });
        }
        let mut handshake = Handshake::with_resolver(
            Config {
                chain: Vec::new(),
                key: None,
                alpn: self.alpn.clone(),
                cipher_suites: self.cipher_suites.clone(),
                reality: self.reality.clone(),
            },
            self.certificates
                .as_ref()
                .map(|c| c.clone() as Arc<dyn CertificateResolver>),
        )?;
        let run = handshake.run_with_batching(&mut stream, batch);
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, run).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if let (Some(target), Some(hello)) =
                    (&self.fallback, handshake.take_rejected_hello())
                {
                    drop(handshake);
                    forward_rejected(&mut stream, target, addresses, hello).await?;
                }
                return Err(err);
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tls handshake timed out",
                ));
            }
        }
        let alpn = handshake.alpn.clone();
        let (sealer, opener) = handshake
            .application
            .take()
            .ok_or_else(|| io::Error::other("the handshake left no application keys"))?;
        Ok(TlsStream {
            wire: Wire::Tachyon(Records {
                inner: stream,
                sealer,
                opener,
                raw: Vec::new(),
                rd: 0,
                pend_at: 0,
                pend_end: 0,
                wbuf: Vec::new(),
                wpos: 0,
                taken: 0,
                direct_read: false,
                direct_write: false,
                eof: false,
                closed: false,
            }),
            server_name: handshake.server_name,
            alpn,
        })
    }
}

/// Replay exactly the bytes consumed during classification. Only setup is
/// subject to the handshake timeout, so HTTP keep-alive and half-close work.
async fn forward_rejected<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    fallback: &RealityFallback,
    addresses: Option<(SocketAddr, SocketAddr)>,
    hello: Vec<u8>,
) -> io::Result<()> {
    let target = &fallback.target;
    let mut upstream = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut socket = super::proxy_protocol::connect_fallback(target).await?;
        if target.xver != 0 {
            let (peer, local) = addresses
                .ok_or_else(|| io::Error::other("missing PROXY addresses for REALITY target"))?;
            super::proxy_protocol::write_header(&mut socket, target.xver, peer, local).await?;
        }
        socket.write_all(&hello).await?;
        Ok::<_, io::Error>(socket)
    })
    .await??;
    drop(hello);
    if fallback.upload.bytes_per_sec == 0 && fallback.download.bytes_per_sec == 0 {
        tokio::io::copy_bidirectional(stream, &mut upstream).await?;
    } else {
        let (client_rx, client_tx) = tokio::io::split(stream);
        let (server_rx, server_tx) = tokio::io::split(upstream);
        tokio::try_join!(
            copy_fallback(client_rx, server_tx, fallback.upload),
            copy_fallback(server_rx, client_tx, fallback.download),
        )?;
    }
    Ok(())
}

// The rejected ClientHello and PROXY header are already at the target. Each
// direction gets its own initially full bucket, just as on the REALITY peer.
async fn copy_fallback(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    limit: FallbackLimit,
) -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    use tokio::time::{Instant, sleep};

    if limit.bytes_per_sec == 0 {
        tokio::io::copy(&mut reader, &mut writer).await?;
        return writer.shutdown().await;
    }
    let mut after = limit.after_bytes;
    let rate = limit.bytes_per_sec as f64;
    let capacity = limit.burst_bytes_per_sec.max(limit.bytes_per_sec) as f64;
    let mut tokens = capacity;
    let mut previous = Instant::now();
    let mut buf = vec![0; limit.bytes_per_sec.min(8192) as usize];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return writer.shutdown().await;
        }
        if after > 0 {
            // The read crossing the threshold is still unrestricted in Xray.
            after = after.saturating_sub(n as u64);
        } else {
            let now = Instant::now();
            let elapsed = now.duration_since(previous).as_secs_f64();
            previous = now;
            tokens = (tokens + elapsed * rate).min(capacity) - n as f64;
            if tokens < 0.0 {
                sleep(Duration::from_secs_f64(-tokens / rate)).await;
            }
        }
        writer.write_all(&buf[..n]).await?;
    }
}

/// A `Listable[string]`: one PEM block or a list of them, which the reference
/// joins with newlines before it hands the text to the parser. `None` for an
/// absent or empty value -- an empty `certificate` is no certificate, the same
/// way an empty path is no path.
fn listable(object: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    let joined = match object.get(key)? {
        Value::String(one) => one.clone(),
        Value::Array(list) => list
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<&str>>()
            .join("\n"),
        _ => return None,
    };
    (!joined.is_empty()).then_some(joined)
}

/// Does the block name a certificate by either of the two ways it can?
fn has_material(object: &serde_json::Map<String, Value>, inline: &str, path: &str) -> bool {
    listable(object, inline).is_some()
        || object
            .get(path)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
}

/// A stream carrying application data through our own TLS 1.3 record layer.
pub struct TlsStream<S> {
    wire: Wire<S>,
    pub(super) server_name: String,
    /// The ALPN protocol chosen by the server handshake, if any.
    pub alpn: Option<Vec<u8>>,
}

#[expect(
    clippy::large_enum_variant,
    reason = "Keep the common record layer inline to avoid a heap allocation per TLS connection"
)]
enum Wire<S> {
    Tachyon(Records<S>),
    Rustls(Box<tokio_rustls::server::TlsStream<S>>),
}

impl<S> TlsStream<S> {
    pub(super) fn direct_write(&mut self, enable: bool) -> bool {
        let Wire::Tachyon(records) = &mut self.wire else {
            return false;
        };
        if enable {
            debug_assert!(records.wbuf.is_empty());
            records.wbuf = Vec::new();
            records.direct_write = true;
        }
        true
    }

    pub(super) fn enable_direct_read(&mut self) -> bool {
        let Wire::Tachyon(records) = &mut self.wire else {
            return false;
        };
        records.direct_read = true;
        true
    }

    pub fn get_ref(&self) -> &S {
        match &self.wire {
            Wire::Tachyon(s) => &s.inner,
            Wire::Rustls(s) => s.get_ref().0,
        }
    }

    pub fn into_inner(self) -> S {
        match self.wire {
            Wire::Tachyon(s) => s.inner,
            Wire::Rustls(s) => s.into_inner().0,
        }
    }
}

struct Records<S> {
    inner: S,
    sealer: Sealer,
    opener: Opener,
    /// Transport bytes. Whole records are opened right where they lie, so the
    /// plaintext being handed over is `raw[pend_at..pend_end]` and nothing is
    /// allocated or copied per record on the way in.
    raw: Vec<u8>,
    /// where the first record that has not been opened yet starts
    rd: usize,
    pend_at: usize,
    pend_end: usize,
    /// sealed records waiting to go out, in order, and how much of them has
    /// been written: the sequence number is the record's position, so they
    /// cannot be reordered or interleaved
    wbuf: Vec<u8>,
    wpos: usize,
    /// how many bytes of the caller's buffer this call has already sealed, and
    /// therefore owes back once they are on the wire
    taken: usize,
    direct_read: bool,
    direct_write: bool,
    eof: bool,
    /// close_notify is due to go out once, at shutdown
    closed: bool,
}

impl<S> Records<S> {
    /// Push whatever is left of the sealed records into the transport.
    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        // The loop stops on the length itself, not on what the write returns:
        // an empty slice reads as `Ok(0)`, which is the one thing a socket does
        // answer with without having written anything.
        while self.wpos < self.wbuf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.wbuf[self.wpos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "the transport took no bytes of a sealed record",
                    )));
                }
                Poll::Ready(Ok(n)) => self.wpos += n,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = match &mut self.get_mut().wire {
            Wire::Tachyon(me) => me,
            Wire::Rustls(s) => return Pin::new(s).poll_read(cx, buf),
        };
        loop {
            if me.pend_at < me.pend_end {
                let take = (me.pend_end - me.pend_at).min(buf.remaining());
                buf.put_slice(&me.raw[me.pend_at..me.pend_at + take]);
                me.pend_at += take;
                return Poll::Ready(Ok(()));
            }
            if me.eof {
                return Poll::Ready(Ok(()));
            }
            // Whatever we already hold comes first and only then the socket: a
            // socket hands us half a record all the time, so asking it only when
            // the buffer was short spins over the same bytes forever.
            let avail = me.raw.len() - me.rd;
            if me.direct_read {
                // The first direct Vision record can share a read with the
                // last outer TLS record. The write direction switches independently.
                if avail == 0 {
                    if me.rd != 0 {
                        me.raw = Vec::new();
                        me.rd = 0;
                    }
                    return Pin::new(&mut me.inner).poll_read(cx, buf);
                }
                let take = avail.min(buf.remaining());
                buf.put_slice(&me.raw[me.rd..me.rd + take]);
                me.rd += take;
                return Poll::Ready(Ok(()));
            }
            if avail >= 5 {
                let len = u16::from_be_bytes([me.raw[me.rd + 3], me.raw[me.rd + 4]]) as usize;
                // RFC 8446 §5.2: more than 2^14 + 256 is a record_overflow
                if len > core_tls::record::MAX_FRAGMENT + 256 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tls record over the length limit",
                    )));
                }
                if avail >= 5 + len {
                    let start = me.rd;
                    me.rd += 5 + len;
                    let (kind, plain) = me
                        .opener
                        .open_in_place(&mut me.raw[start..start + 5 + len])?;
                    match kind {
                        ContentType::ApplicationData if plain > 0 => {
                            me.pend_at = start + 5;
                            me.pend_end = start + 5 + plain;
                        }
                        // an alert ends the stream, close_notify or not: the
                        // reference has nothing left to say either way
                        ContentType::Alert => me.eof = true,
                        // a post-handshake message we do not keep, which is what
                        // the reference does with NewSessionTicket as well
                        _ => {}
                    }
                    continue;
                }
            }
            // Nothing is being handed over here, so what has been opened can go.
            if me.rd > 0 {
                if me.rd >= me.raw.len() {
                    me.raw.clear();
                } else {
                    me.raw.copy_within(me.rd.., 0);
                    me.raw.truncate(me.raw.len() - me.rd);
                }
                me.rd = 0;
                me.pend_at = 0;
                me.pend_end = 0;
            }
            // Read straight into the buffer's spare room: no zeroed scratch
            // array and no second copy.
            me.raw.reserve(CHUNK);
            let have = me.raw.len();
            let mut read = ReadBuf::uninit(me.raw.spare_capacity_mut());
            match Pin::new(&mut me.inner).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => {
                    let got = read.filled().len();
                    if got == 0 {
                        me.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    // SAFETY: the reader initialised exactly `got` bytes of the
                    // spare capacity, starting at `have`.
                    unsafe { me.raw.set_len(have + got) };
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    if me.raw.is_empty()
                        && me.raw.capacity() > CHUNK
                        && crate::hardware::is_memory_pressured()
                    {
                        me.raw = Vec::new();
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

/// Records sealed into one write at most: a few of them leave in one syscall.
const WRITE_RECORDS: usize = 4;

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = match &mut self.get_mut().wire {
            Wire::Tachyon(me) => me,
            Wire::Rustls(s) => return Pin::new(s).poll_write(cx, buf),
        };
        if me.direct_write {
            return Pin::new(&mut me.inner).poll_write(cx, buf);
        }
        // Nothing to seal is nothing written: reporting zero keeps a caller from
        // sealing an empty record.
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // A record holds 2^14 bytes of plaintext and no more (RFC 8446 §5.1), so
        // a caller with a megabyte in hand gets a short write and comes back for
        // the rest. That is what `AsyncWrite` allows, and it is the only honest
        // answer: sealing the whole buffer anyway puts a length in the header
        // that does not describe it.
        if me.taken == 0 {
            let take = buf
                .len()
                .min(WRITE_RECORDS * core_tls::record::MAX_FRAGMENT);
            for piece in buf[..take].chunks(core_tls::record::MAX_FRAGMENT) {
                if let Err(err) =
                    me.sealer
                        .seal_into(ContentType::ApplicationData, piece, &mut me.wbuf)
                {
                    return Poll::Ready(Err(err));
                }
            }
            me.taken = take;
        }
        match me.drain_out(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
        // only now are the promised bytes actually on the transport
        Poll::Ready(Ok(std::mem::take(&mut me.taken)))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = match &mut self.get_mut().wire {
            Wire::Tachyon(me) => me,
            Wire::Rustls(s) => return Pin::new(s).poll_flush(cx),
        };
        // poll_write only reports ready once the whole batch is out, so there is
        // never a part-written record to flush around
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = match &mut self.get_mut().wire {
            Wire::Tachyon(me) => me,
            Wire::Rustls(s) => return Pin::new(s).poll_shutdown(cx),
        };
        // A close_notify is what tells the client the tunnel ended cleanly
        // instead of the transport dying under it. rustls treats its absence as
        // a truncation and complains.
        // After Vision Direct the peer expects inner TLS records only.
        if !me.closed && !me.direct_write {
            me.closed = true;
            let _ = me
                .sealer
                .seal_into(ContentType::Alert, &CLOSE_NOTIFY, &mut me.wbuf);
        }
        match me.drain_out(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}
