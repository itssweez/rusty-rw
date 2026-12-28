//! FPTN client TLS: MD5 certificate pinning plus the FPTN session id.
//!
//! The reference client stamps a 32-byte legacy session id whose last 4 bytes
//! are `SHA1(htonl(now))[..4]` (see `utils::SetHandshakeSessionID` /
//! `GenerateFptnKey`). fptn-server rejects any other value by proxying the
//! connection away (`Session::IsRealityHandshake`), so the hello must carry
//! it. rustls generates its own random session id with no override hook, so
//! this module wraps the process `CryptoProvider`'s `SecureRandom` and
//! answers the first 32-byte fill of a handshake — which is exactly
//! `SessionId::random` in `client/hs.rs::ClientHelloInput::new` — with the
//! FPTN id.
//!
//! Pinned states are recycled through a small pool: `fill` only injects while
//! `armed`, and a released state disarms, so a recycled config can never leak
//! its id into another handshake.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use core_tls::rustls;
use core_tls::rustls::pki_types::{CertificateDer, IpAddr as PkiIpAddr, ServerName, UnixTime};
use md5::{Digest, Md5};
use sha1::Sha1;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::obfs::ObfsStream;

const SCHEMES: &[rustls::SignatureScheme] = &[
    rustls::SignatureScheme::ED25519,
    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
    rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
    rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
    rustls::SignatureScheme::RSA_PKCS1_SHA256,
    rustls::SignatureScheme::RSA_PKCS1_SHA384,
    rustls::SignatureScheme::RSA_PKCS1_SHA512,
    rustls::SignatureScheme::RSA_PSS_SHA256,
    rustls::SignatureScheme::RSA_PSS_SHA384,
    rustls::SignatureScheme::RSA_PSS_SHA512,
];


/// Pause between an obfuscated handshake and the first plaintext write; see
/// the comment at the flip in [`connect`]. The control plane pays it twice
/// per session (login + websocket), the data path never does.
const SETTLE_DELAY: Duration = Duration::from_millis(300);

/// `GenerateFptnKey`: SHA1 over the big-endian timestamp, first 4 bytes.
fn fptn_key(timestamp: u32) -> [u8; 4] {
    let mut hasher = Sha1::new();
    hasher.update(timestamp.to_be_bytes());
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

/// 32 random bytes with `SHA1(htonl(now))[..4]` in the last 4 bytes.
pub(crate) fn fptn_session_id(now: u32) -> [u8; 32] {
    let mut sid = [0u8; 32];
    crate::outbound::shadowsocks::crypto::random_bytes(&mut sid).expect("system random available");
    sid[28..32].copy_from_slice(&fptn_key(now));
    sid
}

/// Mode-2 decoy session id (`GenerateDecoyTlsSessionId2`): same key, but at
/// offset **14** — the reality-mode marker in `IsDecoyHandshakeSessionID2`
/// (offset 10 was the deprecated mode 1). The other 28 bytes are random, so
/// the id can never validate as a regular FPTN session id.
pub(crate) fn fptn_decoy_session_id(now: u32) -> [u8; 32] {
    let mut sid = [0u8; 32];
    crate::outbound::shadowsocks::crypto::random_bytes(&mut sid).expect("system random available");
    sid[14..18].copy_from_slice(&fptn_key(now));
    sid
}

/// Wall-clock seconds, the timestamp both the session id and the obfuscator
/// framing are derived from (server side: `TimeProvider::NowTimestamp`).
pub(crate) fn unix_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// Pooled per-handshake injection state.
#[derive(Debug)]
struct FptnRandom {
    armed: AtomicBool,
    sid: Mutex<[u8; 32]>,
    inner: &'static dyn rustls::crypto::SecureRandom,
}

impl rustls::crypto::SecureRandom for FptnRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        if buf.len() == 32 && self.armed.swap(false, Ordering::Relaxed) {
            buf.copy_from_slice(&*self.sid.lock().unwrap_or_else(|e| e.into_inner()));
            return Ok(());
        }
        self.inner.fill(buf)
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }
}

fn pool() -> &'static Mutex<Vec<&'static FptnRandom>> {
    static POOL: OnceLock<Mutex<Vec<&'static FptnRandom>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(Vec::new()))
}

/// Arm a pooled (or freshly leaked) state for one handshake.
/// ponytail: leaked items bounded by peak concurrent handshakes; recycle via pool with cap 64 — fine at this size.
fn acquire(sid: [u8; 32]) -> &'static FptnRandom {
    let mut free = pool().lock().unwrap_or_else(|e| e.into_inner());
    let state = free.pop().unwrap_or_else(|| {
        let base = core_tls::quic::configured_provider();
        Box::leak(Box::new(FptnRandom {
            armed: AtomicBool::new(false),
            sid: Mutex::new([0u8; 32]),
            inner: base.secure_random,
        }))
    });
    state
        .sid
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .copy_from_slice(&sid);
    state.armed.store(true, Ordering::Relaxed);
    state
}

fn release(state: &'static FptnRandom) {
    state.armed.store(false, Ordering::Relaxed);
    let mut p = pool().lock().unwrap_or_else(|e| e.into_inner());
    if p.len() < 64 {
        p.push(state);
    }
}

struct ArmedGuard(&'static FptnRandom);

impl Drop for ArmedGuard {
    fn drop(&mut self) {
        release(self.0);
    }
}

/// Accept-any verifier unless an MD5 fingerprint is pinned: the reference
/// client compares the leaf digest (`GetCertificateMD5Fingerprint`) and
/// skips chain validation entirely; an empty pin disables verification.
#[derive(Debug)]
struct Md5PinVerifier {
    expected: String,
}

fn md5_hex(cert: &CertificateDer<'_>) -> Option<String> {
    let mut hasher = Md5::new();
    hasher.update(cert.as_ref());
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

impl rustls::client::danger::ServerCertVerifier for Md5PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if self.expected.is_empty() {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        let got = md5_hex(end_entity).ok_or_else(|| {
            rustls::Error::General("fptn: failed to digest peer certificate".into())
        })?;
        if got == self.expected {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "fptn: certificate MD5 mismatch: expected {}, got {got}",
                self.expected
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // The leaf MD5 pin authenticates the endpoint; the handshake
        // signature check would be circular against an untrusted chain.
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        SCHEMES.to_vec()
    }
}

/// rustls server name for the configured SNI; an empty SNI sends no
/// extension (an IP literal is never rendered into SNI), and the pin
/// verifier never consults the name anyway.
fn server_name(sni: &str) -> io::Result<ServerName<'static>> {
    if sni.is_empty() {
        return Ok(ServerName::IpAddress(PkiIpAddr::V4(
            Ipv4Addr::UNSPECIFIED.into(),
        )));
    }
    ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::other(format!("fptn: invalid sni {sni:?}")))
}

/// Client config for one connection: TLS 1.2–1.3 (the reference range),
/// ALPN `h2, http/1.1` (as `CreateNewSslCtx` advertises), the injected
/// session id and the MD5 pin.
fn client_config(md5: &str, state: &'static FptnRandom) -> io::Result<Arc<rustls::ClientConfig>> {
    let base = core_tls::quic::configured_provider();
    // Reference `CreateNewSslCtx` group order: X25519MLKEM768 first (the
    // draft-ietf-tls-ecdhe-mlkem hybrid), then the classical groups. The
    // hybrid is first *and* X25519 is listed separately, so rustls emits a
    // Chrome-sized hybrid key share (1216 B) plus a standalone X25519 entry
    // and falls back without HelloRetryRequest when the server has no
    // ML-KEM support.
    let mut kx_groups = vec![&core_crypto::X25519MLKEM768 as &dyn rustls::crypto::SupportedKxGroup];
    kx_groups.extend(base.kx_groups.iter().copied());
    let provider = rustls::crypto::CryptoProvider {
        cipher_suites: base.cipher_suites.clone(),
        kx_groups,
        signature_verification_algorithms: base.signature_verification_algorithms,
        secure_random: state,
        key_provider: base.key_provider,
    };
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("fptn: protocol versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Md5PinVerifier {
            expected: md5.to_ascii_lowercase(),
        }))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Boxed transport under TLS: plain TCP or the obfuscating wrapper
/// (`AnyStream` = `Box<dyn ProxyStream>` — a single trait, so it can be a
/// trait object where `AsyncRead + AsyncWrite` cannot).
pub(crate) type BoxStream = crate::inbound::AnyStream;
/// Established FPTN TLS session.
pub(crate) type FptnTls = TlsStream<BoxStream>;

/// TCP connect + TLS handshake with the FPTN session id and MD5 pin.
///
/// - `Obfuscation::None` (`kSni`): plain TCP, plain TLS.
/// - `Obfuscation::Tls` (`kTlsObfuscator`): the handshake travels inside
///   TlsObfuscator2 frames; the server then skips the session-id / probing
///   checks.
/// - `Obfuscation::Reality(_)` (`kSniRealityMode*`): raw decoy handshake
///   first ([`super::reality::fake_handshake`]), then the real handshake
///   inside TlsObfuscator2 frames.
pub(crate) async fn connect(
    server: SocketAddr,
    sni: &str,
    md5: &str,
    obfuscation: super::Obfuscation,
) -> io::Result<FptnTls> {
    use super::Obfuscation;
    let state = acquire(fptn_session_id(unix_now()));
    let _armed = ArmedGuard(state);
    let config = client_config(md5, state)?;
    let name = server_name(sni)?;
    let mut stream = TcpStream::connect(server).await?;
    let _ = stream.set_nodelay(true);
    let is_reality = matches!(obfuscation, Obfuscation::Reality(_));
    if let Obfuscation::Reality(profile) = obfuscation {
        super::reality::fake_handshake(&mut stream, profile, sni).await?;
    }
    let connector = TlsConnector::from(config);
    let tls = if obfuscation.is_obfuscated() {
        let (obfs, plain) = ObfsStream::new(stream);
        if is_reality {
            // Reference websocket path: attach the obfuscator after the
            // decoy flight, pause 150 ms, then run the real handshake.
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let tls = connector
            .connect(name, Box::new(obfs) as BoxStream)
            .await
            .map_err(|e| io::Error::other(format!("fptn: tls handshake: {e}")))?;
        // The handshake is done: the server clears its obfuscator right after
        // ITS async_handshake, but bytes that reach the socket before that
        // moment are appended to the obfuscator's input buffer and never
        // delivered to TLS (they wait for a frame header that never comes).
        // The server then hangs waiting for the request while we wait for the
        // response. Measured: 0ms always loses the race, 100ms wins — give
        // the server a comfortable window before the first plaintext write.
        plain.store(true, Ordering::Relaxed);
        tokio::time::sleep(SETTLE_DELAY).await;
        tls
    } else {
        connector
            .connect(name, Box::new(stream) as BoxStream)
            .await
            .map_err(|e| io::Error::other(format!("fptn: tls handshake: {e}")))?
    };
    Ok(tls)
}

/// Diagnostic: format a session id as lowercase hex (error messages).
#[allow(dead_code)]
pub(crate) fn session_id_hex(sid: &[u8; 32]) -> String {
    sid.iter().map(|b| format!("{b:02x}")).collect()
}
