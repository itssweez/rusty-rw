//! The server half of a TLS 1.3 handshake (RFC 8446 §4.1), over any transport.
//!
//! The mirror of [`crate::client`]: a ClientHello in, a ServerHello and a
//! sealed flight out, then the client's Finished. No resumption, no
//! HelloRetryRequest, no client certificates -- the cases a proxy's inbound
//! actually meets.
//!
//! Every message joins the transcript as it is *processed*, never as it is
//! built, for the same reason the client is written that way: the transcript
//! hash is what CertificateVerify and Finished are computed over.

mod ech;
pub use ech::EchKey;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::sign::{CertifiedKey, SigningKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::client::Stream;
use crate::keyshare::{Shares, X25519};
use crate::messages;
use crate::record::{self, ContentType, Opener, Sealer};
use crate::tls13::{Hash, KeySchedule};

fn bad(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.into())
}

fn entropy(into: &mut [u8]) -> std::io::Result<()> {
    getrandom::fill(into).map_err(|e| bad(format!("no entropy: {e}")))
}

/// What the caller configures. A server with no certificate cannot be built,
/// which is the same rule the client half keeps about trust.
/// What a negotiated TLS 1.3 suite fixes: the hash its key schedule runs on and
/// the length of its record key.
///
/// Two bugs lived in this table and neither showed up in a test, because the only
/// client the bench ever used is Go, and Go asks for AES-128-GCM first. The
/// SHA-384 suite kept a SHA-256 schedule and every client that prefers it got
/// `bad record mac`; ChaCha20-Poly1305 was handed AES-128's 16-byte key and could
/// not seal anything at all.
fn suite_params(suite: u16) -> (Hash, usize) {
    match suite {
        // TLS_AES_256_GCM_SHA384: SHA-384 throughout, 32-byte key.
        0x1302 => (Hash::Sha384, 32),
        // TLS_CHACHA20_POLY1305_SHA256 hashes with SHA-256, like AES-128-GCM, but
        // its key is 32 bytes and not 16.
        0x1303 => (Hash::Sha256, 32),
        // TLS_AES_128_GCM_SHA256
        _ => (Hash::Sha256, 16),
    }
}

pub struct ServerReality {
    pub mldsa65_signer: Option<crate::reality::MlDsa65Signer>,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub server_names: Vec<String>,
    pub min_client_version: [u8; 3],
    pub max_client_version: [u8; 3],
    pub max_time_difference: Duration,
}

impl ServerReality {
    fn check_client(&self, id: &[u8; 16], now: Duration) -> std::io::Result<()> {
        let version: [u8; 3] = id[..3].try_into().unwrap();
        if !(self.min_client_version..=self.max_client_version).contains(&version) {
            return Err(bad("unsupported reality version"));
        }
        let timestamp = u32::from_be_bytes(id[4..8].try_into().unwrap());
        let diff = now.abs_diff(Duration::from_secs(u64::from(timestamp)));
        if !self.max_time_difference.is_zero() && diff > self.max_time_difference {
            return Err(bad("reality timestamp out of range"));
        }
        if !self.short_ids.iter().any(|expected| id[8..] == *expected) {
            return Err(bad("reality short_id mismatch"));
        }
        Ok(())
    }
}

pub struct Config {
    /// the chain to send, leaf first, DER
    pub chain: Vec<Vec<u8>>,
    /// the key the leaf belongs to
    pub key: Option<Arc<dyn SigningKey>>,
    /// protocols to pick from, in the order of preference; empty means none
    pub alpn: Vec<Vec<u8>>,
    /// cipher suites to accept/prefer, in order; empty means defaults [0x1301, 0x1303, 0x1302]
    pub cipher_suites: Vec<u16>,
    /// optional REALITY server configuration
    pub reality: Option<Arc<ServerReality>>,
}

/// Select the current identity only once, after receiving the ClientHello.
pub trait CertificateResolver: Send + Sync {
    fn ech_keys(&self) -> &[EchKey] {
        &[]
    }

    fn for_sni(&self, name: &str) -> Option<Arc<CertifiedKey>>;
}

/// One handshake. [`Handshake::run`] is the whole thing.
pub struct Handshake {
    config: Config,
    resolver: Option<Arc<dyn CertificateResolver>>,
    selected: Option<Arc<CertifiedKey>>,
    rejected_hello: Option<Vec<u8>>,
    shares: Shares,
    pub suite: u16,
    hash: Hash,
    key_len: usize,
    schedule: KeySchedule,
    /// the handshake messages in order, without their record headers
    transcript: Vec<u8>,
    /// plaintext of records already decrypted, not yet a whole message
    pending: Vec<u8>,
    /// the handshake keys, in both directions
    sealer: Option<Sealer>,
    opener: Option<Opener>,
    /// the protocol the client offered and we picked, if any
    pub alpn: Option<Vec<u8>>,
    pub server_name: String,
    /// the application keys, once the client's Finished is in
    pub application: Option<(Sealer, Opener)>,
}

impl Handshake {
    pub fn new(config: Config) -> std::io::Result<Self> {
        Self::with_resolver(config, None)
    }

    pub fn with_resolver(
        config: Config,
        resolver: Option<Arc<dyn CertificateResolver>>,
    ) -> std::io::Result<Self> {
        if config.reality.is_some() && resolver.is_some() {
            return Err(bad("REALITY supplies its own certificate"));
        }
        if config.reality.is_none() && resolver.is_none() {
            if config.chain.is_empty() {
                return Err(bad("a server needs a certificate chain"));
            }
            if config.key.is_none() {
                return Err(bad("a server needs a signing key"));
            }
        }
        // The share is generated the same way the client's is: a key_share body
        // naming the groups we serve, with the captured bytes left as noise.
        let mut body = Vec::with_capacity(8);
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&X25519.to_be_bytes());
        body.extend_from_slice(&32u16.to_be_bytes());
        body.extend_from_slice(&[0u8; 32]);
        Ok(Handshake {
            shares: Shares::for_body(&body)?,
            config,
            resolver,
            selected: None,
            rejected_hello: None,
            suite: 0x1301,
            hash: Hash::Sha256,
            key_len: 16,
            schedule: KeySchedule::new(Hash::Sha256, &[]),
            transcript: Vec::new(),
            pending: Vec::new(),
            sealer: None,
            opener: None,
            alpn: None,
            server_name: String::new(),
            application: None,
        })
    }

    /// The whole handshake: read the hello, answer it, take the client's
    /// Finished, and leave the application keys ready.
    pub async fn run(&mut self, stream: &mut (dyn Stream + '_)) -> std::io::Result<()> {
        self.run_with_batching(stream, false).await
    }

    /// Only batch on transports that do not use write boundaries for framing.
    pub async fn run_with_batching(
        &mut self,
        stream: &mut (dyn Stream + '_),
        batch: bool,
    ) -> std::io::Result<()> {
        let prefix = if batch {
            let [mut hello, ccs] = self.hello_records(stream).await?;
            hello.extend_from_slice(&ccs);
            hello
        } else {
            self.read_hello(stream).await?;
            Vec::new()
        };
        self.write_flight(stream, prefix).await?;
        self.read_client_finished(stream).await
    }

    fn transcript_hash(&self) -> Vec<u8> {
        self.hash.digest(&self.transcript)
    }

    fn record(&mut self, kind: u8, body: &[u8]) {
        self.transcript.push(kind);
        self.transcript
            .extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        self.transcript.extend_from_slice(body);
    }

    /// Only a rejection before the first server write can be forwarded intact.
    pub fn take_rejected_hello(&mut self) -> Option<Vec<u8>> {
        self.rejected_hello.take()
    }

    /// The ClientHello: its suites, its key share, its session id, its ALPN.
    pub async fn read_hello(&mut self, stream: &mut (dyn Stream + '_)) -> std::io::Result<()> {
        for record in self.hello_records(stream).await? {
            stream.write_all(&record).await?;
        }
        stream.flush().await
    }

    async fn hello_records(
        &mut self,
        stream: &mut (dyn Stream + '_),
    ) -> std::io::Result<[Vec<u8>; 2]> {
        let mut raw = read_record(stream, true).await?;
        let joined = join_client_hello(stream, &mut raw).await?;
        let hello = match self.prepare_hello(joined.as_deref().unwrap_or(&raw)) {
            Ok(hello) => hello,
            Err(error) => {
                if self.config.reality.is_some() {
                    self.rejected_hello = Some(raw);
                }
                return Err(error);
            }
        };
        Ok([
            record::plaintext_record(ContentType::Handshake, &hello, record::VERSION_1_3)?,
            record::plaintext_record(ContentType::ChangeCipherSpec, &[0x01], record::VERSION_1_3)?,
        ])
    }

    fn prepare_hello(&mut self, raw: &[u8]) -> std::io::Result<Vec<u8>> {
        if raw[0] != ContentType::Handshake as u8 {
            return Err(bad("the first record from the client is not a handshake"));
        }
        // the hello parser already reads the session id and the share out of the
        // record, which is the same walk this state machine would do by hand
        let keys = self
            .resolver
            .as_ref()
            .map(|r| r.ech_keys())
            .unwrap_or_default();
        let inner = ech::open(keys, raw)?;
        let raw = inner.as_deref().unwrap_or(raw);
        let parsed = crate::hello::parse_record(raw)?;
        if let Some(reality) = &self.config.reality
            && !reality.server_names.is_empty()
            && !reality.server_names.contains(&parsed.sni)
        {
            return Err(bad("reality server_name mismatch"));
        }
        if let Some(resolver) = self.resolver.take() {
            let pair = resolver
                .for_sni(&parsed.sni)
                .ok_or_else(|| bad("unknown TLS server name"))?;
            self.config.key = Some(pair.key.clone());
            self.selected = Some(pair);
        }
        self.server_name = parsed.sni;
        // the transcript starts with the hello exactly as it arrived
        self.transcript.extend_from_slice(&raw[5..]);
        let message = messages::take_message(&mut &raw[5..])?;
        let kind = message.kind;

        if kind != messages::HANDSHAKE_CLIENT_HELLO {
            return Err(bad("the first message is not a ClientHello"));
        }
        let hello = ClientHello::parse(message.body)?;

        // supported_versions: TLS 1.3 is the only thing here
        let versions = hello
            .extension(0x002b)
            .ok_or_else(|| bad("the client offered no supported_versions"))?;
        let mut list = messages::Reader::new(versions);
        let mut offered = messages::Reader::new(list.vec8()?);
        list.end("supported_versions")?;
        let mut tls13 = false;
        while !offered.is_empty() {
            let version = offered.u16()?;
            if inner.is_some() && version < 0x0304 {
                return Err(bad("ECH requires TLS 1.3 or newer"));
            }
            tls13 |= version == 0x0304;
        }
        if !tls13 {
            return Err(bad("the client does not speak TLS 1.3"));
        }

        // cipher suites, in our order of preference
        let allowed = if self.config.cipher_suites.is_empty() {
            &[0x1301u16, 0x1303, 0x1302][..]
        } else {
            &self.config.cipher_suites[..]
        };
        self.suite = *allowed
            .iter()
            .find(|id| hello.suites.contains(id))
            .ok_or_else(|| bad("the client offered no cipher suite we serve"))?;
        let (hash, key_len) = suite_params(self.suite);
        self.hash = hash;
        self.key_len = key_len;
        // The schedule has to be rebuilt on the negotiated hash, not just told
        // about it: every secret in it, the early one included, was extracted with
        // the hash it was built with. Left on SHA-256 under a SHA-384 suite it
        // derives keys the peer cannot reproduce, and the first sealed flight comes
        // back as `bad record mac` -- from the client, which Go never sends because
        // Go asks for AES-128-GCM first and this stack used to take the client's
        // order, so only openssl, curl and browsers ever chose the broken suite.
        self.schedule = KeySchedule::new(hash, &[]);

        // key share: X25519 only, which is all a proxy inbound needs
        let peer = parsed
            .x25519_public
            .ok_or_else(|| bad("the client sent no X25519 key share"))?;
        let secret = self.shares.complete(X25519, &peer)?;

        let reality_auth = if let Some(reality) = &self.config.reality {
            if parsed.session_id.len() != 32 {
                return Err(bad("invalid reality session id length"));
            }
            let mut client_random = [0u8; 32];
            client_random.copy_from_slice(&raw[11..43]);

            let server_secret = x25519_dalek::StaticSecret::from(reality.private_key);
            let peer_public = x25519_dalek::PublicKey::from(peer);
            let shared_secret = server_secret.diffie_hellman(&peer_public);
            let auth_key = crate::reality::auth_key(shared_secret.as_bytes(), &client_random);

            let opened = crate::reality::open_session_id(raw, &auth_key)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            reality.check_client(&opened, now)?;

            Some(auth_key)
        } else {
            None
        };

        // ALPN: our order decides, and only if the client asked
        let offered = alpn_list(hello.extension(0x0010).unwrap_or_default());
        if let Some(ours) = self
            .config
            .alpn
            .iter()
            .find(|ours| offered.iter().any(|theirs| theirs == *ours))
        {
            self.alpn = Some(ours.clone());
        }

        // ServerHello, then the keys it implies
        let mut random = [0u8; 32];
        entropy(&mut random)?;
        let our_share = self
            .shares
            .public(X25519)
            .ok_or_else(|| bad("no share of our own for the group we serve"))?
            .to_vec();
        let mut extensions = Vec::new();
        push_extension(&mut extensions, 0x002b, &[0x03, 0x04]);
        let mut share = Vec::with_capacity(38);
        share.extend_from_slice(&X25519.to_be_bytes());
        share.extend_from_slice(&32u16.to_be_bytes());
        share.extend_from_slice(&our_share);
        push_extension(&mut extensions, 0x0033, &share);

        let mut server_hello = Vec::with_capacity(64 + hello.session_id.len());
        server_hello.extend_from_slice(&[0x03, 0x03]); // legacy_version
        server_hello.extend_from_slice(&random);
        server_hello.push(hello.session_id.len() as u8);
        server_hello.extend_from_slice(&hello.session_id);
        server_hello.extend_from_slice(&self.suite.to_be_bytes());
        server_hello.push(0x00); // no compression
        server_hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        server_hello.extend_from_slice(&extensions);
        if inner.is_some() {
            // The confirmation covers the inner transcript and a zeroed confirmation slot.
            server_hello[26..34].fill(0);
            let start = self.transcript.len();
            self.record(messages::HANDSHAKE_SERVER_HELLO, &server_hello);
            let confirmation = crate::tls13::expand_label(
                hash,
                &hash.extract(&[], &parsed.random),
                b"ech accept confirmation",
                &self.transcript_hash(),
                8,
            );
            self.transcript.truncate(start);
            server_hello[26..34].copy_from_slice(&confirmation);
        }
        self.record(messages::HANDSHAKE_SERVER_HELLO, &server_hello);

        if let (Some(auth_key), Some(reality)) = (reality_auth, &self.config.reality) {
            let (signing_key, ed25519_pub) = core_crypto::sign::Ed25519SigningKey::generate();
            let cert_der = crate::reality::build_reality_certificate(
                &ed25519_pub,
                &auth_key,
                &self.transcript,
                reality.mldsa65_signer.as_ref(),
            )?;
            self.config.chain = vec![cert_der];
            self.config.key = Some(Arc::new(signing_key));
        }

        self.schedule
            .enter_handshake(&secret, &self.transcript_hash());
        let client = KeySchedule::traffic_keys(
            &self.schedule.client_handshake_traffic(),
            self.hash,
            self.key_len,
        );
        let server = KeySchedule::traffic_keys(
            &self.schedule.server_handshake_traffic(),
            self.hash,
            self.key_len,
        );
        self.opener = Some(Opener::new(self.suite_id(), client));
        self.sealer = Some(Sealer::new(self.suite_id(), server));

        // The hello goes out in the clear, and so does the compatibility
        // ChangeCipherSpec every client is told to ignore. The message header
        // goes inside the record, which is why it is framed here. The ServerHello
        // record carries 0x0303 -- the one TLS 1.3 message that is not in the
        // clear has to look like the version it is, and so does the CCS: Go's
        // crypto/tls (sing-box) rejects a 0x0301 record once 1.2 is in play.
        let mut framed_hello = vec![messages::HANDSHAKE_SERVER_HELLO];
        framed_hello.extend_from_slice(&(server_hello.len() as u32).to_be_bytes()[1..]);
        framed_hello.extend_from_slice(&server_hello);
        Ok(framed_hello)
    }

    fn suite_id(&self) -> rustls::CipherSuite {
        match self.suite {
            0x1302 => rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            0x1303 => rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            _ => rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        }
    }

    /// EncryptedExtensions, Certificate, CertificateVerify, Finished, sealed
    /// under the server's handshake keys.
    async fn write_flight(
        &mut self,
        stream: &mut (dyn Stream + '_),
        mut wire: Vec<u8>,
    ) -> std::io::Result<()> {
        // EncryptedExtensions: the ALPN we picked, if we picked one
        let mut extensions = Vec::new();
        if let Some(alpn) = self.alpn.clone() {
            let mut body = Vec::with_capacity(3 + alpn.len());
            // the list length covers each name plus its one-byte prefix, and
            // getting that wrong is a truncated extension rather than a
            // rejected protocol
            body.extend_from_slice(&((alpn.len() + 1) as u16).to_be_bytes());
            body.push(alpn.len() as u8);
            body.extend_from_slice(&alpn);
            push_extension(&mut extensions, 0x0010, &body);
        }
        // the message body is the extensions vector *with its length prefix*, even
        // when it is empty: a body of zero bytes leaves the peer reading a u16
        // that is not there, which is a decode_error and nothing more useful
        let mut encrypted_extensions = (extensions.len() as u16).to_be_bytes().to_vec();
        encrypted_extensions.extend_from_slice(&extensions);
        self.record(
            messages::HANDSHAKE_ENCRYPTED_EXTENSIONS,
            &encrypted_extensions,
        );

        // Certificate: an empty request context, then the chain
        let mut chain = Vec::new();
        let mut append = |der: &[u8]| {
            chain.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
            chain.extend_from_slice(der);
            chain.extend_from_slice(&0u16.to_be_bytes());
        };
        if let Some(pair) = &self.selected {
            for der in &pair.cert {
                append(der);
            }
        } else {
            for der in &self.config.chain {
                append(der);
            }
        }
        let mut certificate = vec![0x00];
        certificate.extend_from_slice(&(chain.len() as u32).to_be_bytes()[1..]);
        certificate.extend_from_slice(&chain);
        self.record(messages::HANDSHAKE_CERTIFICATE, &certificate);

        // CertificateVerify over the transcript so far
        // `true` is the server's own context: the client passes the same flag to check
        // the signature we are about to write, so `false` here signs the client's
        // string and every peer rejects the flight
        let signed = messages::certificate_verify_input(&self.transcript_hash(), true);
        let signer = self
            .config
            .key
            .as_ref()
            .ok_or_else(|| bad("the server has no signing key"))?
            .choose_scheme(&[
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::RSA_PSS_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA512,
            ])
            .ok_or_else(|| bad("the certificate key cannot sign for TLS 1.3"))?;
        let scheme = signer.scheme();
        let signature = signer
            .sign(&signed)
            .map_err(|e| bad(format!("the certificate key failed to sign: {e}")))?;
        let mut verify = scheme.to_array().to_vec();
        verify.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        verify.extend_from_slice(&signature);
        self.record(messages::HANDSHAKE_CERTIFICATE_VERIFY, &verify);

        // Finished over the transcript through the CertificateVerify
        let finished = KeySchedule::finished(
            &self.schedule.server_handshake_traffic(),
            &self.transcript_hash(),
            self.hash,
        );
        self.record(messages::HANDSHAKE_FINISHED, &finished);

        // Both application secrets come from the transcript through *our* Finished,
        // not through the client's. RFC 8446 §7.1 derives the server's from the
        // client's Finished, and rustls -- the peer we are measured against --
        // derives both from the server's. The client's half of the codebase says
        // the same thing at the same decision.
        self.schedule.enter_application(&self.transcript_hash());
        let server_application = KeySchedule::traffic_keys(
            &self.schedule.server_application_traffic(),
            self.hash,
            self.key_len,
        );
        let client_application = KeySchedule::traffic_keys(
            &self.schedule.client_application_traffic(),
            self.hash,
            self.key_len,
        );

        let mut flight = Vec::new();
        push_message(
            &mut flight,
            messages::HANDSHAKE_ENCRYPTED_EXTENSIONS,
            &encrypted_extensions,
        );
        push_message(&mut flight, messages::HANDSHAKE_CERTIFICATE, &certificate);
        push_message(&mut flight, messages::HANDSHAKE_CERTIFICATE_VERIFY, &verify);
        push_message(&mut flight, messages::HANDSHAKE_FINISHED, &finished);

        let sealer = self.sealer.as_mut().expect("handshake keys are set");
        for chunk in flight.chunks(record::MAX_FRAGMENT) {
            sealer.seal_into(ContentType::Handshake, chunk, &mut wire)?;
            stream.write_all(&wire).await?;
            wire.clear();
        }
        drop(wire);
        stream.flush().await?;

        // both directions are ready; the read side keeps the handshake keys until the
        // client's Finished, and the keys do not change after it
        self.application = Some((
            Sealer::new(self.suite_id(), server_application),
            Opener::new(self.suite_id(), client_application),
        ));
        Ok(())
    }

    /// The client's Finished, and with it the application keys in both
    /// directions.
    async fn read_client_finished(
        &mut self,
        stream: &mut (dyn Stream + '_),
    ) -> std::io::Result<()> {
        let body = self.next_message(stream).await?;
        if body.0 != messages::HANDSHAKE_FINISHED {
            return Err(bad(format!(
                "the client's flight ended with message {} instead of a Finished",
                body.0
            )));
        }
        let expected = KeySchedule::finished(
            &self.schedule.client_handshake_traffic(),
            &self.transcript_hash(),
            self.hash,
        );
        let got = messages::Finished::parse(&body.1)?;
        if got.verify_data != expected {
            return Err(bad("the client's Finished did not verify"));
        }
        self.record(messages::HANDSHAKE_FINISHED, &body.1);
        // the application keys were derived in write_flight and do not move:
        // they hang off the transcript through *our* Finished, which is where
        // rustls derives them too
        Ok(())
    }

    /// The next handshake message, reassembled across records and decrypted at
    /// whatever level the handshake is on.
    async fn next_message(
        &mut self,
        stream: &mut (dyn Stream + '_),
    ) -> std::io::Result<(u8, Vec<u8>)> {
        loop {
            if self.pending.len() >= 4 {
                let len = ((self.pending[1] as usize) << 16)
                    | ((self.pending[2] as usize) << 8)
                    | self.pending[3] as usize;
                if self.pending.len() >= 4 + len {
                    let kind = self.pending[0];
                    let body = self.pending[4..4 + len].to_vec();
                    self.pending.drain(..4 + len);
                    return Ok((kind, body));
                }
            }
            let raw = read_record(stream, false).await?;
            match ContentType::from_byte(raw[0])? {
                ContentType::ChangeCipherSpec => continue,
                // A plaintext alert is seven bytes: five of header and the two of
                // description. It is what a client sends when it has already given
                // up on our flight, and its description is the only useful line
                // there is -- handed to the opener it comes back as "short record",
                // which says nothing about what the client objected to.
                ContentType::Alert if raw.len() < 5 + 16 => {
                    return Err(bad(format!(
                        "the client sent a plaintext alert {:?}",
                        &raw[5..]
                    )));
                }
                outer => {
                    let (kind, plaintext) = match &mut self.opener {
                        None => {
                            if outer != ContentType::Handshake {
                                return Err(bad(
                                    "a plaintext record from the client is not a handshake",
                                ));
                            }
                            (ContentType::Handshake, raw[5..].to_vec())
                        }
                        Some(opener) => opener.open(&raw)?,
                    };
                    match kind {
                        ContentType::Handshake => self.pending.extend_from_slice(&plaintext),
                        ContentType::Alert => {
                            // the level and the description, because "the client
                            // hung up" is not what an operator can act on
                            return Err(bad(format!("the client sent an alert {plaintext:?}")));
                        }
                        _ => return Err(bad("application data before the handshake finished")),
                    }
                }
            }
        }
    }
}

/// A TLS handshake message can span records. Keep the original framing for
/// fallback and allocate a second buffer only when the hello is split.
async fn join_client_hello(
    stream: &mut (dyn Stream + '_),
    wire: &mut Vec<u8>,
) -> std::io::Result<Option<Vec<u8>>> {
    if wire.get(5) != Some(&messages::HANDSHAKE_CLIENT_HELLO) {
        return Ok(None);
    }
    let mut joined: Option<Vec<u8>> = None;
    // Bound both record overhead and the length accepted by the hello parser.
    for _ in 1..16 {
        let bytes = joined.as_ref().unwrap_or(wire);
        if bytes.len() >= 9 {
            let size = u32::from_be_bytes([0, bytes[6], bytes[7], bytes[8]]) as usize;
            if bytes.len() >= size + 9 || size + 4 > u16::MAX as usize {
                break;
            }
        }
        let next = read_record(stream, true).await?;
        let bytes = joined.get_or_insert_with(|| wire.clone());
        wire.extend_from_slice(&next);
        if next.len() == 5 || bytes.len() + next.len() - 10 > u16::MAX as usize {
            break;
        }
        bytes.extend_from_slice(&next[5..]);
        let len = (bytes.len() - 5) as u16;
        bytes[3..5].copy_from_slice(&len.to_be_bytes());
    }
    Ok(joined)
}

async fn read_record(stream: &mut (dyn Stream + '_), first: bool) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    // Plain HTTP and invalid record lengths must not stall waiting for a TLS body.
    if first
        && (header[0] != ContentType::Handshake as u8
            || header[1] != 3
            || len > record::MAX_FRAGMENT)
    {
        return Ok(header.to_vec());
    }
    let mut out = Vec::with_capacity(5 + len);
    out.extend_from_slice(&header);
    out.resize(5 + len, 0);
    stream.read_exact(&mut out[5..]).await?;
    Ok(out)
}

fn push_extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn push_message(out: &mut Vec<u8>, kind: u8, body: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
}

/// The pieces of a ClientHello a server has to answer: the session id to echo,
/// the suites the client speaks, and what it offered in extensions.
struct ClientHello {
    session_id: Vec<u8>,
    suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl ClientHello {
    /// One walk in order: every field of a hello is length-prefixed, so the
    /// cursor and the prefixes are the whole grammar. Walking from the end
    /// backwards instead -- which is what this did first -- reads the tail of
    /// the last extension as a length and gives up on every hello.
    fn parse(body: &[u8]) -> std::io::Result<Self> {
        let mut reader = messages::Reader::new(body);
        let _legacy_version = reader.take(2)?;
        let _random = reader.take(32)?;
        let session_id = reader.vec8()?.to_vec();
        let suites_body = reader.sub16()?;
        let mut suites = Vec::new();
        let mut step = 0;
        while step + 1 < suites_body.remaining() {
            suites.push(u16::from_be_bytes([
                suites_body.rest()[step],
                suites_body.rest()[step + 1],
            ]));
            step += 2;
        }
        let _compression = reader.vec8()?;
        let mut extensions = Vec::new();
        if !reader.is_empty() {
            let mut list = reader.sub16()?;
            while !list.is_empty() {
                let kind = list.u16()?;
                let data = list.sub16()?;
                extensions.push((kind, data.rest().to_vec()));
            }
        }
        reader.end("ClientHello")?;
        Ok(ClientHello {
            session_id,
            suites,
            extensions,
        })
    }

    fn extension(&self, want: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(kind, _)| *kind == want)
            .map(|(_, data)| data.as_slice())
    }
}

/// The protocol names out of an ALPN extension body.
fn alpn_list(body: &[u8]) -> Vec<Vec<u8>> {
    let mut reader = messages::Reader::new(body);
    let Ok(list) = reader.sub16() else {
        return Vec::new();
    };
    let mut inner = messages::Reader::new(list.rest());
    let mut out = Vec::new();
    while !inner.is_empty() {
        match inner.vec8() {
            Ok(name) => out.push(name.to_vec()),
            Err(_) => break,
        }
    }
    out
}
