//! VLESS `encryption` layer (`mlkem768x25519plus`, SPEC 032) — the
//! post-quantum handshake that sits inside VLESS, above the transport and
//! independent of TLS. Ported from sing-box-lx `protocol/vless/encryption/`
//! (itself ported from starifly/sing-box, GPL-3.0): `common.go` (frame codec
//! + AEAD), `client.go` (handshake), `lx_support.go`, `xor.go`.
//!
//! Wire summary (client side):
//! - Client Hello: `iv(16) ‖ relays ‖ [len‖pfsPublicKey]nfsAEAD ‖
//!   [len‖padding]nfsAEAD`, relay per key: ephemeral x25519 public key (32)
//!   or ML-KEM-768 ciphertext (1088) plus 32-byte hash-chain links.
//! - Server Hello: `[pfsPublicKey(1088+32)]nfsAEAD@MaxNonce ‖ [ticket(32)] ‖
//!   [len‖padding]`, then `[len]nfsAEAD` client padding echo.
//! - `unitedKey = pfsKey ‖ nfsKey` (pfs = mlkem768 ‖ x25519 shared secrets).
//!   Record AEAD = blake3.DeriveKey(ctx); ctx = our pfsPublicKey (uplink),
//!   peer pfsPublicKey (downlink), the 16-byte server random (0-RTT) or the
//!   sealed ticket (0-RTT downlink). Counters start at zero and increment
//!   before each use (RFC-style record AEAD).
//! - Appearance `random` (xorMode 2) XORs only the 5-byte record headers
//!   after the handshake, with AES-CTR keyed by blake3("VLESS", unitedKey).
//!
//! Record re-keying at the max nonce (reference `MaxNonce` swap) is omitted:
//! it triggers after 2⁹⁶ records on one connection.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

mod server;
pub(crate) use server::ServerInstance;
use std::task::{Context, Poll};

use aes::cipher::{KeyIvInit, StreamCipher};
use bytes::BytesMut;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::blake3;
use crate::inbound::AnyStream;

use aes::cipher::KeyInit as AeadKeyInit;
use core_crypto::fastgcm::Gcm;
use ml_kem::kem::EncapsulationKey;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::RngCore;

/// OS RNG adapter for ML-KEM (rand_core 0.6).
#[derive(Debug)]
pub(crate) struct OsRngCore;
impl RngCore for OsRngCore {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        rand_fill(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl rand_core::CryptoRng for OsRngCore {}

type ChaCha20Poly1305 = chacha20poly1305::ChaCha20Poly1305;
type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

const MAX_NONCE: [u8; 12] = [0xff; 12];
const RELAY_HASH_LEN: usize = 32;
const MLKEM_EK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;
const X25519_PUB_LEN: usize = 32;
const RECORD_HEADER: usize = 5;

fn rand_fill(buf: &mut [u8]) {
    getrandom::fill(buf).expect("system randomness unavailable");
}

fn rand_int(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let mut b = [0u8; 8];
    rand_fill(&mut b);
    (u64::from_le_bytes(b) % n as u64) as usize
}

fn rand_between(from: i64, to: i64) -> i64 {
    if from >= to {
        return from;
    }
    from + (rand_int((to - from) as usize) as i64)
}

// --- blake3 helpers (reference uses lukechampine.com/blake3) ----------------

fn derive_key_aead(ctx: &[u8], key: &[u8]) -> [u8; 32] {
    // The reference passes the ctx as a Go string — raw bytes preserved
    // (Go strings hold arbitrary bytes: pfs pubkey, server random), and our
    // derive hashes context bytes directly, like Go's string(byte-slice).
    blake3::derive_key_bytes(ctx, key)
}

fn blake3_sum256(data: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(data);
    h.finalize().into()
}

/// AES-CTR stream keyed by blake3("VLESS", key) — `NewCTR` in the reference.
fn new_ctr(key: &[u8], iv: &[u8]) -> Aes256Ctr {
    // context "VLESS" is valid UTF-8 — plain derive_key is fine here.
    let k: [u8; 32] = blake3::derive_key("VLESS", key);
    Aes256Ctr::new(
        aes::cipher::generic_array::GenericArray::from_slice(&k),
        iv.into(),
    )
}

// --- record AEAD ------------------------------------------------------------

enum RecordAead {
    Aes(Gcm),
    Cha(Box<ChaCha20Poly1305>),
}

impl RecordAead {
    fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        let k = derive_key_aead(ctx, key);
        if use_aes {
            RecordAead::Aes(Gcm::new(&k))
        } else {
            RecordAead::Cha(Box::new(ChaCha20Poly1305::new_from_slice(&k).expect("key")))
        }
    }

    fn seal(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        match self {
            RecordAead::Aes(a) => {
                let mut buf = plaintext.to_vec();
                let tag = a.seal(nonce, aad, &mut buf);
                buf.extend_from_slice(&tag);
                buf
            }
            RecordAead::Cha(c) => {
                use chacha20poly1305::aead::{Aead, Payload};
                c.encrypt(
                    nonce.into(),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .expect("seal")
            }
        }
    }

    /// Seal `buf` in place, returning the tag — the record write path
    /// stages header + payload in one buffer and seals the payload half.
    fn seal_region(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        match self {
            RecordAead::Aes(a) => a.seal(nonce, aad, buf),
            RecordAead::Cha(c) => {
                use chacha20poly1305::aead::AeadInPlace;
                let t = c
                    .encrypt_in_place_detached(nonce.into(), aad, buf)
                    .expect("seal");
                let mut out = [0u8; 16];
                out.copy_from_slice(&t);
                out
            }
        }
    }

    /// Open `sealed` (`ciphertext || tag`) in place, truncating to the
    /// plaintext. One buffer through the hot path instead of seal→copy.
    fn open_region(&self, nonce: &[u8; 12], aad: &[u8], sealed: &mut Vec<u8>) -> Result<(), ()> {
        if sealed.len() < 16 {
            return Err(());
        }
        let split = sealed.len() - 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sealed[split..]);
        let ok = match self {
            RecordAead::Aes(a) => {
                let (ct, _) = sealed.split_at_mut(split);
                a.open(nonce, aad, ct, &tag)
            }
            RecordAead::Cha(c) => {
                use chacha20poly1305::aead::AeadInPlace;
                let (ct, _) = sealed.split_at_mut(split);
                c.decrypt_in_place_detached(
                    nonce.into(),
                    aad,
                    ct,
                    chacha20poly1305::Tag::from_slice(&tag),
                )
                .is_ok()
            }
        };
        if !ok {
            return Err(());
        }
        sealed.truncate(split);
        Ok(())
    }

    fn open(&self, nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, ()> {
        match self {
            RecordAead::Aes(a) => {
                if ciphertext.len() < 16 {
                    return Err(());
                }
                let split = ciphertext.len() - 16;
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&ciphertext[split..]);
                let mut buf = ciphertext[..split].to_vec();
                a.open(nonce, aad, &mut buf, &tag).then_some(buf).ok_or(())
            }
            RecordAead::Cha(c) => {
                use chacha20poly1305::aead::{Aead, Payload};
                c.decrypt(
                    nonce.into(),
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| ())
            }
        }
    }
}

fn increase_nonce(nonce: &mut [u8; 12]) {
    for i in (0..12).rev() {
        nonce[i] = nonce[i].wrapping_add(1);
        if nonce[i] != 0 {
            break;
        }
    }
}

fn encode_header(out: &mut [u8; RECORD_HEADER], len: usize) {
    out[0] = 23;
    out[1] = 3;
    out[2] = 3;
    out[3] = (len >> 8) as u8;
    out[4] = len as u8;
}

fn decode_header(h: &[u8; RECORD_HEADER]) -> Result<usize, ()> {
    let l = (h[3] as usize) << 8 | h[4] as usize;
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        return Err(());
    }
    (17..=16640).contains(&l).then_some(l).ok_or(())
}

fn encode_length(l: usize) -> [u8; 2] {
    [(l >> 8) as u8, l as u8]
}

fn decode_length(b: &[u8]) -> usize {
    (b[0] as usize) << 8 | b[1] as usize
}

// ---------------------------------------------------------------------------
// Client instance.
// ---------------------------------------------------------------------------

enum NfsPublicKey {
    X25519(x25519_dalek::PublicKey),
    Mlkem(Box<EncapsulationKey<MlKem768Params>>),
}

pub struct ClientInstance {
    nfs_p_keys: Vec<NfsPublicKey>,
    nfs_p_keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds: u32,
    padding_lens: Vec<[i64; 3]>,
    padding_gaps: Vec<[i64; 3]>,
    ticket: Arc<Mutex<Option<TicketState>>>,
}

#[derive(Clone)]
struct TicketState {
    pfs_key: Vec<u8>,
    ticket: [u8; 16],
    expire: std::time::Instant,
}

fn shared_key(
    secret: &x25519_dalek::StaticSecret,
    public: &x25519_dalek::PublicKey,
) -> io::Result<[u8; 32]> {
    let shared = secret.diffie_hellman(public);
    if !shared.was_contributory() {
        return Err(io::Error::other("vless-enc: invalid X25519 public key"));
    }
    Ok(shared.to_bytes())
}

fn kem_public_key(raw: &[u8]) -> io::Result<EncapsulationKey<MlKem768Params>> {
    let raw: [u8; MLKEM_EK_LEN] = raw
        .try_into()
        .map_err(|_| io::Error::other("invalid ML-KEM key length"))?;
    let encoded: Encoded<EncapsulationKey<MlKem768Params>> = raw.into();
    let ek = EncapsulationKey::from_bytes(&encoded);
    if ek.as_bytes() != encoded {
        return Err(io::Error::other("invalid ML-KEM encapsulation key"));
    }
    Ok(ek)
}

impl ClientInstance {
    pub fn new(spec: &core_config::vless_enc::ClientEncryptionSpec) -> anyhow::Result<Self> {
        if spec.keys.is_empty() {
            anyhow::bail!("empty nfsPKeysBytes");
        }
        let mut nfs_p_keys = Vec::with_capacity(spec.keys.len());
        let mut hash32s = Vec::with_capacity(spec.keys.len());
        let mut relays_length = 0usize;
        for k in &spec.keys {
            if k.len() == X25519_PUB_LEN {
                let arr: [u8; 32] = k.as_slice().try_into().expect("len checked");
                nfs_p_keys.push(NfsPublicKey::X25519(x25519_dalek::PublicKey::from(arr)));
                relays_length += 32 + 32;
            } else {
                nfs_p_keys.push(NfsPublicKey::Mlkem(Box::new(kem_public_key(k)?)));
                relays_length += MLKEM_CT_LEN + 32;
            }
            hash32s.push(blake3_sum256(k));
        }
        relays_length -= RELAY_HASH_LEN;
        let (padding_lens, padding_gaps) = split_padding(&spec.padding)?;
        Ok(Self {
            nfs_p_keys,
            nfs_p_keys_bytes: spec.keys.clone(),
            hash32s,
            relays_length,
            xor_mode: spec.xor_mode,
            seconds: spec.seconds,
            padding_lens,
            padding_gaps,
            ticket: Arc::new(Mutex::new(None)),
        })
    }

    pub fn from_config(
        obj: &serde_json::Map<String, Value>,
        at: &str,
    ) -> anyhow::Result<Option<Self>> {
        let Some(value) = obj.get("encryption") else {
            return Ok(None);
        };
        let enc = value
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("{at}: expected encryption string"))?;
        if enc == "none" {
            return Ok(None);
        }
        let spec = core_config::vless_enc::parse_client_encryption(enc)
            .map_err(|e| anyhow::anyhow!("{at}: parse encryption: {e}"))?;
        Ok(Some(Self::new(&spec).map_err(|e| {
            anyhow::anyhow!("{at}: initialize encryption: {e}")
        })?))
    }

    /// Perform the handshake over a dialed stream; returns the encrypted conn
    /// that carries the inner VLESS flow.
    pub async fn handshake(&self, mut conn: AnyStream) -> io::Result<AnyStream> {
        // Xray servers accept both AES-256-GCM and ChaCha20-Poly1305.
        let use_aes = true;

        let iv_and_relays_len = 16 + self.relays_length;
        let pfs_key_exchange_len = 18 + MLKEM_EK_LEN + 32 + 16;
        let (padding_len, padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);

        let mut client_hello = vec![0u8; iv_and_relays_len + pfs_key_exchange_len + padding_len];
        let mut iv = [0u8; 16];
        rand_fill(&mut iv);
        client_hello[..16].copy_from_slice(&iv);

        // Relays.
        let mut nfs_key = [0u8; 32];
        {
            let mut relays = &mut client_hello[16..iv_and_relays_len];
            let mut last_ctr: Option<Aes256Ctr> = None;
            let count = self.nfs_p_keys.len();
            for (j, key) in self.nfs_p_keys.iter().enumerate() {
                let index;
                match key {
                    NfsPublicKey::X25519(server_pub) => {
                        let mut sk_bytes = [0u8; 32];
                        rand_fill(&mut sk_bytes);
                        let sk = x25519_dalek::StaticSecret::from(sk_bytes);
                        let pk = x25519_dalek::PublicKey::from(&sk);
                        relays[..32].copy_from_slice(pk.as_bytes());
                        nfs_key = shared_key(&sk, server_pub)?;
                        index = 32;
                    }
                    NfsPublicKey::Mlkem(ek) => {
                        let (ciphertext, shared) = ek
                            .encapsulate(&mut OsRngCore)
                            .map_err(|()| io::Error::other("mlkem encapsulate failed"))?;
                        nfs_key.copy_from_slice(&shared.0);
                        relays[..MLKEM_CT_LEN].copy_from_slice(&ciphertext.0);
                        index = MLKEM_CT_LEN;
                    }
                }
                if self.xor_mode > 0 {
                    let mut ctr = new_ctr(&self.nfs_p_keys_bytes[j], &iv);
                    ctr.apply_keystream(&mut relays[..index]);
                }
                if let Some(ctr) = &mut last_ctr {
                    ctr.apply_keystream(&mut relays[..RELAY_HASH_LEN]);
                }
                if j == count - 1 {
                    break;
                }
                let mut ctr = new_ctr(&nfs_key, &iv);
                let mut hash = self.hash32s[j + 1];
                ctr.apply_keystream(&mut hash);
                relays[index..index + RELAY_HASH_LEN].copy_from_slice(&hash);
                last_ctr = Some(ctr);
                relays = &mut relays[index + RELAY_HASH_LEN..];
            }
        }

        // Length and body are separate AEAD messages, including for 0-RTT.
        let mut nfs_nonce = [0u8; 12];
        let nfs_aead = RecordAead::new(&iv, &nfs_key, use_aes);
        increase_nonce(&mut nfs_nonce);

        // 0-RTT attempt with a live ticket.
        if self.seconds > 0 {
            let cached = self
                .ticket
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(t) = cached
                && std::time::Instant::now() < t.expire
            {
                let united = [t.pfs_key.as_slice(), nfs_key.as_slice()].concat();
                let sealed_len = nfs_aead.seal(&nfs_nonce, &encode_length(32), &[]);
                client_hello[iv_and_relays_len..iv_and_relays_len + 18]
                    .copy_from_slice(&sealed_len);
                increase_nonce(&mut nfs_nonce);
                let sealed_ticket = nfs_aead.seal(&nfs_nonce, &t.ticket, &[]);
                let ticket_end = iv_and_relays_len + 18 + sealed_ticket.len();
                client_hello[iv_and_relays_len + 18..ticket_end].copy_from_slice(&sealed_ticket);
                let aead = RecordAead::new(&sealed_ticket, &united, use_aes);
                let mut stream = EncryptedConn::new(conn, aead, None);
                stream.pre_write = Some(client_hello[..ticket_end].to_vec());
                if self.xor_mode == 2 {
                    stream.xor_out_ctr = Some(new_ctr(&united, &iv));
                }
                stream.resumption = Some(Resumption {
                    united,
                    ticket: t.ticket,
                    cache: self.ticket.clone(),
                });
                return Ok(Box::new(stream));
            }
        }

        // Full handshake: pfs key exchange region.
        let mut pfs_public_key_plain = [0u8; MLKEM_EK_LEN + 32];
        let (dk, x_sk) = {
            let pfs =
                &mut client_hello[iv_and_relays_len..iv_and_relays_len + pfs_key_exchange_len];
            let sealed_len = nfs_aead.seal(&nfs_nonce, &encode_length(MLKEM_EK_LEN + 32 + 16), &[]);
            increase_nonce(&mut nfs_nonce);
            pfs[..18].copy_from_slice(&sealed_len);
            let (dk, ek) = MlKem768::generate(&mut OsRngCore);
            let mut x_sk_bytes = [0u8; 32];
            rand_fill(&mut x_sk_bytes);
            let x_sk = x25519_dalek::StaticSecret::from(x_sk_bytes);
            let x_pk = x25519_dalek::PublicKey::from(&x_sk);
            pfs_public_key_plain[..MLKEM_EK_LEN].copy_from_slice(ek.as_bytes().as_slice());
            pfs_public_key_plain[MLKEM_EK_LEN..].copy_from_slice(x_pk.as_bytes());
            let sealed_pk = nfs_aead.seal(&nfs_nonce, &pfs_public_key_plain, &[]);
            increase_nonce(&mut nfs_nonce);
            pfs[18..].copy_from_slice(&sealed_pk);
            (dk, x_sk)
        };

        // Padding region.
        let pad_start = iv_and_relays_len + pfs_key_exchange_len;
        let padding = &mut client_hello[pad_start..];
        let sealed_len = nfs_aead.seal(&nfs_nonce, &encode_length(padding_len - 18), &[]);
        increase_nonce(&mut nfs_nonce);
        padding[..18].copy_from_slice(&sealed_len);
        let sealed_pad = nfs_aead.seal(&nfs_nonce, &padding[18..padding_len - 16], &[]);
        increase_nonce(&mut nfs_nonce);
        padding[18..].copy_from_slice(&sealed_pad);

        send_hello(&mut conn, &client_hello, padding_lens, padding_gaps).await?;

        // Server Hello: pfs public key under the max nonce.
        let mut encrypted_pfs_public_key = vec![0u8; MLKEM_CT_LEN + 32 + 16];
        conn.read_exact(&mut encrypted_pfs_public_key).await?;
        let pfs_server = nfs_aead
            .open(&MAX_NONCE, &encrypted_pfs_public_key, &[])
            .map_err(|_| io::Error::other("vless-enc: server hello decrypt failed"))?;

        let ct_bytes: [u8; MLKEM_CT_LEN] = pfs_server[..MLKEM_CT_LEN]
            .try_into()
            .map_err(|_| io::Error::other("vless-enc: bad mlkem ct"))?;
        let shared = dk
            .decapsulate(&ct_bytes.into())
            .map_err(|()| io::Error::other("vless-enc: decapsulate failed"))?;
        let mut x_peer = [0u8; 32];
        x_peer.copy_from_slice(&pfs_server[MLKEM_CT_LEN..MLKEM_CT_LEN + 32]);
        let x_peer = x25519_dalek::PublicKey::from(x_peer);
        let x_shared = shared_key(&x_sk, &x_peer)?;

        let mut pfs_key = Vec::with_capacity(64 + nfs_key.len());
        pfs_key.extend_from_slice(&shared.0);
        pfs_key.extend_from_slice(&x_shared);
        let united_key = [pfs_key.as_slice(), nfs_key.as_slice()].concat();
        let our_ctx = pfs_public_key_plain.to_vec();
        // Go's Open() rewrote the slice in place: the ctx is the PLAIN server
        // pfs public key, not the sealed bytes.
        let peer_ctx = pfs_server[..MLKEM_CT_LEN + 32].to_vec();

        // Encrypted ticket. The downlink record counter is shared with the
        // padding-length record that follows (ticket = [1], padding = [2]).
        let mut encrypted_ticket = [0u8; 32];
        conn.read_exact(&mut encrypted_ticket).await?;
        let peer_aead = RecordAead::new(&peer_ctx, &united_key, use_aes);
        let mut in_nonce = [0u8; 12];
        increase_nonce(&mut in_nonce);
        let ticket = peer_aead
            .open(&in_nonce, &encrypted_ticket, &[])
            .map_err(|_| io::Error::other("vless-enc: ticket decrypt failed"))?;
        let seconds = decode_length(&ticket);

        if self.seconds > 0 && seconds > 0 {
            let mut t = [0u8; 16];
            t.copy_from_slice(&ticket);
            *self.ticket.lock().unwrap_or_else(|e| e.into_inner()) = Some(TicketState {
                pfs_key,
                ticket: t,
                expire: std::time::Instant::now() + std::time::Duration::from_secs(seconds as u64),
            });
        }

        // Peer padding length.
        let mut encrypted_length = [0u8; 18];
        conn.read_exact(&mut encrypted_length).await?;
        increase_nonce(&mut in_nonce);
        let length_record = peer_aead
            .open(&in_nonce, &encrypted_length, &[])
            .map_err(|_| io::Error::other("vless-enc: padding length decrypt failed"))?;
        let peer_padding_len = decode_length(&length_record);

        let aead = RecordAead::new(&our_ctx, &united_key, use_aes);
        let mut stream = EncryptedConn::new(conn, aead, Some(peer_aead));
        stream.in_nonce = in_nonce;
        stream.peer_padding = Some(peer_padding_len);
        if self.xor_mode == 2 {
            stream.xor_out_ctr = Some(new_ctr(&united_key, &iv));
            stream.xor_in_ctr = Some(new_ctr(&united_key, &ticket));
        }
        Ok(Box::new(stream))
    }
}

type PaddingBlocks = Vec<[i64; 3]>;

fn split_padding(padding: &str) -> anyhow::Result<(PaddingBlocks, PaddingBlocks)> {
    let blocks = core_config::vless_enc::parse_padding(padding).map_err(|e| anyhow::anyhow!(e))?;
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    for (i, b) in blocks.into_iter().enumerate() {
        if i % 2 == 0 {
            lens.push(b);
        } else {
            gaps.push(b);
        }
    }
    Ok((lens, gaps))
}

fn create_padding(
    padding_lens: &[[i64; 3]],
    padding_gaps: &[[i64; 3]],
) -> (usize, PaddingBlocks, PaddingBlocks) {
    let (padding_lens, padding_gaps) = if padding_lens.is_empty() {
        (vec![[100, 111, 1111], [50, 0, 3333]], vec![[75, 0, 111]])
    } else {
        (padding_lens.to_vec(), padding_gaps.to_vec())
    };
    let mut length = 0usize;
    let mut lens = Vec::new();
    for y in &padding_lens {
        let l = if y[0] >= rand_between(0, 100) {
            rand_between(y[1], y[2])
        } else {
            0
        };
        length += l as usize;
        lens.push([l, 0, 0]);
    }
    let mut gaps = Vec::new();
    for y in &padding_gaps {
        let g = if y[0] >= rand_between(0, 100) {
            rand_between(y[1], y[2])
        } else {
            0
        };
        gaps.push([g, 0, 0]);
    }
    (length, lens, gaps)
}

// ---------------------------------------------------------------------------
// The encrypted record conn.
// ---------------------------------------------------------------------------

async fn send_hello(
    conn: &mut AnyStream,
    hello: &[u8],
    lens: PaddingBlocks,
    gaps: PaddingBlocks,
) -> io::Result<()> {
    let prefix = hello.len() - lens.iter().map(|l| l[0] as usize).sum::<usize>();
    let mut sent = 0;
    for (i, l) in lens.iter().enumerate() {
        let end = sent + l[0] as usize + if i == 0 { prefix } else { 0 };
        if sent < end {
            conn.write_all(&hello[sent..end]).await?;
            conn.flush().await?;
            sent = end;
        }
        if let Some(gap) = gaps.get(i)
            && gap[0] > 0
        {
            tokio::time::sleep(std::time::Duration::from_millis(gap[0] as u64)).await;
        }
    }
    Ok(())
}

struct Resumption {
    united: Vec<u8>,
    ticket: [u8; 16],
    cache: Arc<Mutex<Option<TicketState>>>,
}

pub struct EncryptedConn {
    inner: AnyStream,
    aead: RecordAead,
    resumption: Option<Resumption>,
    peer_aead: Option<RecordAead>,
    peer_padding: Option<usize>,
    pre_write: Option<Vec<u8>>,
    raw: BytesMut,
    /// wire bytes staged toward the current read target. It lives in the
    /// conn, not in `poll_read`'s frame: a local buffer would be dropped
    /// when the poll returns Pending and the partially read bytes are gone.
    stage: Vec<u8>,
    /// header of the record whose body is still arriving — parsed once so
    /// a resumed read does not de-xor it with an already-advanced keystream
    rec: Option<([u8; RECORD_HEADER], usize)>,
    /// record bytes the kernel has not taken yet, and whether an
    /// interrupted flush is what the conn still owes the caller
    out_buf: Vec<u8>,
    out_pos: usize,
    out_flush: bool,
    out_nonce: [u8; 12],
    in_nonce: [u8; 12],
    xor_out_ctr: Option<Aes256Ctr>,
    xor_in_ctr: Option<Aes256Ctr>,
}

const RECORD_MAX: usize = 8192;

impl EncryptedConn {
    fn new(inner: AnyStream, aead: RecordAead, peer_aead: Option<RecordAead>) -> Self {
        Self {
            inner,
            aead,
            peer_aead,
            resumption: None,
            peer_padding: None,
            pre_write: None,
            raw: BytesMut::new(),
            stage: Vec::new(),
            rec: None,
            out_buf: Vec::new(),
            out_pos: 0,
            out_flush: false,
            out_nonce: [0; 12],
            in_nonce: [0; 12],
            xor_out_ctr: None,
            xor_in_ctr: None,
        }
    }

    /// Append one encrypted record for `chunk` (capped at `RECORD_MAX`)
    /// directly onto `out`, which may already hold the pre_write bytes.
    fn build_record_into(&mut self, buf: &[u8], out: &mut Vec<u8>) {
        let chunk_len = buf.len().min(RECORD_MAX);
        let chunk = &buf[..chunk_len];
        let l = chunk_len + 16;
        let mut header = [0u8; RECORD_HEADER];
        encode_header(&mut header, l);
        increase_nonce(&mut self.out_nonce);
        let start = out.len();
        out.extend_from_slice(&header);
        out.extend_from_slice(chunk);
        let tag =
            self.aead
                .seal_region(&self.out_nonce, &header, &mut out[start + RECORD_HEADER..]);
        out.extend_from_slice(&tag);
        if let Some(ctr) = &mut self.xor_out_ctr {
            ctr.apply_keystream(&mut out[start..start + RECORD_HEADER]);
        }
    }
}

impl AsyncWrite for EncryptedConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        let consumed = buf.len().min(RECORD_MAX);
        // an interrupted flush is answered before anything new is built —
        // rebuilding here would put a duplicate record on the wire
        if this.out_flush {
            ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
            this.out_flush = false;
            return Poll::Ready(Ok(consumed));
        }
        if this.out_pos >= this.out_buf.len() {
            // nothing staged: pre_write (0-RTT client hello) leads, then the
            // record is built straight into the same buffer — no intermediate
            // Vec, no second copy of the payload
            let pre_write = this.pre_write.take();
            let mut staged = std::mem::take(&mut this.out_buf);
            staged.clear();
            if let Some(pre) = &pre_write {
                staged.extend_from_slice(pre);
            }
            this.build_record_into(buf, &mut staged);
            this.out_buf = staged;
            this.out_pos = 0;
        }
        while this.out_pos < this.out_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.out_buf[this.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => this.out_pos += n,
            }
        }
        this.out_buf.clear();
        this.out_pos = 0;
        this.out_flush = true;
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        this.out_flush = false;
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(_cx)
    }
}

impl AsyncRead for EncryptedConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        // 0-RTT: the first read carries the 16-byte server random, which
        // seeds the downlink AEAD (and the XOR stream for `random`).
        if this.peer_aead.is_none() {
            ready!(fill_stage(this, cx, 16))?;
            let mut server_random = [0u8; 16];
            server_random.copy_from_slice(&this.stage[..16]);
            this.stage.clear();
            let state = this.resumption.as_ref().expect("0-RTT client");
            this.peer_aead = Some(RecordAead::new(&server_random, &state.united, true));
            if this.xor_out_ctr.is_some() {
                this.xor_in_ctr = Some(new_ctr(&state.united, &server_random));
            }
        }
        // 1-RTT: a padded `[len]AEAD` record precedes the data.
        if let Some(peer_padding_len) = this.peer_padding {
            ready!(fill_stage(this, cx, peer_padding_len))?;
            if let Some(aead) = this.peer_aead.as_ref() {
                increase_nonce(&mut this.in_nonce);
                aead.open_region(&this.in_nonce, &[], &mut this.stage)
                    .map_err(|_| io::Error::other("vless-enc: padding decrypt failed"))?;
            }
            this.stage.clear();
            this.peer_padding = None;
        }
        if this.raw.is_empty() {
            if this.rec.is_none() {
                // EOF is clean only between complete authenticated records.
                match ready!(fill_stage(this, cx, RECORD_HEADER)) {
                    Err(e) if this.stage.is_empty() && e.kind() == io::ErrorKind::UnexpectedEof => {
                        return Poll::Ready(Ok(()));
                    }
                    result => result?,
                }
                let mut header = [0u8; RECORD_HEADER];
                header.copy_from_slice(&this.stage[..RECORD_HEADER]);
                if let Some(ctr) = &mut this.xor_in_ctr {
                    ctr.apply_keystream(&mut header);
                }
                let l = decode_header(&header).map_err(|_| {
                    if let Some(state) = this.resumption.take() {
                        let mut cache = state.cache.lock().unwrap_or_else(|e| e.into_inner());
                        if cache.as_ref().is_some_and(|t| t.ticket == state.ticket) {
                            *cache = None;
                        }
                    }
                    io::Error::other("vless-enc: invalid record header")
                })?;
                this.resumption = None;
                this.rec = Some((header, l));
                // the header now lives in `rec`; the stage is free to hold
                // the body, which may arrive over several polls
                this.stage.clear();
            }
            let (header, l) = this.rec.expect("record header parsed above");
            ready!(fill_stage(this, cx, l))?;
            let Some(aead) = this.peer_aead.as_ref() else {
                return Poll::Ready(Err(io::Error::other("vless-enc: peer aead missing")));
            };
            increase_nonce(&mut this.in_nonce);
            aead.open_region(&this.in_nonce, &header, &mut this.stage)
                .map_err(|_| io::Error::other("vless-enc: record decrypt failed"))?;
            this.raw.extend_from_slice(&this.stage);
            this.stage.clear();
            this.rec = None;
        }
        let n = out.remaining().min(this.raw.len());
        out.put_slice(&this.raw.split_to(n));
        Poll::Ready(Ok(()))
    }
}

use std::task::ready;

/// Stage `target` bytes from `inner` into the conn's persistent `stage`
/// buffer, resuming where an earlier Pending call stopped. Staging in a
/// per-call local would lose the bytes read before the poll returned.
fn fill_stage(
    this: &mut EncryptedConn,
    cx: &mut Context<'_>,
    target: usize,
) -> Poll<io::Result<()>> {
    let EncryptedConn { inner, stage, .. } = this;
    while stage.len() < target {
        let have = stage.len();
        stage.resize(target, 0);
        let mut chunk = ReadBuf::new(&mut stage[have..]);
        match Pin::new(&mut *inner).poll_read(cx, &mut chunk) {
            Poll::Pending => {
                stage.truncate(have);
                return Poll::Pending;
            }
            Poll::Ready(Err(err)) => {
                stage.truncate(have);
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {
                let n = chunk.filled().len();
                stage.truncate(have + n);
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
            }
        }
    }
    Poll::Ready(Ok(()))
}
// ---------------------------------------------------------------------------
// Outbound wiring.
// ---------------------------------------------------------------------------

/// The configured VLESS encryption layer; `None` leaves VLESS untouched.
pub struct VlessEncryption {
    instance: ClientInstance,
}

impl VlessEncryption {
    pub fn from_config(
        obj: &serde_json::Map<String, Value>,
        at: &str,
    ) -> anyhow::Result<Option<Self>> {
        Ok(ClientInstance::from_config(obj, at)?.map(|instance| Self { instance }))
    }

    /// Handshake over the connected stream (above the transport/TLS, below
    /// the inner VLESS flow).
    pub async fn wrap(&self, stream: AnyStream) -> io::Result<AnyStream> {
        self.instance.handshake(stream).await
    }
}
