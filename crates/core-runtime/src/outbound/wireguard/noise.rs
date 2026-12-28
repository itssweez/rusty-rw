//! WireGuard initiator handshake (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`)
//! and transport packets, verbatim from <https://www.wireguard.com/protocol/>.
//!
//! Pure crypto/state machine: no sockets, no timers — the driver lives in
//! `mod.rs`. Initiator only; we never answer handshakes.

use blake2::digest::typenum::U16;
use blake2::digest::{KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::fastchacha::ChaChaPoly;

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
pub const COOKIE_REPLY_LEN: usize = 64;
pub const TRANSPORT_HEADER_LEN: usize = 16;
/// `offsetof(handshake_initiation, mac1)`.
const MAC1_OFFSET_INIT: usize = 116;
/// `offsetof(handshake_initiation, mac2)`.
const MAC2_OFFSET_INIT: usize = 132;
/// `offsetof(handshake_response, mac1)`.
const MAC1_OFFSET_RESP: usize = 60;

pub const MSG_INITIATION: u8 = 1;
pub const MSG_RESPONSE: u8 = 2;
pub const MSG_COOKIE_REPLY: u8 = 3;
pub const MSG_TRANSPORT: u8 = 4;

/// Inclusive `lo..=hi` range for an AWG magic-header type word. Plain
/// WireGuard is the single-value range `N..=N` (types 1–4).
pub type HeaderRange = (u32, u32);

pub const HDR_INIT: HeaderRange = (MSG_INITIATION as u32, MSG_INITIATION as u32);
pub const HDR_RESPONSE: HeaderRange = (MSG_RESPONSE as u32, MSG_RESPONSE as u32);
pub const HDR_COOKIE: HeaderRange = (MSG_COOKIE_REPLY as u32, MSG_COOKIE_REPLY as u32);
pub const HDR_TRANSPORT: HeaderRange = (MSG_TRANSPORT as u32, MSG_TRANSPORT as u32);

/// Fast thread-local xorshift64* PRNG seeded once per thread from OS CSPRNG
/// for non-cryptographic AWG header ranges and transport padding.
#[inline]
pub(crate) fn fast_prng_u64() -> u64 {
    thread_local! {
        static STATE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    STATE.with(|cell| {
        let mut x = cell.get();
        if x == 0 {
            let mut seed = [0u8; 8];
            let _ = getrandom::fill(&mut seed);
            x = u64::from_le_bytes(seed) | 1;
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        cell.set(x);
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    })
}

/// `magicHeader.Generate()` (Leadaxe/wireguard-go device/magic-header.go):
/// uniform pick inside the inclusive range.
pub fn gen_type(range: HeaderRange) -> u32 {
    let (lo, hi) = range;
    debug_assert!(lo <= hi);
    if lo == hi {
        return lo;
    }
    let span = (hi - lo + 1) as u64;
    lo + (fast_prng_u64() % span) as u32
}

/// First 4 bytes of a datagram as the LE type word the device layer checks.
pub fn type_word(msg: &[u8]) -> Option<u32> {
    if msg.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes(msg[..4].try_into().expect("4 bytes")))
}

fn hash(data: &[u8]) -> [u8; 32] {
    Blake2s256::digest(data).into()
}

/// `HASH(a || b)` — incremental, no intermediate buffer.
fn hash_concat(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// RFC 2104 HMAC over BLAKE2s-256 (block size 64); `hmac`-crate types built
/// on blake2's variable-core wrappers do not satisfy its `KeyInit` bounds.
fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&hash(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner_h = Blake2s256::new();
    inner_h.update(ipad);
    inner_h.update(data);
    let inner: [u8; 32] = inner_h.finalize().into();
    let mut outer_h = Blake2s256::new();
    outer_h.update(opad);
    outer_h.update(inner);
    outer_h.finalize().into()
}

/// `MAC(key, input)`: keyed BLAKE2s truncated to 16 bytes.
fn mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("mac key");
    Mac::update(&mut m, data);
    Mac::finalize(m).into_bytes().into()
}

/// One KDF step: `temp = HMAC(ck, data); ck' = HMAC(temp, 0x1)`.
fn mix_key(ck: &[u8; 32], data: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac(ck, data);
    let ck2 = hmac(&temp, &[0x01]);
    (temp, ck2)
}

/// `key = HMAC(temp, ck || 0x2)`.
fn key2(temp: &[u8; 32], ck: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 33];
    msg[..32].copy_from_slice(ck);
    msg[32] = 0x02;
    hmac(temp, &msg)
}

fn aead_seal(key: &[u8; 32], counter: u64, plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .expect("aead seal")
}

fn aead_open(key: &[u8; 32], counter: u64, ciphertext: &[u8], ad: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: ad,
            },
        )
        .ok()
}

/// `TAI64N()` — 12-byte timestamp; the +10 constant matches wireguard-go.
pub fn tai64n_now() -> [u8; 12] {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut out = [0u8; 12];
    let secs = 0x4000_0000_0000_0000u64 + now.as_secs() + 10;
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&now.subsec_nanos().to_be_bytes());
    out
}

/// `HASH(LABEL_MAC1 || peer.static_public)` — the mac1 MAC key.
pub fn mac1_key(peer_static_public: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(LABEL_MAC1.len() + 32);
    buf.extend_from_slice(LABEL_MAC1);
    buf.extend_from_slice(peer_static_public);
    hash(&buf)
}

fn dh(sk_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> [u8; 32] {
    let sk = StaticSecret::from(*sk_bytes);
    let pk = PublicKey::from(*pub_bytes);
    sk.diffie_hellman(&pk).to_bytes()
}

fn random_u32_nonzero() -> u32 {
    loop {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).expect("getrandom");
        let v = u32::from_le_bytes(b);
        if v != 0 {
            return v;
        }
    }
}

fn random_32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("getrandom");
    b
}

/// In-progress initiator handshake. One per attempt; retransmissions reuse it.
pub struct Handshake {
    ck: [u8; 32],
    h: [u8; 32],
    e_priv: [u8; 32],
    our_static_priv: [u8; 32],
    pub sender_index: u32,
    /// Built initiation message (mac1 present; mac2 filled after a cookie).
    initiation: Vec<u8>,
}

impl Handshake {
    pub fn initiation(&self) -> &[u8] {
        &self.initiation
    }

    /// The mac1 we sent — the AAD for a cookie reply addressed to us.
    pub fn mac1(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.initiation[MAC1_OFFSET_INIT..MAC2_OFFSET_INIT]);
        out
    }

    /// Fill mac2 into the initiation after a cookie reply arrives.
    pub fn set_cookie(&mut self, cookie: &[u8; 16]) {
        let m2 = mac(cookie, &self.initiation[..MAC2_OFFSET_INIT]);
        self.initiation[MAC2_OFFSET_INIT..].copy_from_slice(&m2);
    }
}

/// Build a handshake initiation. `tai64n` is fixed by the caller so
/// retransmissions carry an identical timestamp. `type_word` is the AWG
/// magic header for the initiation (pass 1 / `gen_type(HDR_INIT)` range
/// value for plain WireGuard).
pub fn build_initiation(
    our_static_priv: &[u8; 32],
    our_static_pub: &[u8; 32],
    peer_static_pub: &[u8; 32],
    cookie: Option<&[u8; 16]>,
    tai64n: &[u8; 12],
    type_word: u32,
) -> Handshake {
    let sender_index = random_u32_nonzero();
    let e_priv = random_32();
    let e_pub = PublicKey::from(&StaticSecret::from(e_priv));

    let ck0 = hash(CONSTRUCTION);
    let mut h = {
        let inner = {
            let mut v = Vec::with_capacity(32 + IDENTIFIER.len());
            v.extend_from_slice(&ck0);
            v.extend_from_slice(IDENTIFIER);
            hash(&v)
        };
        let mut v = Vec::with_capacity(32 + 32);
        v.extend_from_slice(&inner);
        v.extend_from_slice(peer_static_pub);
        hash(&v)
    };

    let mut msg = Vec::with_capacity(INITIATION_LEN);
    msg.extend_from_slice(&type_word.to_le_bytes());
    msg.extend_from_slice(&sender_index.to_le_bytes());
    msg.extend_from_slice(e_pub.as_bytes());
    h = hash_concat(&h, e_pub.as_bytes());

    // es
    let (_, ck1) = mix_key(&ck0, e_pub.as_bytes());
    let (temp, ck2) = mix_key(&ck1, &dh(&e_priv, peer_static_pub));
    let key = key2(&temp, &ck2);
    let enc_static = aead_seal(&key, 0, our_static_pub, &h);
    debug_assert_eq!(enc_static.len(), 48);
    msg.extend_from_slice(&enc_static);
    h = hash_concat(&h, &enc_static);

    // ss
    let (temp, ck3) = mix_key(&ck2, &dh(our_static_priv, peer_static_pub));
    let key = key2(&temp, &ck3);
    let enc_ts = aead_seal(&key, 0, tai64n, &h);
    debug_assert_eq!(enc_ts.len(), 28);
    msg.extend_from_slice(&enc_ts);
    h = hash_concat(&h, &enc_ts);
    debug_assert_eq!(h.len(), 32);

    // mac1 / mac2
    let m1 = mac(&mac1_key(peer_static_pub), &msg[..MAC1_OFFSET_INIT]);
    let m2 = match cookie {
        Some(c) => mac(c, &msg[..MAC2_OFFSET_INIT]),
        None => [0u8; 16],
    };
    msg.extend_from_slice(&m1);
    msg.extend_from_slice(&m2);
    debug_assert_eq!(msg.len(), INITIATION_LEN);

    Handshake {
        ck: ck3,
        h,
        e_priv,
        our_static_priv: *our_static_priv,
        sender_index,
        initiation: msg,
    }
}

/// Process a handshake response; returns the transport session.
pub fn process_response(
    hs: &Handshake,
    msg: &[u8],
    our_static_pub: &[u8; 32],
    psk: Option<&[u8; 32]>,
) -> Result<Session, &'static str> {
    if msg.len() != RESPONSE_LEN {
        return Err("short handshake response");
    }
    // The magic-header word was range-validated by the caller's demux.
    // Handshake response layout: [4..8] = responder's sender index,
    // [8..12] = receiver (our initiation sender index).
    let receiver_index = u32::from_le_bytes(msg[8..12].try_into().unwrap());
    if receiver_index != hs.sender_index {
        return Err("handshake response receiver index mismatch");
    }
    // mac1 is keyed by the *receiver's* static public — that is ours here.
    let expect = mac(&mac1_key(our_static_pub), &msg[..MAC1_OFFSET_RESP]);
    if msg[60..76] != expect {
        return Err("handshake response mac1 mismatch");
    }

    let mut e_r = [0u8; 32];
    e_r.copy_from_slice(&msg[12..44]);
    let enc_nothing = &msg[44..60];

    let mut h = hash_concat(&hs.h, &e_r);
    let (_, ck1) = mix_key(&hs.ck, &e_r);
    // ee
    let (_, ck2) = mix_key(&ck1, &dh(&hs.e_priv, &e_r));
    // se
    let (_, ck3) = mix_key(&ck2, &dh(&hs.our_static_priv, &e_r));
    // psk (all-zero when absent)
    let zero_psk = [0u8; 32];
    let psk = psk.unwrap_or(&zero_psk);
    let (temp, ck4) = mix_key(&ck3, psk);

    let temp2 = key2(&temp, &ck4);
    let mut m3 = [0u8; 33];
    m3[..32].copy_from_slice(&temp2);
    m3[32] = 0x03;
    let key = hmac(&temp, &m3);
    h = hash_concat(&h, &temp2);

    let plain = aead_open(&key, 0, enc_nothing, &h).ok_or("response decrypt failed")?;
    if !plain.is_empty() {
        return Err("unexpected response payload");
    }
    h = hash_concat(&h, enc_nothing);
    let _ = h;

    // Data keys (initiator): sending = temp2', receiving = temp3'.
    let temp1 = hmac(&ck4, &[]);
    let send_key = hmac(&temp1, &[0x01]);
    let mut tail = [0u8; 33];
    tail[..32].copy_from_slice(&send_key);
    tail[32] = 0x02;
    let recv_key = hmac(&temp1, &tail);

    let remote_index = u32::from_le_bytes(msg[4..8].try_into().unwrap());
    Ok(Session {
        local_index: hs.sender_index,
        remote_index,
        send_cipher: ChaChaPoly::new(&send_key),
        recv_cipher: ChaChaPoly::new(&recv_key),
        send_counter: 0,
        recv_max: 0,
        recv_any: false,
        recv_bitmap: [0u64; 32],
        awg_transport: HDR_TRANSPORT,
    })
}

/// Result of successfully consuming a handshake initiation as responder.
pub struct InitiationResult {
    pub sender_index: u32,
    pub sender_static_pub: [u8; 32],
    pub e_pub: [u8; 32],
    pub ck: [u8; 32],
    pub h: [u8; 32],
    /// Authenticated TAI64N timestamp for the responder's replay check.
    pub timestamp: [u8; 12],
}

/// Process an incoming handshake initiation as a responder.
pub fn process_initiation(
    our_static_priv: &[u8; 32],
    our_static_pub: &[u8; 32],
    msg: &[u8],
) -> Result<InitiationResult, &'static str> {
    if msg.len() < INITIATION_LEN {
        return Err("short handshake initiation");
    }
    // Verify mac1: keyed by our static public key
    let m1 = mac(&mac1_key(our_static_pub), &msg[..MAC1_OFFSET_INIT]);
    if msg[MAC1_OFFSET_INIT..MAC2_OFFSET_INIT] != m1 {
        return Err("handshake initiation mac1 mismatch");
    }

    let sender_index = u32::from_le_bytes(msg[4..8].try_into().unwrap());
    let mut e_pub = [0u8; 32];
    e_pub.copy_from_slice(&msg[8..40]);

    let ck0 = hash(CONSTRUCTION);
    let mut h = {
        let inner = {
            let mut v = Vec::with_capacity(32 + IDENTIFIER.len());
            v.extend_from_slice(&ck0);
            v.extend_from_slice(IDENTIFIER);
            hash(&v)
        };
        let mut v = Vec::with_capacity(32 + 32);
        v.extend_from_slice(&inner);
        v.extend_from_slice(our_static_pub);
        hash(&v)
    };

    h = hash_concat(&h, &e_pub);
    let (_, ck1) = mix_key(&ck0, &e_pub);

    // es: DH(our_static_priv, e_pub)
    let (temp, ck2) = mix_key(&ck1, &dh(our_static_priv, &e_pub));
    let key = key2(&temp, &ck2);
    let enc_static = &msg[40..88];
    let plain_static =
        aead_open(&key, 0, enc_static, &h).ok_or("initiation static decrypt failed")?;
    if plain_static.len() != 32 {
        return Err("invalid decrypted static key length");
    }
    let mut sender_static_pub = [0u8; 32];
    sender_static_pub.copy_from_slice(&plain_static);
    h = hash_concat(&h, enc_static);

    // ss: DH(our_static_priv, sender_static_pub)
    let (temp, ck3) = mix_key(&ck2, &dh(our_static_priv, &sender_static_pub));
    let key_ts = key2(&temp, &ck3);
    let enc_ts = &msg[88..116];
    let ts = aead_open(&key_ts, 0, enc_ts, &h).ok_or("initiation timestamp decrypt failed")?;
    let timestamp = ts
        .try_into()
        .map_err(|_| "invalid initiation timestamp length")?;
    h = hash_concat(&h, enc_ts);

    Ok(InitiationResult {
        sender_index,
        sender_static_pub,
        e_pub,
        ck: ck3,
        h,
        timestamp,
    })
}

/// Build a handshake response as responder and return the response message
/// along with the derived transport session.
pub fn build_response(
    init_res: &InitiationResult,
    _our_static_priv: &[u8; 32],
    psk: Option<&[u8; 32]>,
    type_word: u32,
) -> (Vec<u8>, Session) {
    let r_sender_index = random_u32_nonzero();
    let e_priv = random_32();
    let e_pub = PublicKey::from(&StaticSecret::from(e_priv));

    let mut h = hash_concat(&init_res.h, e_pub.as_bytes());
    let (_, ck1) = mix_key(&init_res.ck, e_pub.as_bytes());

    // ee: DH(e_priv, init_res.e_pub)
    let (_, ck2) = mix_key(&ck1, &dh(&e_priv, &init_res.e_pub));

    // se: DH(e_priv, init_res.sender_static_pub)
    let (_, ck3) = mix_key(&ck2, &dh(&e_priv, &init_res.sender_static_pub));

    // psk
    let zero_psk = [0u8; 32];
    let psk = psk.unwrap_or(&zero_psk);
    let (temp, ck4) = mix_key(&ck3, psk);

    let temp2 = key2(&temp, &ck4);
    let mut m3 = [0u8; 33];
    m3[..32].copy_from_slice(&temp2);
    m3[32] = 0x03;
    let key = hmac(&temp, &m3);
    h = hash_concat(&h, &temp2);

    let enc_nothing = aead_seal(&key, 0, &[], &h);
    debug_assert_eq!(enc_nothing.len(), 16);
    h = hash_concat(&h, &enc_nothing);
    let _ = h;

    let mut msg = Vec::with_capacity(RESPONSE_LEN);
    msg.extend_from_slice(&type_word.to_le_bytes());
    msg.extend_from_slice(&r_sender_index.to_le_bytes());
    msg.extend_from_slice(&init_res.sender_index.to_le_bytes());
    msg.extend_from_slice(e_pub.as_bytes());
    msg.extend_from_slice(&enc_nothing);

    // mac1: keyed by initiator's static public key
    let m1 = mac(
        &mac1_key(&init_res.sender_static_pub),
        &msg[..MAC1_OFFSET_RESP],
    );
    msg.extend_from_slice(&m1);
    // mac2: 16 bytes of zero
    msg.extend_from_slice(&[0u8; 16]);
    debug_assert_eq!(msg.len(), RESPONSE_LEN);

    // Data keys (responder): sending = temp3', receiving = temp2'.
    let temp1 = hmac(&ck4, &[]);
    let send_key_initiator = hmac(&temp1, &[0x01]);
    let mut tail = [0u8; 33];
    tail[..32].copy_from_slice(&send_key_initiator);
    tail[32] = 0x02;
    let recv_key_initiator = hmac(&temp1, &tail);

    let session = Session {
        local_index: r_sender_index,
        remote_index: init_res.sender_index,
        send_cipher: ChaChaPoly::new(&recv_key_initiator),
        recv_cipher: ChaChaPoly::new(&send_key_initiator),
        send_counter: 0,
        recv_max: 0,
        recv_any: false,
        recv_bitmap: [0u64; 32],
        awg_transport: HDR_TRANSPORT,
    };

    (msg, session)
}

/// Valid transport counters stop below this (spec `REJECT_AFTER_MESSAGES`).
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13) - 1;
const RECV_WINDOW: u64 = 2048;

pub struct Session {
    pub local_index: u32,
    pub remote_index: u32,
    send_cipher: ChaChaPoly,
    recv_cipher: ChaChaPoly,
    send_counter: u64,
    /// Highest accepted receive counter; bit `i` = counter `recv_max - i`.
    recv_max: u64,
    recv_any: bool,
    recv_bitmap: [u64; 32],
    /// AWG magic-header range for transport type words (plain WG: `4..=4`).
    awg_transport: HeaderRange,
}

impl Session {
    /// Switch the transport header to an AWG magic-header range.
    pub fn set_awg_transport(&mut self, range: HeaderRange) {
        self.awg_transport = range;
    }

    /// Seal one inner packet into a transport message (pads to 16 bytes).
    pub fn seal(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let pad = (16 - (packet.len() % 16)) % 16;
        self.seal_raw(packet, packet.len() + pad)
    }

    /// Seal with an explicit final plaintext length (AWG 3.x content
    /// padding / trailers replace the multiple-of-16 alignment).
    pub fn seal_raw(&mut self, packet: &[u8], padded_len: usize) -> Option<Vec<u8>> {
        let mut msg = Vec::with_capacity(TRANSPORT_HEADER_LEN + padded_len + 16);
        self.seal_raw_into(0, packet, padded_len, &mut msg)
            .then_some(msg)
    }

    /// Seal into a caller-provided scratch buffer with `prefix_len` bytes
    /// reserved in front (for AWG `s4` random prefix), avoiding per-packet
    /// heap allocations on the outbound datapath.
    pub fn seal_raw_into(
        &mut self,
        prefix_len: usize,
        packet: &[u8],
        padded_len: usize,
        out: &mut Vec<u8>,
    ) -> bool {
        if self.send_counter > REJECT_AFTER_MESSAGES {
            return false;
        }
        debug_assert!(padded_len >= packet.len());
        let counter = self.send_counter;
        self.send_counter += 1;
        let total = prefix_len + TRANSPORT_HEADER_LEN + padded_len + 16;
        out.clear();
        out.reserve(total);
        out.resize(prefix_len, 0);
        out.extend_from_slice(&gen_type(self.awg_transport).to_le_bytes());
        out.extend_from_slice(&self.remote_index.to_le_bytes());
        out.extend_from_slice(&counter.to_le_bytes());
        out.extend_from_slice(packet);
        out.resize(prefix_len + TRANSPORT_HEADER_LEN + padded_len, 0);
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let tag = self
            .send_cipher
            .seal(&nonce, &[], &mut out[prefix_len + TRANSPORT_HEADER_LEN..]);
        out.extend_from_slice(&tag);
        true
    }

    /// Open a transport message addressed to us; enforces the replay window.
    /// Returns the padded plaintext — trim via the inner IP header.
    pub fn open(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        let mut plain = Vec::new();
        self.open_into(msg, &mut plain).then_some(plain)
    }

    /// Same as [`Self::open`], but decrypts into a caller-provided scratch
    /// buffer so a hot path can recycle instead of allocating per packet.
    /// On success `out` holds the plaintext; on failure it is untouched.
    pub fn open_into(&mut self, msg: &[u8], out: &mut Vec<u8>) -> bool {
        if msg.len() < TRANSPORT_HEADER_LEN + 16 {
            return false;
        }
        let word = match type_word(msg) {
            Some(word) => word,
            None => return false,
        };
        let (lo, hi) = self.awg_transport;
        if word < lo || word > hi {
            return false;
        }
        let receiver = u32::from_le_bytes(msg[4..8].try_into().unwrap());
        if receiver != self.local_index {
            return false;
        }
        let counter = u64::from_le_bytes(msg[8..16].try_into().unwrap());
        if counter > REJECT_AFTER_MESSAGES || !self.accept_counter(counter) {
            return false;
        }
        let body = &msg[TRANSPORT_HEADER_LEN..];
        let (ciphertext, tag) = body.split_at(body.len() - 16);
        let tag_arr: [u8; 16] = tag.try_into().unwrap();
        // The one copy that is not going away: the plaintext must outlive
        // the recv buffer, and the AEAD opens in place.
        out.clear();
        out.extend_from_slice(ciphertext);
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        self.recv_cipher.open(&nonce, &[], out, &tag_arr)
    }

    fn accept_counter(&mut self, counter: u64) -> bool {
        if !self.recv_any {
            self.recv_any = true;
            self.recv_max = counter;
            self.recv_bitmap[0] |= 1;
            return true;
        }
        if counter > self.recv_max {
            let diff = counter - self.recv_max;
            if diff >= RECV_WINDOW {
                self.recv_bitmap = [0; 32];
            } else {
                self.shift_older(diff as u32);
            }
            self.recv_max = counter;
            self.recv_bitmap[0] |= 1;
            return true;
        }
        let i = self.recv_max - counter;
        if i >= RECV_WINDOW {
            return false;
        }
        let bit = i as usize;
        let word = self.recv_bitmap[bit / 64];
        if word & (1u64 << (bit % 64)) != 0 {
            return false;
        }
        self.recv_bitmap[bit / 64] |= 1u64 << (bit % 64);
        true
    }

    /// Move existing bits to higher positions (they become "older").
    /// `new[i] = old[i - diff]` over the 2048-bit window.
    fn shift_older(&mut self, diff: u32) {
        let words = (diff / 64) as usize;
        let bits = diff % 64;
        let mut new = [0u64; 32];
        for (w, out) in new.iter_mut().enumerate() {
            let src = w as isize - words as isize;
            if src < 0 {
                continue;
            }
            let src = src as usize;
            let mut v = self.recv_bitmap[src] << bits;
            if bits > 0 && src > 0 {
                v |= self.recv_bitmap[src - 1] >> (64 - bits);
            }
            *out = v;
        }
        self.recv_bitmap = new;
    }
}

/// Decrypt a cookie reply; returns the mac2 key cookie.
pub fn decrypt_cookie(
    msg: &[u8],
    peer_static_pub: &[u8; 32],
    last_mac1: &[u8; 16],
    expect_receiver: u32,
) -> Result<[u8; 16], &'static str> {
    if msg.len() != COOKIE_REPLY_LEN {
        return Err("short cookie reply");
    }
    // The magic-header word was range-validated by the caller's demux.
    let receiver = u32::from_le_bytes(msg[4..8].try_into().unwrap());
    if receiver != expect_receiver {
        return Err("cookie reply receiver index mismatch");
    }
    let mut key_in = Vec::with_capacity(LABEL_COOKIE.len() + 32);
    key_in.extend_from_slice(LABEL_COOKIE);
    key_in.extend_from_slice(peer_static_pub);
    let key = hash(&key_in);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&msg[8..32]),
            Payload {
                msg: &msg[32..64],
                aad: last_mac1,
            },
        )
        .map_err(|_| "cookie decrypt failed")?;
    if plain.len() != 16 {
        return Err("bad cookie length");
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&plain);
    Ok(out)
}

/// Trim transport padding using the inner IPv4/IPv6 total length.
pub fn trim_ip_padding(padded: &[u8]) -> &[u8] {
    if padded.len() < 20 {
        return padded;
    }
    match padded[0] >> 4 {
        4 => {
            let total = u16::from_be_bytes([padded[2], padded[3]]) as usize;
            if total >= 20 && total <= padded.len() {
                &padded[..total]
            } else {
                padded
            }
        }
        6 => {
            if padded.len() < 40 {
                return padded;
            }
            let payload = u16::from_be_bytes([padded[4], padded[5]]) as usize;
            let total = 40 + payload;
            if total <= padded.len() {
                &padded[..total]
            } else {
                padded
            }
        }
        _ => padded,
    }
}
