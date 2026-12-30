//! The REALITY client, as far as it lives inside the ClientHello (ADR-0004).
//!
//! A REALITY client looks like a browser and proves itself with a key the server
//! already knows. The details come from `XTLS/Xray-core`
//! `transport/internet/reality/reality.go`, which is what the servers implement.
//! They are also the kind of detail that has to be measured against a real
//! server rather than reasoned about: the sealing below is checked here for the
//! properties it must have, and the end-to-end check -- our client accepted by
//! the reference's REALITY server -- is the gate that says the constants are
//! right.
//!
//! Three pieces, all of them in the hello itself:
//!
//! * the **session id** carries a version triple, the current time and the short
//!   id, and its first 16 bytes are then sealed so that only a server holding
//!   the private key for the public key we named can read them back;
//! * the **auth key** is what that seal uses, derived from the X25519 exchange
//!   with the server's key;
//! * the **public key** is named in the config, and is the server's.

use std::io;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::tls13::{self, Hash};

pub type MlDsa65Signer = ml_dsa::SigningKey<ml_dsa::MlDsa65>;
pub type MlDsa65Verifier = ml_dsa::VerifyingKey<ml_dsa::MlDsa65>;

pub fn mldsa65_verifier(bytes: &[u8]) -> io::Result<MlDsa65Verifier> {
    use ml_dsa::KeyInit;
    MlDsa65Verifier::new_from_slice(bytes).map_err(|_| bad("invalid ML-DSA-65 public key"))
}

/// The version triple REALITY clients write. The first byte is the major version
/// and the second the minor; the third is a build number the servers ignore.
pub const VERSION: [u8; 3] = [26, 3, 27];

/// Where a field sits inside a ClientHello *record*: the 5-byte record header
/// and the 4-byte handshake header are both counted, which is why the same
/// number is 39 in xray, where the record is not part of the message.
const RECORD_HEADER: usize = 5 + 4;
/// The seal's AAD stops at the record header: the server hashes the handshake
/// message (`clientHelloMsg.original`, which starts at the 4-byte handshake
/// header), and a 5-byte prefix on our side would not be a prefix at all.
const AAD_OFFSET: usize = 5;
/// 2 bytes of client version, then 32 of random, then 1 of session id length.
const RANDOM_OFFSET: usize = RECORD_HEADER + 2;
/// The session id: 32 bytes of compat space right after the random.
pub const SESSION_ID_OFFSET: usize = RANDOM_OFFSET + 32 + 1;
/// The nonce the seal uses: the last 12 bytes of the hello's own random.
const NONCE_OFFSET: usize = RANDOM_OFFSET + 20;
const NONCE_LEN: usize = 12;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// The 32-byte session id before it is sealed: version, time, short id.
///
/// `[3]` stays zero and `[16..32]` stays zero; the sealed 16 bytes overwrite the
/// first half afterwards, which is why the short id is placed at `[8..16]` and
/// not at the front.
pub fn session_id(short_id: &[u8], unix_time: u32) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[..3].copy_from_slice(&VERSION);
    id[4..8].copy_from_slice(&unix_time.to_be_bytes());
    let take = short_id.len().min(8);
    id[8..8 + take].copy_from_slice(&short_id[..take]);
    id
}

/// The auth key: the X25519 shared secret with the server's key, through
/// HKDF-SHA256 with the hello's own first 20 random bytes as the salt and
/// "REALITY" as the info.
pub fn auth_key(shared_secret: &[u8], random: &[u8; 32]) -> [u8; 32] {
    let derived = tls13::hkdf(Hash::Sha256, &random[..20], shared_secret, b"REALITY", 32);
    let mut key = [0u8; 32];
    key.copy_from_slice(&derived);
    key
}

/// Seal a built ClientHello in place: the first 16 bytes of its session id are
/// replaced by an AES-256-GCM seal of themselves, and the whole 32-byte result
/// is written back over the original session id.
///
/// The additional authenticated data is the entire hello with those 16 bytes
/// zeroed, so the seal also covers everything else about the hello: a middlebox
/// that changes the SNI or the extensions breaks it, which is the point. It
/// starts at the handshake header, because that is what the server has: the
/// record header is not part of the message it unmarshalled.
pub fn seal_hello(hello: &mut [u8], auth_key: &[u8; 32]) -> io::Result<()> {
    if hello.len() < SESSION_ID_OFFSET + 32 {
        return Err(bad("the hello is too short to carry a session id"));
    }
    let length = hello[SESSION_ID_OFFSET - 1] as usize;
    if length != 32 {
        return Err(bad("a REALITY session id is 32 bytes of compat space"));
    }
    let start = SESSION_ID_OFFSET;
    let end = start + 32;
    let nonce_bytes: [u8; NONCE_LEN] = hello
        .get(NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN)
        .ok_or_else(|| bad("the hello has no random for a nonce"))?
        .try_into()
        .expect("12 bytes");

    // The AAD is the hello with the *whole* session id zeroed -- all 32 bytes,
    // not just the sealed half. The server can only rebuild it from the hello it
    // received, and there the id is ciphertext; the plaintext's own second half
    // is zeros, which is what the server checks after opening it.
    let mut aad = hello[AAD_OFFSET..].to_vec();
    aad[start - AAD_OFFSET..end - AAD_OFFSET].fill(0);

    let cipher = Aes256Gcm::new_from_slice(auth_key).map_err(|_| bad("bad auth key"))?;
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &hello[start..start + 16],
                aad: &aad,
            },
        )
        .map_err(|_| err_seal())?;
    if sealed.len() != 32 {
        return Err(bad("the seal is not the size the session id wants"));
    }
    hello[start..end].copy_from_slice(&sealed);
    Ok(())
}

/// Open a sealed session id, for the check that it can be read back. The client
/// never does this; the test that the seal round trips does.
pub fn open_session_id(hello: &[u8], auth_key: &[u8; 32]) -> io::Result<[u8; 16]> {
    if hello.len() < SESSION_ID_OFFSET + 32 {
        return Err(bad("the hello is too short to carry a session id"));
    }
    let nonce_bytes: [u8; NONCE_LEN] = hello
        .get(NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN)
        .ok_or_else(|| bad("the hello has no random for a nonce"))?
        .try_into()
        .expect("12 bytes");
    let mut aad = hello[AAD_OFFSET..].to_vec();
    let start = SESSION_ID_OFFSET - AAD_OFFSET;
    aad[start..start + 32].fill(0);
    let cipher = Aes256Gcm::new_from_slice(auth_key).map_err(|_| bad("bad auth key"))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &hello[SESSION_ID_OFFSET..SESSION_ID_OFFSET + 32],
                aad: &aad,
            },
        )
        .map_err(|_| bad("the session id does not open under that auth key"))?;
    plain
        .try_into()
        .map_err(|_| bad("the opened session id is not 16 bytes"))
}

fn err_seal() -> io::Error {
    bad("the session id could not be sealed")
}

fn auth_mac(key: &[u8], public: &[u8]) -> hmac::Hmac<sha2::Sha512> {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<sha2::Sha512> as Mac>::new_from_slice(key).expect("any key length");
    mac.update(public);
    mac
}

pub fn hmac_sha512(key: &[u8], message: &[u8]) -> Vec<u8> {
    use hmac::Mac;
    auth_mac(key, message).finalize().into_bytes().to_vec()
}

/// REALITY signs the same HMAC state extended with the two framed hello messages.
pub(crate) fn mldsa65_message(key: &[u8], public: &[u8], hellos: &[u8]) -> [u8; 64] {
    use hmac::Mac;
    let mut mac = auth_mac(key, public);
    mac.update(hellos);
    mac.finalize().into_bytes().into()
}

fn der_header(out: &mut Vec<u8>, tag: u8, len: usize) {
    out.push(tag);
    match len {
        0..=127 => out.push(len as u8),
        128..=255 => out.extend_from_slice(&[0x81, len as u8]),
        _ => {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
    }
}

pub fn build_reality_certificate(
    ed25519_pub: &[u8; 32],
    auth_key: &[u8; 32],
    hellos: &[u8],
    signer: Option<&MlDsa65Signer>,
) -> io::Result<Vec<u8>> {
    use hmac::Mac;
    use ml_dsa::Signer;

    let sig = auth_mac(auth_key, ed25519_pub).finalize().into_bytes();
    let mut tbs = Vec::with_capacity(if signer.is_some() { 3450 } else { 95 });
    tbs.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]); // v3
    tbs.extend_from_slice(&[0x02, 0x01, 0x01]); // serial 1
    tbs.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70]); // alg Ed25519
    tbs.extend_from_slice(&[0x30, 0x00]); // issuer
    tbs.extend_from_slice(&[
        0x30, 0x1E, // validity SEQUENCE
        0x17, 0x0D, b'2', b'0', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
        0x17, 0x0D, b'4', b'9', b'1', b'2', b'3', b'1', b'2', b'3', b'5', b'9', b'5', b'9', b'Z',
    ]);
    tbs.extend_from_slice(&[0x30, 0x00]); // subject
    tbs.extend_from_slice(&[0x30, 0x2A]); // SPKI SEQUENCE, 42 bytes
    tbs.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70]); // alg Ed25519
    tbs.extend_from_slice(&[0x03, 0x21, 0x00]); // BIT STRING, 33 bytes, 0 unused
    tbs.extend_from_slice(ed25519_pub);

    if let Some(key) = signer {
        let message = mldsa65_message(auth_key, ed25519_pub, hellos);
        let signature = key
            .try_sign(&message)
            .map_err(|_| bad("REALITY ML-DSA-65 signing failed"))?
            .encode();
        // Xray's first X.509 extension uses OID 0.0, with a 3309-byte OCTET STRING.
        let len = signature.len();
        der_header(&mut tbs, 0xa3, len + 15);
        der_header(&mut tbs, 0x30, len + 11);
        der_header(&mut tbs, 0x30, len + 7);
        tbs.extend_from_slice(&[0x06, 0x01, 0x00]);
        der_header(&mut tbs, 0x04, len);
        tbs.extend_from_slice(&signature);
    }

    let sig_alg = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];
    let tbs_len = tbs.len() + if signer.is_some() { 4 } else { 2 };
    let total_len = tbs_len + sig_alg.len() + 3 + sig.len();
    let mut cert = Vec::with_capacity(4 + total_len);
    der_header(&mut cert, 0x30, total_len);
    der_header(&mut cert, 0x30, tbs.len());
    cert.extend_from_slice(&tbs);
    cert.extend_from_slice(&sig_alg);
    cert.extend_from_slice(&[0x03, 0x41, 0x00]);
    cert.extend_from_slice(&sig);
    Ok(cert)
}
