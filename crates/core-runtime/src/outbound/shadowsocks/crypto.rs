use base64::Engine as _;
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{AeadInPlace, KeyInit},
};
use std::io;

use crate::blake3;
use crate::fastchacha::ChaChaPoly;
use crate::fastgcm::Gcm;
use hkdf::Hkdf;
use md5::Digest;
use md5::Md5;
use sha1::Sha1;

/// Every sealed block carries this tag, in both AEAD families and on both
/// halves of a connection.
pub const AEAD_TAG: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3ChaCha20Poly1305,
}

impl Method {
    pub fn parse(name: &str) -> Option<Method> {
        match name {
            "aes-128-gcm" => Some(Method::Aes128Gcm),
            "aes-256-gcm" => Some(Method::Aes256Gcm),
            "chacha20-ietf-poly1305" => Some(Method::ChaCha20Poly1305),
            "xchacha20-ietf-poly1305" => Some(Method::XChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Some(Method::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Method::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Some(Method::Blake3ChaCha20Poly1305),
            _ => None,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Method::Aes128Gcm | Method::Blake3Aes128Gcm => 16,
            Method::Aes256Gcm
            | Method::ChaCha20Poly1305
            | Method::XChaCha20Poly1305
            | Method::Blake3Aes256Gcm
            | Method::Blake3ChaCha20Poly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Method::Blake3Aes128Gcm | Method::Blake3Aes256Gcm | Method::Blake3ChaCha20Poly1305
        )
    }

    /// Max unencrypted payload per chunk (0x3FFF legacy, 0xFFFF for 2022).
    pub fn max_chunk(self) -> u16 {
        if self.is_2022() { u16::MAX } else { 0x3FFF }
    }
}

pub(crate) enum Cipher {
    Aes(Box<Gcm>),
    ChaCha(Box<ChaChaPoly>),
    XChaCha(Box<XChaCha20Poly1305>),
}

impl Cipher {
    pub(crate) fn new(method: Method, key: &[u8]) -> Cipher {
        match method {
            Method::Aes128Gcm
            | Method::Blake3Aes128Gcm
            | Method::Aes256Gcm
            | Method::Blake3Aes256Gcm => Cipher::Aes(Box::new(Gcm::new(key))),
            Method::XChaCha20Poly1305 => {
                Cipher::XChaCha(Box::new(XChaCha20Poly1305::new(key.into())))
            }
            Method::ChaCha20Poly1305 | Method::Blake3ChaCha20Poly1305 => {
                Cipher::ChaCha(Box::new(ChaChaPoly::new(key)))
            }
        }
    }

    pub(crate) fn seal(&self, counter: u64, buf: &mut Vec<u8>) -> io::Result<()> {
        self.seal_at(counter, buf, 0)
    }

    /// Seal `buf[from..]` in place and append its tag. What comes before `from`
    /// is left alone, so a whole run of chunks can be built in one buffer.
    pub(crate) fn seal_at(&self, counter: u64, buf: &mut Vec<u8>, from: usize) -> io::Result<()> {
        let nonce = counter_nonce::<12>(counter);
        let body = &mut buf[from..];
        let tag: [u8; 16] = match self {
            Cipher::Aes(cipher) => cipher.seal(&nonce, &[], body),
            Cipher::ChaCha(cipher) => cipher.seal(&nonce, &[], body),
            Cipher::XChaCha(cipher) => cipher
                .encrypt_in_place_detached(&counter_nonce::<24>(counter).into(), &[], body)
                .map_err(|_| io::Error::other("chunk seal failed"))?
                .into(),
        };
        buf.extend_from_slice(&tag);
        Ok(())
    }

    /// Open a `[ciphertext || tag]` block where it sits: the first `len - 16`
    /// bytes are plaintext afterwards.
    pub(crate) fn open_slice(&self, counter: u64, block: &mut [u8]) -> io::Result<()> {
        if block.len() < 16 {
            return Err(io::Error::other("chunk too short"));
        }
        let split = block.len() - 16;
        let (data, tag) = block.split_at_mut(split);
        let tag: [u8; 16] = (&*tag).try_into().expect("tag is 16 bytes");
        let nonce = counter_nonce::<12>(counter);
        let ok = match self {
            Cipher::Aes(cipher) => cipher.open(&nonce, &[], data, &tag),
            Cipher::ChaCha(cipher) => cipher.open(&nonce, &[], data, &tag),
            Cipher::XChaCha(cipher) => cipher
                .decrypt_in_place_detached(
                    &counter_nonce::<24>(counter).into(),
                    &[],
                    data,
                    &tag.into(),
                )
                .is_ok(),
        };
        if ok {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk auth failed",
            ))
        }
    }

    pub(crate) fn open(&self, counter: u64, buf: &mut Vec<u8>) -> io::Result<()> {
        self.open_slice(counter, buf)?;
        buf.truncate(buf.len() - AEAD_TAG);
        Ok(())
    }
}

/// Little-endian operation counter, 24 bytes for XChaCha and 12 otherwise.
fn counter_nonce<const N: usize>(counter: u64) -> [u8; N] {
    let mut nonce = [0u8; N];
    nonce[..8].copy_from_slice(&counter.to_le_bytes());
    nonce
}

pub(crate) fn seal_datagram(
    method: Method,
    key: &[u8],
    address: &[u8],
    body: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let salt = method.salt_len();
    out.clear();
    out.reserve(salt + address.len() + body.len() + AEAD_TAG);
    out.resize(salt, 0);
    random_bytes(out)?;
    let (subkey, len) = derive_subkey(method, key, out);
    out.extend_from_slice(address);
    out.extend_from_slice(body);
    Cipher::new(method, &subkey[..len]).seal_at(0, out, salt)
}

/// OpenSSL EVP_BytesToKey with MD5 (legacy password-to-key derivation).
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut prev: Vec<u8> = Vec::new();
    let mut out = Vec::with_capacity(key_len + 16);
    while out.len() < key_len {
        let mut hash = Md5::new();
        hash.update(&prev);
        hash.update(password);
        prev = hash.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

pub(crate) fn user_id(key: &[u8]) -> [u8; 16] {
    let mut hash = blake3::Hasher::new();
    hash.update(key);
    hash.finalize().as_bytes()[..16].try_into().unwrap()
}

fn blake3_subkey(context: &str, key: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key(context);
    hash.update(key);
    hash.update(salt);
    hash.finalize().into()
}

pub(crate) fn identity_subkey(server: &[u8], salt: &[u8]) -> [u8; 32] {
    blake3_subkey("shadowsocks 2022 identity subkey", server, salt)
}

/// The session subkey on the stack — 16 to 32 bytes, so a connection setup
/// allocates nothing. Returns `(key, len)`; keys never exceed 32 bytes.
pub fn derive_subkey(method: Method, master_key: &[u8], salt: &[u8]) -> ([u8; 32], usize) {
    if method.is_2022() {
        let mut key = blake3_subkey("shadowsocks 2022 session subkey", master_key, salt);
        key[master_key.len()..].fill(0);
        (key, master_key.len())
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
        let mut out = [0u8; 32];
        hk.expand(b"ss-subkey", &mut out[..master_key.len()])
            .expect("hkdf length is valid");
        (out, master_key.len())
    }
}

/// Decode the configured password into the master key.
pub fn master_key(method: Method, password: &str) -> io::Result<Vec<u8>> {
    if method.is_2022() {
        decode_base64_std(password)
    } else {
        Ok(evp_bytes_to_key(password.as_bytes(), method.key_len()))
    }
}

pub(crate) fn decode_go_base64(data: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::{alphabet, engine::general_purpose};
    // Go's base64.StdEncoding ignores CR/LF and allows nonzero trailing bits.
    const DECODER: general_purpose::GeneralPurpose = general_purpose::GeneralPurpose::new(
        &alphabet::STANDARD,
        general_purpose::PAD.with_decode_allow_trailing_bits(true),
    );
    let compact;
    let encoded = if data.contains(['\r', '\n']) {
        compact = data.replace(['\r', '\n'], "");
        compact.as_str()
    } else {
        data
    };
    DECODER.decode(encoded)
}

/// Standard base64 with padding, as the reference decodes it: a length that is
/// not a multiple of four and anything outside the alphabet are errors.
pub(crate) fn decode_base64_std(input: &str) -> io::Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    getrandom::fill(buf).map_err(|e| io::Error::other(format!("rng: {e}")))
}
