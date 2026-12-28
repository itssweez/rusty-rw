//! snell v4 record crypto: Argon2id key derivation (reference `DeriveKey`),
//! AES-128-GCM seal/open in place, and the little-endian nonce counter.

use std::io;

use aes_gcm::aead::{AeadInPlace, Tag};
use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};

pub(crate) const SALT_LEN: usize = 16;
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const AEAD_TAG_LEN: usize = 16;
pub(crate) const HEADER_VERSION: u8 = 0x04;
pub(crate) const HEADER_PLAIN_LEN: usize = 7;
pub(crate) const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + AEAD_TAG_LEN;
pub(crate) const MAX_PAYLOAD_LEN: usize = 0x3fff;

/// Reference `DeriveKey`: argon2id(t=3, m=8KiB, p=1, 32 bytes) → first 16.
pub(crate) fn derive_key(psk: &[u8], salt: &[u8]) -> io::Result<[u8; 16]> {
    let params = Params::new(8, 3, 1, Some(32))
        .map_err(|e| io::Error::other(format!("snell: argon2 params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(psk, salt, &mut out)
        .map_err(|e| io::Error::other(format!("snell: argon2 derive: {e}")))?;
    let mut key = [0u8; 16];
    key.copy_from_slice(&out[..16]);
    Ok(key)
}

pub(crate) fn new_aead(key: &[u8; 16]) -> Aes128Gcm {
    Aes128Gcm::new_from_slice(key).expect("snell: aes-128-gcm key")
}

/// Reference `IncreaseNonce`: per-byte ++ with carry (little-endian counter).
pub(crate) fn increase_nonce(nonce: &mut [u8; NONCE_LEN]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

/// Open `data` (ciphertext + tag) in place, truncating to the plaintext.
pub(crate) fn open_in_place(
    cipher: &Aes128Gcm,
    nonce: &[u8; NONCE_LEN],
    data: &mut Vec<u8>,
) -> io::Result<()> {
    cipher
        .decrypt_in_place(Nonce::from_slice(nonce), &[], data)
        .map_err(|_| io::Error::other("snell: open record"))
}

pub(crate) fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    getrandom::fill(buf).map_err(|e| io::Error::other(format!("snell: rng: {e}")))
}

/// Seal one region in place with the tag written to a separate slice —
/// record headers and single-record payloads (the batch path schedules
/// its own regions through `gcm::BatchSealer`).
pub(crate) fn seal_region(
    cipher: &Aes128Gcm,
    nonce: &[u8; NONCE_LEN],
    buf: &mut [u8],
    tag: &mut [u8; AEAD_TAG_LEN],
) -> io::Result<()> {
    let t = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), &[], buf)
        .map_err(|_| io::Error::other("snell: seal region"))?;
    tag.copy_from_slice(&t);
    Ok(())
}

/// [`seal_region`] with associated data (v6 shaped records bind the
/// record prefix / padding regions).
pub(crate) fn seal_region_aad(
    cipher: &Aes128Gcm,
    nonce: &[u8; NONCE_LEN],
    buf: &mut [u8],
    aad: &[u8],
    tag: &mut [u8; AEAD_TAG_LEN],
) -> io::Result<()> {
    let t = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, buf)
        .map_err(|_| io::Error::other("snell: seal region"))?;
    tag.copy_from_slice(&t);
    Ok(())
}

/// Open a region holding `ciphertext || tag` in place with AAD; the
/// trailing tag bytes stay in the buffer as stale data (callers read only
/// the decrypted header fields from the front).
pub(crate) fn open_region_aad(
    cipher: &Aes128Gcm,
    nonce: &[u8; NONCE_LEN],
    sealed: &mut [u8],
    aad: &[u8],
) -> io::Result<()> {
    if sealed.len() < AEAD_TAG_LEN {
        return Err(io::Error::other("snell: short sealed region"));
    }
    let split = sealed.len() - AEAD_TAG_LEN;
    let (ct, tag) = sealed.split_at_mut(split);
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(nonce),
            aad,
            ct,
            Tag::<Aes128Gcm>::from_slice(tag),
        )
        .map_err(|_| io::Error::other("snell: open region"))
}

/// Uniform 31-bit random (reference `randomInt31`: LE u32 masked to 31 bits).
pub(crate) fn random_int31() -> io::Result<u32> {
    let mut buf = [0u8; 4];
    random_bytes(&mut buf)?;
    Ok(u32::from_le_bytes(buf) & 0x7fff_ffff)
}
